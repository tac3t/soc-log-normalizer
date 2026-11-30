"""Command-line interface for soc-log-normalizer.

Exit codes are part of the public contract:

* 0 — all records processed and exported (warnings may exist);
* 1 — processing completed, but at least one record failed;
* 2 — invalid CLI usage or conflicting paths (also Typer's usage-error code);
* 3 — fatal input/output error, including empty, unreadable, or wholly malformed input.

The command never executes, evaluates, resolves, or fetches anything contained
in the input. It works entirely offline.
"""

from __future__ import annotations

import os
import sys
from collections.abc import Iterable
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, TextIO

import typer
from pydantic import ValidationError

from soc_normalizer import __version__
from soc_normalizer.config import (
    APP_NAME,
    DEFAULT_MAX_RECORD_BYTES,
    MAX_RECORD_BYTES_LIMIT,
    ExitCode,
    InputFormat,
)
from soc_normalizer.exporters.jsonl_exporter import (
    JsonlSerializationError,
    error_to_jsonl,
    event_to_jsonl,
)
from soc_normalizer.normalizers.event_normalizer import (
    EventNormalizationError,
    normalize_event,
)
from soc_normalizer.normalizers.linux_ssh import (
    LinuxSSHNormalizationConfig,
    normalize_linux_ssh_record,
)
from soc_normalizer.normalizers.timezones import TimezoneConfigError, parse_timezone
from soc_normalizer.parsers.detection import detect_input_format
from soc_normalizer.parsers.json_parser import parse_json_file
from soc_normalizer.parsers.jsonl_parser import parse_jsonl_file
from soc_normalizer.parsers.linux_ssh_parser import LinuxSSHParseResult, parse_linux_ssh_file
from soc_normalizer.parsers.types import InputFileError, ParsedRecord, ParseResult
from soc_normalizer.schemas.errors import ErrorCategory, ProcessingError
from soc_normalizer.schemas.events import NormalizationWarning, NormalizedEvent
from soc_normalizer.validators.event_validator import InvalidRecordError, validate_record_object

app = typer.Typer(
    name=APP_NAME,
    help=(
        "Ingest JSON, JSONL, or Linux SSH auth logs, preserve raw data, and export "
        "deterministic normalized JSONL. Works offline."
    ),
    no_args_is_help=True,
    add_completion=False,
    pretty_exceptions_show_locals=False,
)


class _OutputFailure(RuntimeError):
    """Writing normalized output or the error report failed."""


@dataclass(slots=True)
class _Counters:
    total: int = 0
    parsed: int = 0
    normalized: int = 0
    warnings: int = 0

    @property
    def failed(self) -> int:
        return self.total - self.normalized


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"{APP_NAME} {__version__}")
        raise typer.Exit(0)


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            callback=_version_callback,
            is_eager=True,
            help="Show the version and exit.",
        ),
    ] = False,
) -> None:
    """Deterministic, offline security-event normalization."""


@app.command()
def normalize(
    input_path: Annotated[
        Path,
        typer.Argument(
            metavar="INPUT",
            help="Path to a JSON, JSONL, or Linux SSH auth-log file.",
        ),
    ],
    input_format: Annotated[
        InputFormat,
        typer.Option(
            "--format",
            "-f",
            case_sensitive=False,
            help=(
                "Input format. Auto detects JSON/JSONL; use linux-ssh explicitly "
                "for OpenSSH auth logs."
            ),
        ),
    ] = InputFormat.AUTO,
    year: Annotated[
        int | None,
        typer.Option(
            "--year",
            min=1,
            max=9999,
            help="Calendar year for classic linux-ssh syslog timestamps.",
        ),
    ] = None,
    timezone_name: Annotated[
        str | None,
        typer.Option(
            "--timezone",
            help=("Timezone for naive linux-ssh timestamps: UTC, Z, ±HH:MM, or an IANA zone name."),
        ),
    ] = None,
    max_record_bytes: Annotated[
        int,
        typer.Option(
            "--max-record-bytes",
            min=1,
            max=MAX_RECORD_BYTES_LIMIT,
            show_default=True,
            help=(
                "Maximum content bytes per physical line for JSONL/linux-ssh and "
                "auto-detection sniffing. JSON documents are whole-file and are "
                "not line-capped."
            ),
        ),
    ] = DEFAULT_MAX_RECORD_BYTES,
    output: Annotated[
        Path | None,
        typer.Option(
            "--output",
            "-o",
            dir_okay=False,
            help="Normalized JSONL output path. Defaults to stdout.",
        ),
    ] = None,
    error_report: Annotated[
        Path | None,
        typer.Option(
            "--errors",
            dir_okay=False,
            help="Write structured record errors as JSONL to this path.",
        ),
    ] = None,
    verbose: Annotated[
        bool,
        typer.Option("--verbose", "-v", help="Print per-warning details to stderr."),
    ] = False,
) -> None:
    """Normalize valid records, report bad ones, and summarize the run."""
    exit_code = _run(
        input_path=input_path,
        requested_format=input_format,
        year=year,
        timezone_name=timezone_name,
        max_record_bytes=max_record_bytes,
        output=output,
        error_report=error_report,
        verbose=verbose,
    )
    raise typer.Exit(int(exit_code))


def _run(
    *,
    input_path: Path,
    requested_format: InputFormat,
    year: int | None,
    timezone_name: str | None,
    max_record_bytes: int,
    output: Path | None,
    error_report: Path | None,
    verbose: bool,
) -> ExitCode:
    if not 1 <= max_record_bytes <= MAX_RECORD_BYTES_LIMIT:
        typer.echo(
            f"error: --max-record-bytes must be between 1 and {MAX_RECORD_BYTES_LIMIT}",
            err=True,
        )
        return ExitCode.USAGE_ERROR

    linux_config = LinuxSSHNormalizationConfig()
    if requested_format is InputFormat.LINUX_SSH:
        if year is not None and not 1 <= year <= 9999:
            typer.echo("error: --year must be between 1 and 9999", err=True)
            return ExitCode.USAGE_ERROR
        try:
            configured_timezone = (
                parse_timezone(timezone_name) if timezone_name is not None else None
            )
        except TimezoneConfigError:
            typer.echo(
                "error: invalid --timezone; use UTC, Z, a ±HH:MM offset, or an IANA zone name",
                err=True,
            )
            return ExitCode.USAGE_ERROR
        linux_config = LinuxSSHNormalizationConfig(
            year=year,
            timezone=configured_timezone,
        )
    elif year is not None or timezone_name is not None:
        typer.echo(
            "error: --year and --timezone require --format linux-ssh",
            err=True,
        )
        return ExitCode.USAGE_ERROR

    path_error = _validate_paths(input_path, output, error_report)
    if path_error is not None:
        return path_error

    source = str(input_path)
    counters = _Counters()
    fatal_error: InputFileError | None = None
    output_failure: str | None = None

    with ExitStack() as stack:
        try:
            error_stream = _open_error_report(error_report, stack)
        except OSError as exc:
            _print_open_failure("error report", error_report, exc)
            return ExitCode.FATAL_ERROR

        try:
            output_stream = _open_output(output, stack)
        except OSError as exc:
            _print_open_failure("output", output, exc)
            return ExitCode.FATAL_ERROR

        try:
            input_format = detect_input_format(
                input_path,
                requested_format,
                max_record_bytes=max_record_bytes,
            )
        except InputFileError as exc:
            try:
                _emit_input_file_error(exc, source, error_stream)
            except _OutputFailure as write_exc:
                _print_output_failure(write_exc)
            return ExitCode.FATAL_ERROR

        try:
            if input_format is InputFormat.LINUX_SSH:
                _process_linux_ssh_results(
                    parse_linux_ssh_file(
                        input_path,
                        max_record_bytes=max_record_bytes,
                    ),
                    config=linux_config,
                    source=source,
                    output_stream=output_stream,
                    error_stream=error_stream,
                    verbose=verbose,
                    counters=counters,
                )
            else:
                _process_results(
                    _parse(
                        input_path,
                        input_format,
                        max_record_bytes=max_record_bytes,
                    ),
                    source=source,
                    output_stream=output_stream,
                    error_stream=error_stream,
                    verbose=verbose,
                    counters=counters,
                )
        except InputFileError as exc:
            fatal_error = exc
            try:
                _emit_input_file_error(exc, source, error_stream)
            except _OutputFailure as write_exc:
                output_failure = str(write_exc)
                _print_output_failure(write_exc)
        except _OutputFailure as exc:
            output_failure = str(exc)
            _print_output_failure(exc)

    if output_failure is not None:
        status = "failed (output error)"
    elif fatal_error is not None:
        status = "failed (fatal input error)"
    elif counters.failed:
        status = "completed with record errors"
    else:
        status = "completed"

    _print_summary(
        input_path=input_path,
        input_format=input_format,
        counters=counters,
        output=output,
        error_report=error_report,
        status=status,
    )

    if output_failure is not None or fatal_error is not None:
        return ExitCode.FATAL_ERROR
    if counters.failed:
        return ExitCode.RECORD_ERRORS
    return ExitCode.SUCCESS


def _parse(
    input_path: Path,
    input_format: InputFormat,
    *,
    max_record_bytes: int,
) -> Iterable[ParseResult]:
    if input_format is InputFormat.JSON:
        return parse_json_file(input_path)
    if input_format is InputFormat.JSONL:
        return parse_jsonl_file(input_path, max_record_bytes=max_record_bytes)
    raise ValueError("linux-ssh records use their dedicated adapter path")


def _process_results(
    results: Iterable[ParseResult],
    *,
    source: str,
    output_stream: TextIO,
    error_stream: TextIO | None,
    verbose: bool,
    counters: _Counters,
) -> None:
    for result in results:
        counters.total += 1

        if isinstance(result, ProcessingError):
            _emit_processing_error(result, error_stream)
            continue

        try:
            raw_event = validate_record_object(result.payload)
        except InvalidRecordError as exc:
            _emit_processing_error(_validation_error(exc, result, source), error_stream)
            continue

        counters.parsed += 1

        try:
            event = normalize_event(raw_event, record_number=result.record_number)
        except EventNormalizationError as exc:
            _emit_processing_error(
                _normalization_error(
                    str(exc),
                    source=source,
                    record_number=result.record_number,
                    line_number=result.line_number,
                ),
                error_stream,
            )
            continue
        except ValidationError:
            # Do not include Pydantic's error representation: it can contain
            # source values. The event is withheld without echoing its content.
            _emit_processing_error(
                _normalization_error(
                    "record failed normalized-schema validation",
                    source=source,
                    record_number=result.record_number,
                    line_number=result.line_number,
                ),
                error_stream,
            )
            continue

        _export_event(
            event,
            source=source,
            record_number=result.record_number,
            line_number=result.line_number,
            output_stream=output_stream,
            error_stream=error_stream,
            verbose=verbose,
            counters=counters,
        )


def _process_linux_ssh_results(
    results: Iterable[LinuxSSHParseResult],
    *,
    config: LinuxSSHNormalizationConfig,
    source: str,
    output_stream: TextIO,
    error_stream: TextIO | None,
    verbose: bool,
    counters: _Counters,
) -> None:
    for result in results:
        counters.total += 1

        if isinstance(result, ProcessingError):
            _emit_processing_error(result, error_stream)
            continue

        counters.parsed += 1

        try:
            event = normalize_linux_ssh_record(result, config)
        except EventNormalizationError as exc:
            _emit_processing_error(
                _normalization_error(
                    str(exc),
                    source=source,
                    record_number=result.record_number,
                    line_number=result.line_number,
                ),
                error_stream,
            )
            continue
        except ValidationError:
            _emit_processing_error(
                _normalization_error(
                    "record failed normalized-schema validation",
                    source=source,
                    record_number=result.record_number,
                    line_number=result.line_number,
                ),
                error_stream,
            )
            continue

        _export_event(
            event,
            source=source,
            record_number=result.record_number,
            line_number=result.line_number,
            output_stream=output_stream,
            error_stream=error_stream,
            verbose=verbose,
            counters=counters,
        )


def _export_event(
    event: NormalizedEvent,
    *,
    source: str,
    record_number: int,
    line_number: int | None,
    output_stream: TextIO,
    error_stream: TextIO | None,
    verbose: bool,
    counters: _Counters,
) -> None:
    try:
        serialized_event = event_to_jsonl(event)
    except JsonlSerializationError:
        _emit_processing_error(
            _normalization_error(
                "normalized event could not be serialized as JSON",
                source=source,
                record_number=record_number,
                line_number=line_number,
            ),
            error_stream,
        )
        return

    _write_line(output_stream, f"{serialized_event}\n")
    counters.normalized += 1
    counters.warnings += len(event.normalization_warnings)

    if verbose:
        _print_warnings(event.normalization_warnings, record_number=record_number)


def _normalization_error(
    message: str,
    *,
    source: str,
    record_number: int,
    line_number: int | None,
) -> ProcessingError:
    return ProcessingError(
        source=source,
        category=ErrorCategory.NORMALIZATION_ERROR,
        message=message,
        record_number=record_number,
        line_number=line_number,
    )


def _validation_error(
    exc: InvalidRecordError,
    record: ParsedRecord,
    source: str,
) -> ProcessingError:
    return ProcessingError(
        source=source,
        category=exc.category,
        message=exc.message,
        record_number=record.record_number,
        line_number=record.line_number,
        context=exc.context,
    )


def _emit_processing_error(error: ProcessingError, error_stream: TextIO | None) -> None:
    _print_processing_error(error)
    if error_stream is not None:
        try:
            serialized = error_to_jsonl(error)
        except JsonlSerializationError as exc:
            raise _OutputFailure("error report entry could not be serialized") from exc
        _write_line(error_stream, f"{serialized}\n")


def _emit_input_file_error(
    exc: InputFileError,
    source: str,
    error_stream: TextIO | None,
) -> None:
    error = ProcessingError(
        source=source,
        category=exc.category,
        message=exc.message,
        line_number=exc.line_number,
        context=exc.context,
    )
    _emit_processing_error(error, error_stream)


def _write_line(stream: TextIO, line: str) -> None:
    try:
        stream.write(line)
    except UnicodeEncodeError as exc:
        raise _OutputFailure("output encoding cannot represent a character in the data") from exc
    except OSError as exc:
        reason = exc.strerror or exc.__class__.__name__
        raise _OutputFailure(f"cannot write output: {reason}") from exc


def _print_processing_error(error: ProcessingError) -> None:
    typer.echo(
        f"error: {_format_location(error)}: [{error.category.value}] {error.message}",
        err=True,
    )


def _format_location(error: ProcessingError) -> str:
    parts: list[str] = []
    if error.line_number is not None:
        parts.append(f"line {error.line_number}")
    if error.record_number is not None:
        parts.append(f"record {error.record_number}")
    return ", ".join(parts) if parts else "input"


def _print_warnings(
    warnings: list[NormalizationWarning],
    *,
    record_number: int,
) -> None:
    for warning in warnings:
        source_hint = (
            f" (source field: {warning.source_field})" if warning.source_field is not None else ""
        )
        typer.echo(
            f"warning: record {record_number}: [{warning.code}] "
            f"{warning.field}: {warning.message}{source_hint}",
            err=True,
        )


def _print_output_failure(exc: _OutputFailure) -> None:
    typer.echo(f"error: [{ErrorCategory.OUTPUT_ERROR.value}] {exc}", err=True)


def _print_open_failure(kind: str, path: Path | None, exc: OSError) -> None:
    reason = exc.strerror or exc.__class__.__name__
    target = str(path) if path is not None else "<stdout>"
    typer.echo(
        f"error: [{ErrorCategory.OUTPUT_ERROR.value}] cannot open {kind} {target}: {reason}",
        err=True,
    )


def _open_output(path: Path | None, stack: ExitStack) -> TextIO:
    if path is None:
        return sys.stdout
    path.parent.mkdir(parents=True, exist_ok=True)
    return stack.enter_context(path.open("w", encoding="utf-8", newline="\n"))


def _open_error_report(path: Path | None, stack: ExitStack) -> TextIO | None:
    if path is None:
        return None
    path.parent.mkdir(parents=True, exist_ok=True)
    return stack.enter_context(path.open("w", encoding="utf-8", newline="\n"))


def _validate_paths(
    input_path: Path,
    output: Path | None,
    error_report: Path | None,
) -> ExitCode | None:
    if not input_path.exists():
        typer.echo(f"error: input file does not exist: {input_path}", err=True)
        return ExitCode.FATAL_ERROR
    if not input_path.is_file():
        typer.echo(f"error: input path is not a regular file: {input_path}", err=True)
        return ExitCode.FATAL_ERROR

    try:
        input_path.resolve()
    except (OSError, RuntimeError):
        typer.echo("error: cannot resolve the input path", err=True)
        return ExitCode.FATAL_ERROR

    for label, target in (("output", output), ("error report", error_report)):
        if target is None:
            continue
        if target.exists() and target.is_dir():
            typer.echo(f"error: {label} path is a directory: {target}", err=True)
            return ExitCode.USAGE_ERROR
        try:
            target.resolve()
        except (OSError, RuntimeError):
            typer.echo(f"error: cannot resolve the {label} path: {target}", err=True)
            return ExitCode.FATAL_ERROR
        if _same_file(target, input_path):
            typer.echo(f"error: {label} path must not be the input file: {target}", err=True)
            return ExitCode.USAGE_ERROR

    if output is not None and error_report is not None and _same_file(output, error_report):
        typer.echo("error: output and error report paths must be different", err=True)
        return ExitCode.USAGE_ERROR

    return None


def _same_file(first: Path, second: Path) -> bool:
    """Detect resolved-path, symlink, hardlink, or case-insensitive filesystem aliases."""

    if first.resolve() == second.resolve():
        return True
    if first.exists() and second.exists():
        try:
            return os.path.samefile(first, second)
        except OSError:
            return False
    return False


def _print_summary(
    *,
    input_path: Path,
    input_format: InputFormat,
    counters: _Counters,
    output: Path | None,
    error_report: Path | None,
    status: str,
) -> None:
    summary = "\n".join(
        [
            "Normalization summary",
            f"  Input:             {input_path} ({input_format.value})",
            f"  Total records:     {counters.total}",
            f"  Parsed records:    {counters.parsed}",
            f"  Normalized events: {counters.normalized}",
            f"  Failed records:    {counters.failed}",
            f"  Warnings:          {counters.warnings}",
            f"  Output:            {output if output is not None else '<stdout>'}",
            f"  Error report:      {error_report if error_report is not None else 'not requested'}",
            f"  Status:            {status}",
        ]
    )
    typer.echo(summary, err=output is None)
