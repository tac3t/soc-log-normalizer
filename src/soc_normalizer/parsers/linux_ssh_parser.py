"""Parser for Linux OpenSSH authentication log lines.

Supported line envelopes:

* classic syslog: ``May  1 12:00:00 host sshd[123]: message``
* ISO 8601 prefix: ``2026-05-01T12:00:00Z host sshd[123]: message``

Only ``sshd`` and ``sshd-session`` programs are handled by this adapter.
Other programs (for example ``cron`` or ``sudo``) produce explicit
``unsupported_event`` errors rather than being silently ignored or mislabeled.
Lines that do not match either envelope produce ``malformed_log_line`` errors.

This parser deliberately does not interpret the SSH message. Envelope parsing
and semantic mapping stay separate; the Linux SSH normalizer maps messages.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Literal

from soc_normalizer.config import DEFAULT_MAX_RECORD_BYTES
from soc_normalizer.parsers.lines import OversizedLine, iter_bounded_lines
from soc_normalizer.parsers.types import UTF8_BOM, InputFileError, unreadable_input_error
from soc_normalizer.schemas.errors import ErrorCategory, ProcessingError

LinuxSSHTimestampStyle = Literal["syslog", "iso8601"]

SUPPORTED_PROGRAMS: Final = frozenset({"sshd", "sshd-session"})

_ISO_PREFIX = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}:\d{2}"
    r"(?:\.\d{1,6})?(?:[Zz]|[+-]\d{2}:?\d{2})?)"
    r"\s+(?P<hostname>\S+)\s+"
    r"(?P<program>[A-Za-z0-9_.-]+)(?:\[(?P<pid>\d+)\])?: (?P<message>.*)$"
)
_SYSLOG_PREFIX = re.compile(
    r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
    r"\s+(?P<hostname>\S+)\s+"
    r"(?P<program>[A-Za-z0-9_.-]+)(?:\[(?P<pid>\d+)\])?: (?P<message>.*)$"
)
_MAX_PROGRAM_DISPLAY = 64


@dataclass(frozen=True, slots=True)
class LinuxSSHRecord:
    """A syslog envelope successfully split into source fields."""

    record_number: int
    line_number: int
    raw_line: str
    timestamp_text: str
    timestamp_style: LinuxSSHTimestampStyle
    hostname: str
    program: str
    pid: int | None
    message: str


LinuxSSHParseResult = LinuxSSHRecord | ProcessingError


def parse_linux_ssh_file(
    path: Path,
    *,
    max_record_bytes: int = DEFAULT_MAX_RECORD_BYTES,
) -> Iterator[LinuxSSHParseResult]:
    """Yield SSH auth records and record-level errors from a log file.

    Blank lines are ignored. Each non-empty line is decoded independently so an
    invalid UTF-8 line does not stop later lines. A physical line larger than
    ``max_record_bytes`` is reported as ``record_too_large`` and skipped. An
    empty or unreadable file raises :class:`InputFileError`.
    """

    record_number = 0
    source = str(path)

    try:
        with path.open("rb") as stream:
            for bounded in iter_bounded_lines(stream, max_bytes=max_record_bytes):
                line_number = bounded.line_number

                if isinstance(bounded, OversizedLine):
                    record_number += 1
                    yield ProcessingError(
                        source=source,
                        category=ErrorCategory.RECORD_TOO_LARGE,
                        message="line exceeds the configured maximum record size",
                        record_number=record_number,
                        line_number=line_number,
                        context={
                            "limit_bytes": bounded.limit_bytes,
                            "observed_bytes": bounded.observed_bytes,
                        },
                    )
                    continue

                raw_line_bytes = bounded.content
                if line_number == 1:
                    raw_line_bytes = raw_line_bytes.removeprefix(UTF8_BOM)
                if not raw_line_bytes.strip():
                    continue

                record_number += 1

                try:
                    decoded = raw_line_bytes.decode("utf-8")
                except UnicodeDecodeError as exc:
                    yield ProcessingError(
                        source=source,
                        category=ErrorCategory.INVALID_ENCODING,
                        message=f"line is not valid UTF-8 (byte offset {exc.start})",
                        record_number=record_number,
                        line_number=line_number,
                        context={"encoding": "utf-8", "byte_offset": exc.start},
                    )
                    continue

                raw_line = decoded
                match = _ISO_PREFIX.match(raw_line)
                timestamp_style: LinuxSSHTimestampStyle = "iso8601"
                if match is None:
                    match = _SYSLOG_PREFIX.match(raw_line)
                    timestamp_style = "syslog"

                if match is None:
                    yield ProcessingError(
                        source=source,
                        category=ErrorCategory.MALFORMED_LOG_LINE,
                        message=("line does not match a supported Linux SSH auth log format"),
                        record_number=record_number,
                        line_number=line_number,
                    )
                    continue

                program = match.group("program")
                if program not in SUPPORTED_PROGRAMS:
                    yield ProcessingError(
                        source=source,
                        category=ErrorCategory.UNSUPPORTED_EVENT,
                        message=(
                            "line is from an unsupported program for the linux-ssh "
                            "format; expected sshd or sshd-session"
                        ),
                        record_number=record_number,
                        line_number=line_number,
                        context={"program": program[:_MAX_PROGRAM_DISPLAY]},
                    )
                    continue

                pid_text = match.group("pid")
                yield LinuxSSHRecord(
                    record_number=record_number,
                    line_number=line_number,
                    raw_line=raw_line,
                    timestamp_text=match.group("timestamp"),
                    timestamp_style=timestamp_style,
                    hostname=match.group("hostname"),
                    program=program,
                    pid=int(pid_text) if pid_text is not None else None,
                    message=match.group("message"),
                )
    except OSError as exc:
        raise unreadable_input_error(exc) from exc

    if record_number == 0:
        raise InputFileError(
            ErrorCategory.EMPTY_INPUT,
            "input file is empty or contains no non-empty records",
        )


# Re-exported only to keep the CLI/import surface consistent with other parsers.
__all__ = [
    "SUPPORTED_PROGRAMS",
    "LinuxSSHParseResult",
    "LinuxSSHRecord",
    "LinuxSSHTimestampStyle",
    "parse_linux_ssh_file",
]
