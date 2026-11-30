"""Streaming JSON Lines parser.

Each non-empty physical line is one logical record. Lines are decoded as UTF-8
individually so one invalid-encoding line can be reported without preventing
later lines from being processed. Blank and whitespace-only lines are ignored
but still count toward physical line numbering.

Line content is bounded by ``max_record_bytes`` (excluding CR/LF); an oversized
line is reported as ``record_too_large`` and its remainder is discarded so later
lines can continue. The default cap is documented in README.md.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

from soc_normalizer.config import DEFAULT_MAX_RECORD_BYTES
from soc_normalizer.parsers.json_utils import (
    UTF8_BOM,
    describe_json_failure,
    strict_json_loads,
)
from soc_normalizer.parsers.lines import OversizedLine, iter_bounded_lines
from soc_normalizer.parsers.types import (
    InputFileError,
    ParsedRecord,
    ParseResult,
    unreadable_input_error,
)
from soc_normalizer.schemas.errors import ErrorCategory, ProcessingError


def parse_jsonl_file(
    path: Path,
    *,
    max_record_bytes: int = DEFAULT_MAX_RECORD_BYTES,
) -> Iterator[ParseResult]:
    """Yield records and record-level errors from a JSONL file.

    Record-level failures (malformed JSON, invalid UTF-8, oversized lines) are
    yielded as :class:`ProcessingError` values so processing can continue. An
    empty file, unreadable file, or I/O failure raises :class:`InputFileError`.
    Oversized physical lines are always treated as records, even if their
    discarded content might have been whitespace-only.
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

                raw_line = bounded.content
                if line_number == 1:
                    raw_line = raw_line.removeprefix(UTF8_BOM)
                if not raw_line.strip():
                    continue

                record_number += 1

                try:
                    text = raw_line.decode("utf-8")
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

                try:
                    payload = strict_json_loads(text)
                except (ValueError, RecursionError) as exc:
                    message, _decoder_line, _column, context = describe_json_failure(exc)
                    yield ProcessingError(
                        source=source,
                        category=ErrorCategory.MALFORMED_JSON,
                        message=message,
                        record_number=record_number,
                        line_number=line_number,
                        context=context,
                    )
                    continue

                yield ParsedRecord(
                    record_number=record_number,
                    line_number=line_number,
                    payload=payload,
                )
    except OSError as exc:
        raise unreadable_input_error(exc) from exc

    if record_number == 0:
        raise InputFileError(
            ErrorCategory.EMPTY_INPUT,
            "input file is empty or contains no non-empty records",
        )
