"""Whole-document JSON parser.

Supported roots:

* a single JSON value (normally an object), emitted as one record; and
* a JSON array, whose elements are emitted as individual records.

Memory note: this parser reads and decodes the entire file before yielding
records. Memory use is proportional to the uncompressed file size (roughly the
bytes plus decoded text plus parsed object graph). Use JSONL for large inputs.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any

from soc_normalizer.parsers.json_utils import describe_json_failure, strict_json_loads
from soc_normalizer.parsers.types import (
    InputFileError,
    ParsedRecord,
    ParseResult,
    unreadable_input_error,
)
from soc_normalizer.schemas.errors import ErrorCategory


def parse_json_file(path: Path) -> Iterator[ParseResult]:
    """Yield parsed records from a JSON file or raise :class:`InputFileError`."""

    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        raise unreadable_input_error(exc) from exc

    try:
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise InputFileError(
            ErrorCategory.INVALID_ENCODING,
            f"input is not valid UTF-8 (byte offset {exc.start})",
            context={"encoding": "utf-8"},
        ) from exc

    if not text.strip():
        raise InputFileError(
            ErrorCategory.EMPTY_INPUT,
            "input file is empty or contains only whitespace",
        )

    try:
        payload: Any = strict_json_loads(text)
    except (ValueError, RecursionError) as exc:
        message, line_number, _column, context = describe_json_failure(exc)
        raise InputFileError(
            ErrorCategory.MALFORMED_JSON,
            message,
            line_number=line_number,
            context=context,
        ) from exc

    if isinstance(payload, list):
        for index, element in enumerate(payload, start=1):
            yield ParsedRecord(record_number=index, line_number=None, payload=element)
        return

    yield ParsedRecord(record_number=1, line_number=None, payload=payload)
