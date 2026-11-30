"""Shared result and exception types for input parsers."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Final

from soc_normalizer.schemas.errors import ErrorCategory, ProcessingError

UTF8_BOM: Final = b"\xef\xbb\xbf"


@dataclass(frozen=True, slots=True)
class ParsedRecord:
    """A syntactically decoded JSON value with its source location.

    ``payload`` is intentionally typed as ``Any`` because JSON permits any
    value at this stage. Validation is a separate step that narrows object
    records to ``dict[str, Any]``.
    """

    record_number: int
    line_number: int | None
    payload: Any


#: A record was decoded (or failed as a record) without aborting the file.
ParseResult = ParsedRecord | ProcessingError


class InputFileError(Exception):
    """Fatal problem with the input file that prevents record processing.

    Record-level problems are returned as :class:`ProcessingError` values and
    do not abort the remaining records. File-level problems raise this error.
    """

    def __init__(
        self,
        category: ErrorCategory,
        message: str,
        *,
        line_number: int | None = None,
        context: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.category = category
        self.message = message
        self.line_number = line_number
        self.context = context or {}


def unreadable_input_error(exc: OSError) -> InputFileError:
    """Convert an operating-system read failure into a safe fatal input error."""

    reason = exc.strerror or exc.__class__.__name__
    return InputFileError(
        ErrorCategory.UNREADABLE_INPUT,
        f"cannot read input file: {reason}",
    )
