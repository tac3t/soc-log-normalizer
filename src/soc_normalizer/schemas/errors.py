"""Structured processing errors for the CLI error report.

Error reports intentionally omit raw input payloads. Malformed or non-object
records are untrusted and may contain credentials or other sensitive data, so
the report identifies *where* and *why* a record failed without echoing it.
Successfully normalized events retain their full ``raw_event`` separately.
"""

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class ErrorCategory(StrEnum):
    """Stable machine-readable error categories."""

    MALFORMED_JSON = "malformed_json"
    MALFORMED_LOG_LINE = "malformed_log_line"
    INVALID_RECORD_TYPE = "invalid_record_type"
    INVALID_ENCODING = "invalid_encoding"
    RECORD_TOO_LARGE = "record_too_large"
    UNSUPPORTED_EVENT = "unsupported_event"
    NORMALIZATION_ERROR = "normalization_error"
    EMPTY_INPUT = "empty_input"
    UNREADABLE_INPUT = "unreadable_input"
    OUTPUT_ERROR = "output_error"


class ProcessingError(BaseModel):
    """A single structured error, one per JSONL line in the error report."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    source: str = Field(description="Input path as supplied on the command line.")
    category: ErrorCategory = Field(description="Stable error category.")
    message: str = Field(description="Safe, human-readable explanation without raw record data.")
    record_number: int | None = Field(
        default=None,
        ge=1,
        description="1-based logical record number, when the error belongs to a record.",
    )
    line_number: int | None = Field(
        default=None,
        ge=1,
        description="1-based physical line number for JSONL input, when known.",
    )
    context: dict[str, Any] = Field(
        default_factory=dict,
        description="Small, non-sensitive context such as a decoder column or record type.",
    )
