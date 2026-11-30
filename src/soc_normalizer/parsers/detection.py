"""Input format selection and auto-detection.

Suffixes win when recognized. For unknown suffixes, a small streaming heuristic
is used: a leading ``[`` means JSON; a first non-empty line that is a complete
JSON object followed by another non-empty line means JSONL; everything else is
treated as JSON so the full parser can produce a meaningful error.

This heuristic cannot distinguish every ambiguous case (for example a JSONL
file whose first record is an array). Use ``--format`` when the extension is
missing or ambiguous.

Sniffing uses the same bounded line reader as JSONL/Linux SSH. If the first
non-empty line exceeds the configured record-size limit, format detection is a
fatal ``record_too_large`` input error because the format cannot be determined
safely.
"""

from __future__ import annotations

from pathlib import Path

from soc_normalizer.config import DEFAULT_MAX_RECORD_BYTES, InputFormat
from soc_normalizer.parsers.json_utils import UTF8_BOM, strict_json_loads
from soc_normalizer.parsers.lines import OversizedLine, iter_bounded_lines
from soc_normalizer.parsers.types import InputFileError, unreadable_input_error
from soc_normalizer.schemas.errors import ErrorCategory

_JSONL_SUFFIXES = frozenset({".jsonl", ".ndjson"})
_JSON_SUFFIXES = frozenset({".json"})


def detect_input_format(
    path: Path,
    requested: InputFormat,
    *,
    max_record_bytes: int = DEFAULT_MAX_RECORD_BYTES,
) -> InputFormat:
    """Resolve the effective input format.

    ``requested`` always wins when it is not ``auto``. Auto detection never
    changes the file; it reads at most the first non-empty line and, when that
    line is a complete JSON object, checks for any further non-empty line.
    All sniffing reads are bounded by ``max_record_bytes``.
    """

    if requested is not InputFormat.AUTO:
        return requested

    suffix = path.suffix.lower()
    if suffix in _JSONL_SUFFIXES:
        return InputFormat.JSONL
    if suffix in _JSON_SUFFIXES:
        return InputFormat.JSON

    return _sniff_format(path, max_record_bytes)


def _sniff_format(path: Path, max_record_bytes: int) -> InputFormat:
    try:
        with path.open("rb") as stream:
            lines = iter_bounded_lines(stream, max_bytes=max_record_bytes)
            first_line: bytes | None = None

            for bounded in lines:
                if isinstance(bounded, OversizedLine):
                    raise InputFileError(
                        ErrorCategory.RECORD_TOO_LARGE,
                        (
                            "first non-empty line exceeds the configured maximum "
                            "record size; format cannot be detected safely"
                        ),
                        line_number=bounded.line_number,
                        context={
                            "limit_bytes": bounded.limit_bytes,
                            "observed_bytes": bounded.observed_bytes,
                        },
                    )
                candidate = bounded.content.removeprefix(UTF8_BOM)
                if candidate.strip():
                    first_line = candidate
                    break

            if first_line is None:
                raise InputFileError(
                    ErrorCategory.EMPTY_INPUT,
                    "input file is empty or contains only whitespace",
                )

            leading = first_line.lstrip()
            if leading.startswith(b"["):
                return InputFormat.JSON
            if not leading.startswith(b"{"):
                return InputFormat.JSON

            try:
                first_payload = strict_json_loads(first_line.decode("utf-8"))
            except (ValueError, RecursionError):
                # A pretty-printed or malformed document: let the JSON parser
                # report a precise whole-file error.
                return InputFormat.JSON

            if not isinstance(first_payload, dict):
                return InputFormat.JSON

            for bounded in lines:
                if isinstance(bounded, OversizedLine):
                    # It is another non-empty line, so the file is JSONL. The
                    # parser will report the oversized record itself.
                    return InputFormat.JSONL
                if bounded.content.strip():
                    return InputFormat.JSONL
            return InputFormat.JSON
    except OSError as exc:
        raise unreadable_input_error(exc) from exc
