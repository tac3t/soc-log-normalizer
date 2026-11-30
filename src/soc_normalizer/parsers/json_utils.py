"""Strict JSON decoding primitives shared by both parsers.

Security and determinism choices:

* ``NaN``, ``Infinity``, and numeric overflow are rejected. They are not valid
  JSON numbers, and Python's default decoder would silently turn them into
  non-finite floats that cannot be re-serialized as standards-compliant JSON.
* Duplicate object keys are rejected instead of silently taking the last value,
  which could create parser-differential ambiguity.
* Error descriptions never include raw input text.
"""

from __future__ import annotations

import json
import math
from typing import Any, Final

UTF8_BOM: Final = b"\xef\xbb\xbf"
_MAX_KEY_DISPLAY = 80


class JsonContentError(ValueError):
    """A JSON document is syntactically valid but semantically unsupported."""


class DuplicateKeyError(JsonContentError):
    """A JSON object contains the same key more than once."""


class NonFiniteNumberError(JsonContentError):
    """A JSON number cannot be represented as a finite float."""


def json_type_name(value: object) -> str:
    """Return a JSON-oriented type name for safe diagnostics (never the value)."""

    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, str):
        return "string"
    if isinstance(value, dict):
        return "object"
    if isinstance(value, list):
        return "array"
    if isinstance(value, (int, float)):
        return "number"
    return type(value).__name__


def _display_key(key: str) -> str:
    """Render a key safely for an error message, with control characters escaped."""

    rendered = repr(key)
    if len(rendered) > _MAX_KEY_DISPLAY:
        return f"{rendered[: _MAX_KEY_DISPLAY - 3]}..."
    return rendered


def _object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise DuplicateKeyError(f"duplicate JSON object key {_display_key(key)} is not allowed")
        result[key] = value
    return result


def _reject_constant(token: str) -> Any:
    raise NonFiniteNumberError(f"non-finite JSON constant {token!r} is not supported")


def _parse_float(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise NonFiniteNumberError("JSON number is outside the supported finite range")
    return value


def strict_json_loads(text: str) -> Any:
    """Decode JSON with deterministic, security-conscious restrictions.

    Raises ``json.JSONDecodeError`` for syntax errors, :class:`JsonContentError`
    for the semantic restrictions above, ``ValueError`` for out-of-range
    integers, and ``RecursionError`` for excessive nesting.
    """

    return json.loads(
        text,
        object_pairs_hook=_object_pairs,
        parse_constant=_reject_constant,
        parse_float=_parse_float,
    )


def describe_json_failure(
    exc: Exception,
) -> tuple[str, int | None, int | None, dict[str, Any]]:
    """Return ``(safe_message, line, column, context)`` for a decoding failure."""

    if isinstance(exc, json.JSONDecodeError):
        return (
            f"malformed JSON: {exc.msg}",
            exc.lineno,
            exc.colno,
            {"column": exc.colno, "position": exc.pos},
        )
    if isinstance(exc, JsonContentError):
        return (str(exc), None, None, {})
    if isinstance(exc, RecursionError):
        return ("malformed JSON: nesting is too deep", None, None, {})
    if isinstance(exc, ValueError):
        return ("malformed JSON: a value could not be decoded", None, None, {})
    raise TypeError(f"unexpected JSON failure type: {type(exc).__name__}")
