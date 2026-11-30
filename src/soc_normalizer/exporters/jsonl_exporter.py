"""Compact, deterministic JSONL serialization.

Keys are sorted, separators are compact, Unicode is emitted as UTF-8 rather
than ASCII escapes, and non-finite numbers are refused. Callers add the
newline when writing, so each returned string is exactly one JSONL line.
"""

from __future__ import annotations

import json
from typing import Any

from soc_normalizer.schemas.errors import ProcessingError
from soc_normalizer.schemas.events import NormalizedEvent


class JsonlSerializationError(ValueError):
    """A model could not be safely serialized to JSONL."""


def _to_json_line(payload: dict[str, Any]) -> str:
    try:
        return json.dumps(
            payload,
            allow_nan=False,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        )
    except (TypeError, ValueError) as exc:
        raise JsonlSerializationError("value cannot be serialized as deterministic JSON") from exc


def event_to_jsonl(event: NormalizedEvent) -> str:
    """Serialize a normalized event as one compact JSON object (no newline).

    Python mode is used deliberately: Pydantic's JSON mode maps non-finite
    floats to ``null``, which would silently alter data. Python mode lets
    ``json.dumps(allow_nan=False)`` reject such values instead.
    """

    return _to_json_line(event.model_dump(mode="python"))


def error_to_jsonl(error: ProcessingError) -> str:
    """Serialize a structured error as one compact JSON object (no newline)."""

    return _to_json_line(error.model_dump(mode="python"))
