"""Tests for deterministic JSONL serialization."""

from __future__ import annotations

import json
import math

import pytest

from soc_normalizer.exporters.jsonl_exporter import (
    JsonlSerializationError,
    error_to_jsonl,
    event_to_jsonl,
)
from soc_normalizer.normalizers.event_normalizer import normalize_event
from soc_normalizer.schemas.errors import ErrorCategory, ProcessingError
from soc_normalizer.schemas.events import NormalizedEvent


def test_event_jsonl_is_one_valid_line_without_embedded_newlines() -> None:
    raw = {
        "timestamp": "2026-05-01T12:00:00Z",
        "source": "synthetic-app",
        "message": 'line one\nline two\t"quoted"',
        "unicode": "café 日本語 🔐",
    }

    event = normalize_event(raw, record_number=1)
    line = event_to_jsonl(event)

    assert "\n" not in line
    assert "\r" not in line
    parsed = json.loads(line)
    assert parsed["message"] == 'line one\nline two\t"quoted"'
    assert parsed["timestamp"] == "2026-05-01T12:00:00Z"
    assert parsed["raw_event"] == raw
    assert "café 日本語 🔐" in line


def test_event_jsonl_keys_are_sorted_and_compact() -> None:
    event = normalize_event({"message": "hello"}, record_number=1)

    line = event_to_jsonl(event)

    assert line.startswith('{"activity":')
    assert ", " not in line
    assert ": " not in line


def test_event_serialization_is_deterministic() -> None:
    event = normalize_event({"message": "hello"}, record_number=1)

    assert event_to_jsonl(event) == event_to_jsonl(event)


def test_error_jsonl_is_valid_and_structured() -> None:
    error = ProcessingError(
        source="events.jsonl",
        category=ErrorCategory.MALFORMED_JSON,
        message="malformed JSON: Expecting value",
        record_number=2,
        line_number=3,
        context={"column": 4},
    )

    line = error_to_jsonl(error)
    parsed = json.loads(line)

    assert "\n" not in line
    assert parsed["category"] == "malformed_json"
    assert parsed["record_number"] == 2
    assert parsed["line_number"] == 3
    assert parsed["context"] == {"column": 4}


def test_non_finite_raw_values_cannot_be_exported() -> None:
    event = NormalizedEvent(
        event_id="evt_" + "a" * 32,
        raw_event={"value": math.inf},
    )

    with pytest.raises(JsonlSerializationError):
        event_to_jsonl(event)


def test_unicode_is_not_ascii_escaped() -> None:
    event = normalize_event({"message": "café 日本語"}, record_number=1)

    line = event_to_jsonl(event)

    assert "café 日本語" in line
    assert "\\u65e5" not in line
