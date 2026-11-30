"""Tests for normalized-event schema invariants."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from soc_normalizer.schemas.events import Endpoint, NormalizationWarning, NormalizedEvent

VALID_EVENT_ID = "evt_" + "a" * 32


def _event(**overrides: object) -> NormalizedEvent:
    values: dict[str, object] = {
        "event_id": VALID_EVENT_ID,
        "raw_event": {"message": "hello"},
    }
    values.update(overrides)
    return NormalizedEvent(**values)  # type: ignore[arg-type]


def test_schema_version_defaults_to_1_0() -> None:
    event = _event()

    assert event.schema_version == "1.0"
    assert event.normalization_warnings == []


def test_event_rejects_unknown_fields() -> None:
    with pytest.raises(ValidationError):
        _event(unexpected="value")


def test_event_requires_raw_event() -> None:
    with pytest.raises(ValidationError):
        NormalizedEvent(event_id=VALID_EVENT_ID)


def test_event_id_pattern_is_enforced() -> None:
    with pytest.raises(ValidationError):
        _event(event_id="not-an-event-id")


def test_naive_timestamp_is_rejected() -> None:
    with pytest.raises(ValidationError):
        _event(timestamp=datetime(2026, 5, 1, 12, 0))


def test_offset_timestamp_is_converted_to_utc_and_serialized_with_z() -> None:
    event = _event(timestamp=datetime.fromisoformat("2026-05-01T14:00:00+02:00"))

    assert event.timestamp == datetime(2026, 5, 1, 12, 0, tzinfo=UTC)
    assert event.model_dump(mode="json")["timestamp"] == "2026-05-01T12:00:00Z"


def test_endpoint_canonicalizes_and_validates_ips() -> None:
    assert Endpoint(ip="2001:0DB8:0000:0000:0000:0000:0000:0001").ip == "2001:db8::1"
    assert Endpoint(ip="192.0.2.10").ip == "192.0.2.10"
    assert Endpoint().ip is None

    with pytest.raises(ValidationError):
        Endpoint(ip="999.999.999.999")


def test_endpoint_rejects_unknown_fields() -> None:
    with pytest.raises(ValidationError):
        Endpoint(ip="192.0.2.10", port=443)


def test_warning_rejects_unknown_fields() -> None:
    with pytest.raises(ValidationError):
        NormalizationWarning(code="test", field="timestamp", message="test", extra="no")


def test_models_are_frozen() -> None:
    event = _event()

    with pytest.raises(ValidationError):
        event.message = "changed"  # type: ignore[misc]


def test_raw_event_is_retained_semantically() -> None:
    raw = {"nested": {"a": [1, 2]}, "unicode": "日本語"}
    event = _event(raw_event=raw)

    assert event.raw_event == raw


def test_extreme_utc_conversion_is_a_validation_error() -> None:
    extreme = datetime(
        9999,
        12,
        31,
        23,
        59,
        59,
        tzinfo=timezone(-timedelta(hours=23, minutes=59)),
    )

    with pytest.raises(ValidationError):
        _event(timestamp=extreme)
