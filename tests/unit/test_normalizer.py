"""Tests for deterministic field normalization."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any

import pytest

from soc_normalizer.normalizers.event_normalizer import (
    EventNormalizationError,
    normalize_event,
)
from soc_normalizer.schemas.events import NormalizedEvent


def _codes(event: NormalizedEvent) -> list[str]:
    return [warning.code for warning in event.normalization_warnings]


def _warning(event: NormalizedEvent, code: str) -> list[Any]:
    return [warning for warning in event.normalization_warnings if warning.code == code]


def test_full_primary_alias_mapping() -> None:
    raw = {
        "timestamp": "2026-05-01T14:30:00+02:00",
        "source": "auth-service",
        "category": "authentication",
        "action": "login",
        "outcome": "success",
        "severity": "low",
        "source_ip": "192.0.2.10",
        "destination_ip": "2001:0db8::1",
        "username": "alice",
        "hostname": "web-01",
        "message": "Synthetic user alice authenticated",
        "extra": {"nested": [1, 2]},
    }

    event = normalize_event(raw, record_number=1)

    assert event.schema_version == "1.0"
    assert event.event_id.startswith("evt_")
    assert re.fullmatch(r"evt_[0-9a-f]{32}", event.event_id)
    assert event.timestamp == datetime(2026, 5, 1, 12, 30, tzinfo=UTC)
    assert event.timestamp_original == "2026-05-01T14:30:00+02:00"
    assert event.event_source == "auth-service"
    assert event.category == "authentication"
    assert event.activity == "login"
    assert event.outcome == "success"
    assert event.severity == "low"
    assert event.actor is not None
    assert event.actor.user_name == "alice"
    assert event.source_endpoint is not None
    assert event.source_endpoint.ip == "192.0.2.10"
    assert event.destination_endpoint is not None
    assert event.destination_endpoint.ip == "2001:db8::1"
    assert event.host == "web-01"
    assert event.message == "Synthetic user alice authenticated"
    assert event.raw_event == raw
    assert event.normalization_warnings == []
    assert event.model_dump(mode="json")["timestamp"] == "2026-05-01T12:30:00Z"


def test_alternate_aliases_are_mapped() -> None:
    raw = {
        "@timestamp": "2026-05-01T12:00:00Z",
        "log_source": "auth-service",
        "event_category": "authentication",
        "event_action": "login",
        "result": "success",
        "level": "low",
        "src.ip": "192.0.2.10",
        "dst.ip": "198.51.100.23",
        "user.name": "bob",
        "host.name": "db-01",
        "msg": "Synthetic alternate aliases",
    }

    event = normalize_event(raw, record_number=1)

    assert event.timestamp == datetime(2026, 5, 1, 12, 0, tzinfo=UTC)
    assert event.event_source == "auth-service"
    assert event.category == "authentication"
    assert event.activity == "login"
    assert event.outcome == "success"
    assert event.severity == "low"
    assert event.actor is not None
    assert event.actor.user_name == "bob"
    assert event.source_endpoint is not None
    assert event.source_endpoint.ip == "192.0.2.10"
    assert event.destination_endpoint is not None
    assert event.destination_endpoint.ip == "198.51.100.23"
    assert event.host == "db-01"
    assert event.message == "Synthetic alternate aliases"
    assert event.normalization_warnings == []


def test_alias_priority_and_conflict_warnings() -> None:
    raw = {
        "timestamp": "2026-05-01T12:00:00Z",
        "@timestamp": "2026-05-01T13:00:00Z",
        "source": "first-source",
        "product": "second-source",
        "outcome": "success",
        "result": "failure",
        "src_ip": "192.0.2.1",
        "src.ip": "198.51.100.1",
    }

    event = normalize_event(raw, record_number=1)

    assert event.timestamp == datetime(2026, 5, 1, 12, 0, tzinfo=UTC)
    assert event.event_source == "first-source"
    assert event.outcome == "success"
    assert event.source_endpoint is not None
    assert event.source_endpoint.ip == "192.0.2.1"

    conflicts = _warning(event, "multiple_source_fields")
    assert len(conflicts) == 4
    assert {warning.field for warning in conflicts} == {
        "timestamp",
        "event_source",
        "outcome",
        "source_endpoint.ip",
    }
    assert {warning.source_field for warning in conflicts} == {
        "timestamp",
        "source",
        "outcome",
        "src_ip",
    }
    timestamp_conflict = next(warning for warning in conflicts if warning.field == "timestamp")
    assert "13:00" not in timestamp_conflict.message
    assert "12:00" not in timestamp_conflict.message


def test_agreeing_aliases_do_not_warn() -> None:
    raw = {
        "timestamp": "2026-05-01T12:00:00Z",
        "@timestamp": "2026-05-01T12:00:00Z",
        "source": "auth-service",
        "log_source": "auth-service",
        "outcome": "success",
        "result": "success",
    }

    event = normalize_event(raw, record_number=1)

    assert event.timestamp == datetime(2026, 5, 1, 12, 0, tzinfo=UTC)
    assert event.event_source == "auth-service"
    assert event.outcome == "success"
    assert event.normalization_warnings == []


def test_missing_timestamp_warns_and_stays_null() -> None:
    event = normalize_event({}, record_number=1)

    assert event.timestamp is None
    assert event.timestamp_original is None
    missing = _warning(event, "timestamp_missing")
    assert len(missing) == 1
    assert missing[0].field == "timestamp"
    assert missing[0].source_field is None
    assert "No timestamp field" in missing[0].message


@pytest.mark.parametrize("value", [None, "", "   "])
def test_null_or_empty_timestamp_warns_and_stays_null(value: object) -> None:
    event = normalize_event({"timestamp": value}, record_number=1)

    assert event.timestamp is None
    assert event.timestamp_original is None
    missing = _warning(event, "timestamp_missing")
    assert len(missing) == 1
    assert missing[0].source_field == "timestamp"


def test_naive_timestamp_is_not_assumed_to_be_utc() -> None:
    original = "2026-05-01T12:00:00"
    event = normalize_event({"timestamp": original}, record_number=1)

    assert event.timestamp is None
    assert event.timestamp_original == original
    timezone_warnings = _warning(event, "timestamp_missing_timezone")
    assert len(timezone_warnings) == 1
    assert timezone_warnings[0].source_field == "timestamp"
    assert "refusing to assume" in timezone_warnings[0].message


def test_invalid_timestamp_format_warns_and_preserves_original() -> None:
    original = "not-a-timestamp"
    event = normalize_event({"timestamp": original}, record_number=1)

    assert event.timestamp is None
    assert event.timestamp_original == original
    assert _codes(event) == ["timestamp_invalid_format"]
    assert event.raw_event["timestamp"] == original


def test_numeric_timestamp_is_not_inferred() -> None:
    event = normalize_event({"timestamp": 1714564800}, record_number=1)

    assert event.timestamp is None
    assert event.timestamp_original is None
    assert _codes(event) == ["timestamp_invalid_type"]


def test_invalid_first_timestamp_does_not_fall_back_to_another_alias() -> None:
    raw = {
        "timestamp": "not-a-timestamp",
        "@timestamp": "2026-05-01T12:00:00Z",
    }

    event = normalize_event(raw, record_number=1)

    assert event.timestamp is None
    assert event.timestamp_original == "not-a-timestamp"
    assert "timestamp_invalid_format" in _codes(event)
    assert "multiple_source_fields" in _codes(event)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("2026-05-01T12:00:00Z", datetime(2026, 5, 1, 12, 0, tzinfo=UTC)),
        ("2026-05-01T14:00:00+02:00", datetime(2026, 5, 1, 12, 0, tzinfo=UTC)),
        ("2026-05-01T07:00:00-05:00", datetime(2026, 5, 1, 12, 0, tzinfo=UTC)),
        ("2026-05-01T12:00:00+00:00", datetime(2026, 5, 1, 12, 0, tzinfo=UTC)),
        (
            "2026-05-01T12:00:00.123456Z",
            datetime(2026, 5, 1, 12, 0, 0, 123456, tzinfo=UTC),
        ),
    ],
)
def test_aware_timestamps_are_normalized_to_utc(value: str, expected: datetime) -> None:
    event = normalize_event({"timestamp": value}, record_number=1)

    assert event.timestamp == expected
    assert event.timestamp_original == value
    assert event.normalization_warnings == []


def test_missing_optional_fields_remain_null_without_warnings() -> None:
    event = normalize_event({"timestamp": "2026-05-01T12:00:00Z"}, record_number=1)

    assert event.event_source is None
    assert event.category is None
    assert event.activity is None
    assert event.outcome is None
    assert event.severity is None
    assert event.actor is None
    assert event.source_endpoint is None
    assert event.destination_endpoint is None
    assert event.host is None
    assert event.message is None
    assert event.normalization_warnings == []


def test_unknown_fields_are_preserved_without_warnings() -> None:
    raw = {
        "timestamp": "2026-05-01T12:00:00Z",
        "synthetic_tenant": "example",
        "custom": {"nested": {"values": [1, 2, 3]}},
    }

    event = normalize_event(raw, record_number=1)

    assert event.raw_event == raw
    assert event.raw_event["custom"] == {"nested": {"values": [1, 2, 3]}}
    assert event.normalization_warnings == []


@pytest.mark.parametrize(
    "raw",
    [
        {
            "timestamp": "2026-05-01T12:00:00Z",
            "src.ip": "192.0.2.10",
            "user.name": "alice",
            "host.name": "web-01",
        },
        {
            "timestamp": "2026-05-01T12:00:00Z",
            "src": {"ip": "192.0.2.10"},
            "user": {"name": "alice"},
            "host": {"name": "web-01"},
        },
    ],
)
def test_dotted_aliases_work_flat_and_nested(raw: dict[str, object]) -> None:
    event = normalize_event(raw, record_number=1)

    assert event.source_endpoint is not None
    assert event.source_endpoint.ip == "192.0.2.10"
    assert event.actor is not None
    assert event.actor.user_name == "alice"
    assert event.host == "web-01"


def test_nested_broad_aliases_do_not_create_type_warnings() -> None:
    raw = {
        "timestamp": "2026-05-01T12:00:00Z",
        "src": {"ip": "198.51.100.23"},
        "user": {"name": "bob"},
        "host": {"name": "web-02"},
    }

    event = normalize_event(raw, record_number=1)

    assert event.actor is not None
    assert event.actor.user_name == "bob"
    assert event.host == "web-02"
    assert _codes(event) == []


def test_invalid_field_types_warn_and_are_not_mapped() -> None:
    raw = {
        "timestamp": "2026-05-01T12:00:00Z",
        "source": 123,
        "category": ["authentication"],
        "action": {"name": "login"},
        "outcome": True,
        "severity": None,
        "username": [],
        "hostname": False,
        "message": 42,
    }

    event = normalize_event(raw, record_number=1)

    assert event.event_source is None
    assert event.category is None
    assert event.activity is None
    assert event.outcome is None
    assert event.severity is None
    assert event.actor is None
    assert event.host is None
    assert event.message is None
    assert _codes(event).count("invalid_field_type") == 7
    assert {warning.field for warning in event.normalization_warnings} == {
        "event_source",
        "category",
        "activity",
        "outcome",
        "actor.user_name",
        "host",
        "message",
    }


def test_usable_alias_suppresses_type_warnings_for_broader_aliases() -> None:
    raw = {
        "timestamp": "2026-05-01T12:00:00Z",
        "source": 123,
        "product": "fallback-product",
    }

    event = normalize_event(raw, record_number=1)

    assert event.event_source == "fallback-product"
    assert event.normalization_warnings == []


def test_invalid_ips_warn_and_leave_endpoints_null() -> None:
    raw = {
        "timestamp": "2026-05-01T12:00:00Z",
        "source_ip": "999.999.999.999",
        "dst.ip": "not-an-ip",
    }

    event = normalize_event(raw, record_number=1)

    assert event.source_endpoint is None
    assert event.destination_endpoint is None
    invalid = _warning(event, "invalid_ip_address")
    assert len(invalid) == 2
    assert {warning.field for warning in invalid} == {
        "source_endpoint.ip",
        "destination_endpoint.ip",
    }


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("192.0.2.10", "192.0.2.10"),
        ("2001:0DB8:0000:0000:0000:0000:0000:0001", "2001:db8::1"),
        ("2001:db8::1", "2001:db8::1"),
    ],
)
def test_valid_ips_are_canonicalized(value: str, expected: str) -> None:
    event = normalize_event({"source_ip": value}, record_number=1)

    assert event.source_endpoint is not None
    assert event.source_endpoint.ip == expected


def test_empty_string_fields_become_null_without_warnings() -> None:
    raw = {
        "timestamp": "2026-05-01T12:00:00Z",
        "source": "",
        "username": "   ",
        "message": "",
    }

    event = normalize_event(raw, record_number=1)

    assert event.event_source is None
    assert event.actor is None
    assert event.message is None
    assert event.normalization_warnings == []


def test_scalar_values_are_trimmed_but_raw_values_are_not() -> None:
    raw = {
        "timestamp": "2026-05-01T12:00:00Z",
        "source": "  auth-service  ",
        "severity": "  high  ",
        "username": "  alice  ",
        "message": "  Synthetic message  ",
    }

    event = normalize_event(raw, record_number=1)

    assert event.event_source == "auth-service"
    assert event.severity == "high"
    assert event.actor is not None
    assert event.actor.user_name == "alice"
    assert event.message == "Synthetic message"
    assert event.raw_event["source"] == "  auth-service  "


def test_event_id_is_deterministic_and_position_sensitive() -> None:
    raw = {"message": "hello"}

    first = normalize_event(raw, record_number=1)
    repeat = normalize_event({"message": "hello"}, record_number=1)
    second_position = normalize_event(raw, record_number=2)

    assert first.event_id == repeat.event_id
    assert first.event_id != second_position.event_id
    assert re.fullmatch(r"evt_[0-9a-f]{32}", first.event_id)


def test_event_id_known_vector() -> None:
    event = normalize_event({"message": "hello"}, record_number=1)

    assert event.event_id == "evt_ad5726b886c1c868aa571a7c6081b943"


def test_source_supplied_event_id_is_not_trusted() -> None:
    raw = {"event_id": "attacker-supplied-id", "message": "hello"}

    event = normalize_event(raw, record_number=1)

    assert event.event_id != "attacker-supplied-id"
    assert event.event_id.startswith("evt_")
    assert event.raw_event["event_id"] == "attacker-supplied-id"


def test_unencodable_surrogate_is_a_normalization_failure() -> None:
    raw = {"message": "\ud800"}

    with pytest.raises(EventNormalizationError) as exc_info:
        normalize_event(raw, record_number=1)

    assert "UTF-8" in str(exc_info.value)


def test_warning_structure_is_stable() -> None:
    event = normalize_event({"timestamp": None}, record_number=1)

    assert len(event.normalization_warnings) == 1
    warning = event.normalization_warnings[0]
    assert warning.code == "timestamp_missing"
    assert warning.field == "timestamp"
    assert warning.source_field == "timestamp"
    assert isinstance(warning.message, str)


def test_schema_version_is_explicit() -> None:
    event = normalize_event({}, record_number=1)

    assert event.schema_version == "1.0"
    assert event.model_dump(mode="json")["schema_version"] == "1.0"


@pytest.mark.parametrize(
    "value",
    [
        "9999-12-31T23:59:59-23:59",
        "0001-01-01T00:00:00+23:59",
    ],
)
def test_timestamp_utc_overflow_is_a_warning_not_a_crash(value: str) -> None:
    event = normalize_event({"timestamp": value}, record_number=1)

    assert event.timestamp is None
    assert event.timestamp_original == value
    assert _codes(event) == ["timestamp_invalid_format"]
