"""Tests for Linux SSH event normalization and timestamp policy."""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta, timezone

import pytest

from soc_normalizer.normalizers.linux_ssh import (
    LinuxSSHNormalizationConfig,
    normalize_linux_ssh_record,
)
from soc_normalizer.parsers.linux_ssh_parser import (
    LinuxSSHRecord,
    LinuxSSHTimestampStyle,
)
from soc_normalizer.schemas.events import NormalizedEvent

UTC_YEAR = LinuxSSHNormalizationConfig(year=2026, timezone=UTC)


def _record(
    message: str,
    *,
    timestamp: str = "May  1 12:00:00",
    timestamp_style: LinuxSSHTimestampStyle = "syslog",
    hostname: str = "web-01",
    program: str = "sshd",
    pid: int | None = 1001,
    record_number: int = 1,
    line_number: int = 1,
) -> LinuxSSHRecord:
    pid_text = f"[{pid}]" if pid is not None else ""
    raw_line = f"{timestamp} {hostname} {program}{pid_text}: {message}"
    return LinuxSSHRecord(
        record_number=record_number,
        line_number=line_number,
        raw_line=raw_line,
        timestamp_text=timestamp,
        timestamp_style=timestamp_style,
        hostname=hostname,
        program=program,
        pid=pid,
        message=message,
    )


def _codes(event: NormalizedEvent) -> list[str]:
    return [warning.code for warning in event.normalization_warnings]


def test_accepted_event_mapping_and_raw_preservation() -> None:
    message = "Accepted publickey for alice from 192.0.2.10 port 54321 ssh2"
    record = _record(message)

    event = normalize_linux_ssh_record(record, UTC_YEAR)

    assert event.timestamp == datetime(2026, 5, 1, 12, 0, tzinfo=UTC)
    assert event.timestamp_original == "May  1 12:00:00"
    assert event.event_source == "linux-ssh"
    assert event.category == "authentication"
    assert event.activity == "ssh_login"
    assert event.outcome == "success"
    assert event.severity is None
    assert event.actor is not None
    assert event.actor.user_name == "alice"
    assert event.source_endpoint is not None
    assert event.source_endpoint.ip == "192.0.2.10"
    assert event.destination_endpoint is None
    assert event.host == "web-01"
    assert event.message == message
    assert event.normalization_warnings == []
    assert re.fullmatch(r"evt_[0-9a-f]{32}", event.event_id)
    assert event.raw_event == {
        "log_format": "linux-ssh-auth-v1",
        "raw_line": record.raw_line,
        "timestamp": "May  1 12:00:00",
        "timestamp_style": "syslog",
        "hostname": "web-01",
        "program": "sshd",
        "pid": 1001,
        "message": message,
    }
    assert event.model_dump(mode="json")["timestamp"] == "2026-05-01T12:00:00Z"


@pytest.mark.parametrize(
    ("message", "activity", "outcome", "user", "ip"),
    [
        (
            "Accepted password for alice from 192.0.2.10 port 22 ssh2",
            "ssh_login",
            "success",
            "alice",
            "192.0.2.10",
        ),
        (
            "Failed password for invalid user bob from 198.51.100.23 port 22 ssh2",
            "ssh_login",
            "failure",
            "bob",
            "198.51.100.23",
        ),
        (
            "Failed publickey for carol from 203.0.113.9 port 22 ssh2",
            "ssh_login",
            "failure",
            "carol",
            "203.0.113.9",
        ),
        (
            "Invalid user eve from 203.0.113.10 port 22",
            "ssh_login",
            "failure",
            "eve",
            "203.0.113.10",
        ),
        (
            "error: maximum authentication attempts exceeded for frank "
            "from 192.0.2.99 port 22 ssh2 [preauth]",
            "ssh_login",
            "failure",
            "frank",
            "192.0.2.99",
        ),
        (
            "Connection closed by authenticating user grace 192.0.2.11 port 22 [preauth]",
            "ssh_session_end",
            None,
            "grace",
            "192.0.2.11",
        ),
        (
            "Connection closed by user grace 192.0.2.11 port 22 [preauth]",
            "ssh_session_end",
            None,
            "grace",
            "192.0.2.11",
        ),
        (
            "Connection closed by 198.51.100.12 port 22 [preauth]",
            "ssh_session_end",
            None,
            None,
            "198.51.100.12",
        ),
        (
            "Disconnected from user heidi 203.0.113.13 port 22",
            "ssh_session_end",
            None,
            "heidi",
            "203.0.113.13",
        ),
        (
            "Disconnected from 203.0.113.14 port 22",
            "ssh_session_end",
            None,
            None,
            "203.0.113.14",
        ),
        (
            "Received disconnect from 192.0.2.15 port 22:11: Bye Bye [preauth]",
            "ssh_session_end",
            None,
            None,
            "192.0.2.15",
        ),
    ],
)
def test_supported_message_mappings(
    message: str,
    activity: str,
    outcome: str | None,
    user: str | None,
    ip: str,
) -> None:
    event = normalize_linux_ssh_record(_record(message), UTC_YEAR)

    assert event.activity == activity
    assert event.outcome == outcome
    if user is None:
        assert event.actor is None
    else:
        assert event.actor is not None
        assert event.actor.user_name == user
    assert event.source_endpoint is not None
    assert event.source_endpoint.ip == ip
    assert event.normalization_warnings == []


def test_unrecognized_sshd_message_keeps_event_with_warning() -> None:
    message = (
        "pam_unix(sshd:auth): authentication failure; logname= uid=0 "
        "tty=ssh rhost=198.51.100.99 user=heidi"
    )

    event = normalize_linux_ssh_record(_record(message), UTC_YEAR)

    assert event.activity is None
    assert event.outcome is None
    assert event.actor is None
    assert event.source_endpoint is None
    assert event.message == message
    assert event.host == "web-01"
    assert event.timestamp == datetime(2026, 5, 1, 12, 0, tzinfo=UTC)
    assert _codes(event) == ["unrecognized_sshd_event"]
    warning = event.normalization_warnings[0]
    assert warning.field == "activity"
    assert warning.source_field == "message"


def test_invalid_source_ip_warns_and_leaves_endpoint_null() -> None:
    message = "Failed password for alice from hostname.example port 22 ssh2"

    event = normalize_linux_ssh_record(_record(message), UTC_YEAR)

    assert event.actor is not None
    assert event.actor.user_name == "alice"
    assert event.outcome == "failure"
    assert event.source_endpoint is None
    assert _codes(event) == ["invalid_ip_address"]
    warning = event.normalization_warnings[0]
    assert warning.field == "source_endpoint.ip"
    assert warning.source_field == "message"


def test_ipv6_source_address_is_canonicalized() -> None:
    message = "Accepted password for alice from 2001:0DB8::1 port 22 ssh2"

    event = normalize_linux_ssh_record(_record(message), UTC_YEAR)

    assert event.source_endpoint is not None
    assert event.source_endpoint.ip == "2001:db8::1"


@pytest.mark.parametrize(
    ("timestamp", "config", "expected", "warning_codes"),
    [
        (
            "May  1 12:00:00",
            LinuxSSHNormalizationConfig(year=2026, timezone=UTC),
            datetime(2026, 5, 1, 12, 0, tzinfo=UTC),
            [],
        ),
        (
            "May  1 12:00:00",
            LinuxSSHNormalizationConfig(
                year=2026,
                timezone=timezone(timedelta(hours=2)),
            ),
            datetime(2026, 5, 1, 10, 0, tzinfo=UTC),
            [],
        ),
        (
            "May  1 12:00:00",
            LinuxSSHNormalizationConfig(timezone=UTC),
            None,
            ["timestamp_missing_year"],
        ),
        (
            "May  1 12:00:00",
            LinuxSSHNormalizationConfig(year=2026),
            None,
            ["timestamp_missing_timezone"],
        ),
        (
            "May  1 12:00:00",
            LinuxSSHNormalizationConfig(),
            None,
            ["timestamp_missing_year", "timestamp_missing_timezone"],
        ),
        (
            "Feb 30 12:00:00",
            LinuxSSHNormalizationConfig(year=2026, timezone=UTC),
            None,
            ["timestamp_invalid_format"],
        ),
        (
            "2026-05-01T12:00:00Z",
            LinuxSSHNormalizationConfig(),
            datetime(2026, 5, 1, 12, 0, tzinfo=UTC),
            [],
        ),
        (
            "2026-05-01T14:00:00+02:00",
            LinuxSSHNormalizationConfig(),
            datetime(2026, 5, 1, 12, 0, tzinfo=UTC),
            [],
        ),
        (
            "2026-05-01T12:00:00",
            LinuxSSHNormalizationConfig(timezone=UTC),
            datetime(2026, 5, 1, 12, 0, tzinfo=UTC),
            [],
        ),
        (
            "2026-05-01T12:00:00",
            LinuxSSHNormalizationConfig(),
            None,
            ["timestamp_missing_timezone"],
        ),
        (
            "2026-13-01T12:00:00Z",
            LinuxSSHNormalizationConfig(),
            None,
            ["timestamp_invalid_format"],
        ),
    ],
)
def test_timestamp_policy(
    timestamp: str,
    config: LinuxSSHNormalizationConfig,
    expected: datetime | None,
    warning_codes: list[str],
) -> None:
    style: LinuxSSHTimestampStyle = "iso8601" if timestamp.startswith("2026-") else "syslog"
    record = _record(
        "Accepted password for alice from 192.0.2.10 port 22 ssh2",
        timestamp=timestamp,
        timestamp_style=style,
    )

    event = normalize_linux_ssh_record(record, config)

    assert event.timestamp == expected
    assert event.timestamp_original == timestamp
    assert _codes(event) == warning_codes


def test_aware_iso_offset_wins_over_configured_timezone() -> None:
    record = _record(
        "Accepted password for alice from 192.0.2.10 port 22 ssh2",
        timestamp="2026-05-01T12:00:00Z",
        timestamp_style="iso8601",
    )

    event = normalize_linux_ssh_record(
        record,
        LinuxSSHNormalizationConfig(
            year=1999,
            timezone=timezone(timedelta(hours=5)),
        ),
    )

    assert event.timestamp == datetime(2026, 5, 1, 12, 0, tzinfo=UTC)
    assert event.normalization_warnings == []


def test_year_configuration_is_ignored_for_iso_timestamp() -> None:
    record = _record(
        "Accepted password for alice from 192.0.2.10 port 22 ssh2",
        timestamp="2026-05-01T12:00:00",
        timestamp_style="iso8601",
    )

    event = normalize_linux_ssh_record(
        record,
        LinuxSSHNormalizationConfig(year=1999, timezone=UTC),
    )

    assert event.timestamp == datetime(2026, 5, 1, 12, 0, tzinfo=UTC)


def test_severity_is_never_inferred() -> None:
    for message in (
        "Accepted password for alice from 192.0.2.10 port 22 ssh2",
        "Failed password for alice from 192.0.2.10 port 22 ssh2",
        "Invalid user eve from 203.0.113.9 port 22",
    ):
        event = normalize_linux_ssh_record(_record(message), UTC_YEAR)
        assert event.severity is None


def test_session_end_outcome_is_null() -> None:
    event = normalize_linux_ssh_record(
        _record("Disconnected from user alice 192.0.2.10 port 54321"),
        UTC_YEAR,
    )

    assert event.activity == "ssh_session_end"
    assert event.outcome is None


def test_event_id_is_deterministic_and_position_sensitive() -> None:
    message = "Accepted password for alice from 192.0.2.10 port 22 ssh2"

    first = normalize_linux_ssh_record(_record(message, record_number=1), UTC_YEAR)
    repeat = normalize_linux_ssh_record(_record(message, record_number=1), UTC_YEAR)
    second = normalize_linux_ssh_record(_record(message, record_number=2), UTC_YEAR)

    assert first.event_id == repeat.event_id
    assert first.event_id != second.event_id


def test_warning_source_fields_are_safe_metadata() -> None:
    event = normalize_linux_ssh_record(
        _record("Failed password for alice from not-an-ip port 22 ssh2"),
        LinuxSSHNormalizationConfig(),
    )

    assert {warning.code for warning in event.normalization_warnings} == {
        "timestamp_missing_year",
        "timestamp_missing_timezone",
        "invalid_ip_address",
    }
    assert all("not-an-ip" not in warning.message for warning in event.normalization_warnings)


def test_classic_timestamp_utc_overflow_is_a_warning_not_a_crash() -> None:
    record = _record(
        "Accepted password for alice from 192.0.2.10 port 22 ssh2",
        timestamp="Dec 31 23:59:59",
    )
    config = LinuxSSHNormalizationConfig(
        year=9999,
        timezone=timezone(-timedelta(hours=23, minutes=59)),
    )

    event = normalize_linux_ssh_record(record, config)

    assert event.timestamp is None
    assert _codes(event) == ["timestamp_invalid_format"]
