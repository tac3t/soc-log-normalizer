"""Tests for explicit timezone configuration parsing."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, tzinfo

import pytest

from soc_normalizer.normalizers.timezones import TimezoneConfigError, parse_timezone


@pytest.mark.parametrize("value", ["UTC", "utc", "Z", "z"])
def test_utc_aliases(value: str) -> None:
    tz = parse_timezone(value)

    assert tz.utcoffset(datetime(2026, 1, 1)) == timedelta(0)


@pytest.mark.parametrize(
    ("value", "expected_offset"),
    [
        ("+02:00", timedelta(hours=2)),
        ("-05:30", -timedelta(hours=5, minutes=30)),
        ("+00:00", timedelta(0)),
    ],
)
def test_fixed_offsets(value: str, expected_offset: timedelta) -> None:
    tz: tzinfo = parse_timezone(value)

    assert tz.utcoffset(datetime(2026, 1, 1)) == expected_offset


@pytest.mark.parametrize(
    "value",
    ["   ", "local", "+24:00", "-24:00", "+02:60", "+2:00", "Not/AZone"],
)
def test_invalid_timezones_raise_safe_errors(value: str) -> None:
    with pytest.raises(TimezoneConfigError) as exc_info:
        parse_timezone(value)

    assert value not in str(exc_info.value)


def test_empty_timezone_is_rejected() -> None:
    with pytest.raises(TimezoneConfigError):
        parse_timezone("")


def test_iana_zone_name_is_supported_when_tzdata_is_available() -> None:
    try:
        tz = parse_timezone("America/New_York")
    except TimezoneConfigError:
        pytest.skip("system IANA timezone data is unavailable")

    assert tz.utcoffset(datetime(2026, 1, 1)) == -timedelta(hours=5)
    assert tz.utcoffset(datetime(2026, 7, 1)) == -timedelta(hours=4)


def test_utc_is_timezone_utc() -> None:
    assert parse_timezone("UTC") is UTC
