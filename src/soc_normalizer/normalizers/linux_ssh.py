"""Normalization profile for Linux OpenSSH authentication log records.

Activity and outcome mappings are deliberately explicit and narrow:

* ``Accepted …`` → ``ssh_login`` / ``success``
* ``Failed …``, ``Invalid user …``, maximum-attempts messages →
  ``ssh_login`` / ``failure``
* connection-closed / disconnect messages → ``ssh_session_end`` / ``null``
  (the available source text does not establish a security outcome)
* unrecognized sshd messages → no activity/outcome, plus a warning

Severity is never inferred. Source text, host, program, PID, and the original
whole line are retained in ``raw_event``.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from datetime import UTC, datetime, tzinfo
from typing import Final, NamedTuple

from soc_normalizer.config import SCHEMA_VERSION
from soc_normalizer.normalizers.event_normalizer import generate_event_id
from soc_normalizer.normalizers.timestamps import (
    InvalidTimestampFormatError,
    NaiveTimestampError,
    parse_iso8601_timestamp,
)
from soc_normalizer.parsers.linux_ssh_parser import LinuxSSHRecord
from soc_normalizer.schemas.events import (
    Actor,
    Endpoint,
    NormalizationWarning,
    NormalizedEvent,
)

SOURCE_NAME: Final = "linux-ssh"
LOG_FORMAT: Final = "linux-ssh-auth-v1"

_ACCEPTED = re.compile(
    r"^Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+)"
    r"(?: port \d+)?(?: .*)?$"
)
_FAILED_INVALID_USER = re.compile(
    r"^Failed (?P<method>\S+) for invalid user (?P<user>\S+) from (?P<ip>\S+)"
    r"(?: port \d+)?(?: .*)?$"
)
_FAILED = re.compile(
    r"^Failed (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+)"
    r"(?: port \d+)?(?: .*)?$"
)
_INVALID_USER = re.compile(r"^Invalid user (?P<user>\S+) from (?P<ip>\S+)(?: port \d+)?(?: .*)?$")
_MAX_ATTEMPTS = re.compile(
    r"^error: maximum authentication attempts exceeded for (?P<user>\S+) "
    r"from (?P<ip>\S+)(?: port \d+)?(?: .*)?$"
)
_CLOSED_WITH_USER = re.compile(
    r"^Connection closed by (?:authenticating user|user) (?P<user>\S+) "
    r"(?P<ip>\S+) port \d+(?: .*)?$"
)
_CLOSED_BY = re.compile(r"^Connection closed by (?P<ip>\S+) port \d+(?: .*)?$")
_DISCONNECTED = re.compile(
    r"^Disconnected from (?:user (?P<user>\S+) )?(?P<ip>\S+) port \d+(?: .*)?$"
)
_RECEIVED_DISCONNECT = re.compile(
    r"^Received disconnect from (?P<ip>\S+) port \d+(?::\d+)?(?::.*)?$"
)

_SYSLOG_TIMESTAMP = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<hour>\d{2}):(?P<minute>\d{2}):(?P<second>\d{2})$"
)
_MONTHS: Final = {
    "Jan": 1,
    "Feb": 2,
    "Mar": 3,
    "Apr": 4,
    "May": 5,
    "Jun": 6,
    "Jul": 7,
    "Aug": 8,
    "Sep": 9,
    "Oct": 10,
    "Nov": 11,
    "Dec": 12,
}


@dataclass(frozen=True, slots=True)
class LinuxSSHNormalizationConfig:
    """Explicit settings for timestamps that lack year and/or offset."""

    year: int | None = None
    timezone: tzinfo | None = None


class _MessageMapping(NamedTuple):
    activity: str
    outcome: str | None
    user: str | None
    source_ip: str | None


_PATTERNS: Final = (
    (_ACCEPTED, "ssh_login", "success"),
    (_FAILED_INVALID_USER, "ssh_login", "failure"),
    (_FAILED, "ssh_login", "failure"),
    (_INVALID_USER, "ssh_login", "failure"),
    (_MAX_ATTEMPTS, "ssh_login", "failure"),
    (_CLOSED_WITH_USER, "ssh_session_end", None),
    (_CLOSED_BY, "ssh_session_end", None),
    (_DISCONNECTED, "ssh_session_end", None),
    (_RECEIVED_DISCONNECT, "ssh_session_end", None),
)


def normalize_linux_ssh_record(
    record: LinuxSSHRecord,
    config: LinuxSSHNormalizationConfig,
) -> NormalizedEvent:
    """Normalize one parsed Linux SSH auth record."""

    warnings: list[NormalizationWarning] = []
    timestamp = _normalize_timestamp(record, config, warnings)
    mapping = _map_message(record.message)

    activity: str | None = None
    outcome: str | None = None
    actor: Actor | None = None
    source_endpoint: Endpoint | None = None

    if mapping is None:
        _add_warning(
            warnings,
            code="unrecognized_sshd_event",
            field="activity",
            message=(
                "sshd message did not match a supported authentication event; "
                "activity and outcome were left null."
            ),
            source_field="message",
        )
    else:
        activity = mapping.activity
        outcome = mapping.outcome
        if mapping.user is not None:
            actor = Actor(user_name=mapping.user)
        source_endpoint = _normalize_endpoint(mapping.source_ip, warnings)

    raw_event: dict[str, object] = {
        "log_format": LOG_FORMAT,
        "raw_line": record.raw_line,
        "timestamp": record.timestamp_text,
        "timestamp_style": record.timestamp_style,
        "hostname": record.hostname,
        "program": record.program,
        "pid": record.pid,
        "message": record.message,
    }

    return NormalizedEvent(
        event_id=generate_event_id(raw_event, record.record_number),
        schema_version=SCHEMA_VERSION,
        timestamp=timestamp,
        timestamp_original=record.timestamp_text,
        event_source=SOURCE_NAME,
        category="authentication",
        activity=activity,
        outcome=outcome,
        severity=None,
        actor=actor,
        source_endpoint=source_endpoint,
        destination_endpoint=None,
        host=record.hostname,
        message=record.message,
        raw_event=raw_event,
        normalization_warnings=warnings,
    )


def _map_message(message: str) -> _MessageMapping | None:
    for pattern, activity, outcome in _PATTERNS:
        match = pattern.match(message)
        if match is not None:
            groups = match.groupdict()
            return _MessageMapping(
                activity=activity,
                outcome=outcome,
                user=groups.get("user"),
                source_ip=groups.get("ip"),
            )
    return None


def _normalize_endpoint(
    source_ip: str | None,
    warnings: list[NormalizationWarning],
) -> Endpoint | None:
    if source_ip is None:
        return None
    try:
        canonical_ip = str(ipaddress.ip_address(source_ip))
    except ValueError:
        _add_warning(
            warnings,
            code="invalid_ip_address",
            field="source_endpoint.ip",
            message=(
                "source_endpoint.ip is not a valid IPv4 or IPv6 address; "
                "the endpoint was not populated."
            ),
            source_field="message",
        )
        return None
    return Endpoint(ip=canonical_ip)


def _normalize_timestamp(
    record: LinuxSSHRecord,
    config: LinuxSSHNormalizationConfig,
    warnings: list[NormalizationWarning],
) -> datetime | None:
    if record.timestamp_style == "iso8601":
        return _normalize_iso_timestamp(record, config, warnings)
    return _normalize_syslog_timestamp(record, config, warnings)


def _normalize_iso_timestamp(
    record: LinuxSSHRecord,
    config: LinuxSSHNormalizationConfig,
    warnings: list[NormalizationWarning],
) -> datetime | None:
    try:
        return parse_iso8601_timestamp(
            record.timestamp_text,
            assumed_timezone=config.timezone,
        )
    except NaiveTimestampError:
        _add_warning(
            warnings,
            code="timestamp_missing_timezone",
            field="timestamp",
            message=(
                "Timestamp has no UTC offset; pass --timezone to normalize it, "
                "or the normalized timestamp remains null."
            ),
            source_field="timestamp",
        )
    except InvalidTimestampFormatError:
        _add_warning(
            warnings,
            code="timestamp_invalid_format",
            field="timestamp",
            message="Timestamp is not valid ISO 8601 and was not normalized.",
            source_field="timestamp",
        )
    return None


def _normalize_syslog_timestamp(
    record: LinuxSSHRecord,
    config: LinuxSSHNormalizationConfig,
    warnings: list[NormalizationWarning],
) -> datetime | None:
    match = _SYSLOG_TIMESTAMP.match(record.timestamp_text)
    if match is None:
        _add_warning(
            warnings,
            code="timestamp_invalid_format",
            field="timestamp",
            message="Classic syslog timestamp could not be parsed.",
            source_field="timestamp",
        )
        return None

    month = _MONTHS.get(match.group("month"))
    if month is None:
        _add_warning(
            warnings,
            code="timestamp_invalid_format",
            field="timestamp",
            message="Classic syslog timestamp has an unknown month.",
            source_field="timestamp",
        )
        return None

    if config.year is None:
        _add_warning(
            warnings,
            code="timestamp_missing_year",
            field="timestamp",
            message=(
                "Classic syslog timestamp has no year; pass --year to normalize it, "
                "or the normalized timestamp remains null."
            ),
            source_field="timestamp",
        )
    if config.timezone is None:
        _add_warning(
            warnings,
            code="timestamp_missing_timezone",
            field="timestamp",
            message=(
                "Classic syslog timestamp has no UTC offset; pass --timezone to "
                "normalize it, or the normalized timestamp remains null."
            ),
            source_field="timestamp",
        )
    if config.year is None or config.timezone is None:
        return None

    try:
        parsed = datetime(
            year=config.year,
            month=month,
            day=int(match.group("day")),
            hour=int(match.group("hour")),
            minute=int(match.group("minute")),
            second=int(match.group("second")),
            tzinfo=config.timezone,
        )
    except (ValueError, OverflowError):
        _add_warning(
            warnings,
            code="timestamp_invalid_format",
            field="timestamp",
            message="Classic syslog timestamp contains an invalid date or time.",
            source_field="timestamp",
        )
        return None

    try:
        return parsed.astimezone(UTC)
    except (ValueError, OverflowError):
        _add_warning(
            warnings,
            code="timestamp_invalid_format",
            field="timestamp",
            message="Classic syslog timestamp cannot be converted to UTC.",
            source_field="timestamp",
        )
        return None


def _add_warning(
    warnings: list[NormalizationWarning],
    *,
    code: str,
    field: str,
    message: str,
    source_field: str | None = None,
) -> None:
    warnings.append(
        NormalizationWarning(
            code=code,
            field=field,
            message=message,
            source_field=source_field,
        )
    )
