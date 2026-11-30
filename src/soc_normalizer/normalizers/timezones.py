"""Explicit timezone configuration for source adapters.

Timezone selection is never implicit. The JSON/JSONL normalizer does not use
this module; the Linux SSH adapter uses it only when the operator supplies
``--timezone`` for timestamps that carry no offset.
"""

from __future__ import annotations

import re
from datetime import UTC, timedelta, timezone, tzinfo
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError


class TimezoneConfigError(ValueError):
    """The configured timezone is invalid or unsupported."""


_OFFSET_PATTERN = re.compile(r"^(?P<sign>[+-])(?P<hours>\d{2}):(?P<minutes>\d{2})$")


def parse_timezone(value: str) -> tzinfo:
    """Parse ``UTC``/``Z``, a fixed ``±HH:MM`` offset, or an IANA zone name.

    The returned object is suitable for attaching to a naive datetime only when
    the operator explicitly requested it. Invalid input raises
    :class:`TimezoneConfigError` with a fixed, non-echoing message.
    """

    text = value.strip()
    if not text:
        raise TimezoneConfigError("timezone must not be empty")

    if text.upper() in {"UTC", "Z"}:
        return UTC

    match = _OFFSET_PATTERN.fullmatch(text)
    if match is not None:
        hours = int(match.group("hours"))
        minutes = int(match.group("minutes"))
        if hours > 23 or minutes > 59:
            raise TimezoneConfigError("timezone offset is out of range")
        offset = timedelta(hours=hours, minutes=minutes)
        if match.group("sign") == "-":
            offset = -offset
        try:
            return timezone(offset)
        except ValueError as exc:
            raise TimezoneConfigError("timezone offset is out of range") from exc

    try:
        return ZoneInfo(text)
    except (ZoneInfoNotFoundError, ValueError) as exc:
        raise TimezoneConfigError(
            "unknown timezone; use UTC, Z, a ±HH:MM offset, or an IANA zone name"
        ) from exc
