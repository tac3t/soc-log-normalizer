"""Tests for Linux SSH auth-log envelope parsing."""

from __future__ import annotations

from pathlib import Path

import pytest

from soc_normalizer.parsers.linux_ssh_parser import (
    LinuxSSHRecord,
    parse_linux_ssh_file,
)
from soc_normalizer.parsers.types import InputFileError
from soc_normalizer.schemas.errors import ErrorCategory, ProcessingError

CLASSIC_LINE = (
    "May  1 12:00:00 web-01 sshd[1001]: "
    "Accepted publickey for alice from 192.0.2.10 port 54321 ssh2"
)


def _write_text(path: Path, content: str) -> Path:
    path.write_text(content, encoding="utf-8")
    return path


def _write_bytes(path: Path, content: bytes) -> Path:
    path.write_bytes(content)
    return path


def test_classic_line_is_split_into_envelope_fields(tmp_path: Path) -> None:
    path = _write_text(tmp_path / "auth.log", CLASSIC_LINE + "\n")

    results = list(parse_linux_ssh_file(path))

    assert len(results) == 1
    record = results[0]
    assert isinstance(record, LinuxSSHRecord)
    assert record.record_number == 1
    assert record.line_number == 1
    assert record.raw_line == CLASSIC_LINE
    assert record.timestamp_text == "May  1 12:00:00"
    assert record.timestamp_style == "syslog"
    assert record.hostname == "web-01"
    assert record.program == "sshd"
    assert record.pid == 1001
    assert record.message == ("Accepted publickey for alice from 192.0.2.10 port 54321 ssh2")


@pytest.mark.parametrize(
    "timestamp",
    [
        "2026-05-01T12:00:00Z",
        "2026-05-01t12:00:00z",
        "2026-05-01 12:00:00+02:00",
        "2026-05-01T12:00:00.123Z",
        "2026-05-01T12:00:00+0000",
    ],
)
def test_iso_timestamp_prefixes_are_supported(tmp_path: Path, timestamp: str) -> None:
    line = (
        f"{timestamp} web-02 sshd[2001]: "
        "Accepted password for carol from 192.0.2.44 port 50122 ssh2"
    )
    path = _write_text(tmp_path / "auth.log", line + "\n")

    results = list(parse_linux_ssh_file(path))

    assert isinstance(results[0], LinuxSSHRecord)
    assert results[0].timestamp_text == timestamp
    assert results[0].timestamp_style == "iso8601"
    assert results[0].hostname == "web-02"
    assert results[0].program == "sshd"
    assert results[0].pid == 2001


def test_sshd_session_program_is_supported(tmp_path: Path) -> None:
    line = (
        "May  1 12:00:15 web-01 sshd-session[1004]: "
        "Disconnected from user alice 192.0.2.10 port 54321"
    )
    path = _write_text(tmp_path / "auth.log", line + "\n")

    results = list(parse_linux_ssh_file(path))

    assert isinstance(results[0], LinuxSSHRecord)
    assert results[0].program == "sshd-session"
    assert results[0].pid == 1004


def test_blank_lines_are_ignored_but_line_numbers_are_physical(tmp_path: Path) -> None:
    content = (
        "\n"
        + CLASSIC_LINE
        + "\n"
        + "   \n"
        + "May  1 12:00:05 web-01 sshd[1002]: Invalid user eve from 203.0.113.9\n"
    )
    path = _write_text(tmp_path / "auth.log", content)

    results = list(parse_linux_ssh_file(path))

    assert len(results) == 2
    first, second = results
    assert isinstance(first, LinuxSSHRecord)
    assert isinstance(second, LinuxSSHRecord)
    assert (first.record_number, first.line_number) == (1, 2)
    assert (second.record_number, second.line_number) == (2, 4)


def test_unsupported_program_reports_error_and_continues(tmp_path: Path) -> None:
    marker = "synthetic-unsupported-marker"
    content = (
        f"May  1 12:00:00 web-01 sudo[9]: synthetic {marker}\n"
        "May  1 12:00:05 web-01 sshd[1002]: Invalid user eve from 203.0.113.9\n"
    )
    path = _write_text(tmp_path / "auth.log", content)

    results = list(parse_linux_ssh_file(path))

    assert len(results) == 2
    error = results[0]
    assert isinstance(error, ProcessingError)
    assert error.category is ErrorCategory.UNSUPPORTED_EVENT
    assert error.record_number == 1
    assert error.line_number == 1
    assert error.context == {"program": "sudo"}
    assert marker not in error.message
    assert marker not in str(error.context)
    assert isinstance(results[1], LinuxSSHRecord)


def test_malformed_line_reports_error_and_continues(tmp_path: Path) -> None:
    marker = "synthetic-malformed-marker"
    content = (
        f"this is not a syslog line {marker}\n"
        "May  1 12:00:05 web-01 sshd[1002]: Invalid user eve from 203.0.113.9\n"
    )
    path = _write_text(tmp_path / "auth.log", content)

    results = list(parse_linux_ssh_file(path))

    assert len(results) == 2
    error = results[0]
    assert isinstance(error, ProcessingError)
    assert error.category is ErrorCategory.MALFORMED_LOG_LINE
    assert error.record_number == 1
    assert error.line_number == 1
    assert marker not in error.message
    assert marker not in str(error.context)
    assert isinstance(results[1], LinuxSSHRecord)


def test_invalid_utf8_line_reports_error_and_continues(tmp_path: Path) -> None:
    content = (
        b"May  1 12:00:00 web-01 sshd[1001]: Invalid user eve from 203.0.113.9\n"
        b"May  1 12:00:05 web-01 sshd[1002]: \xff\n"
        b"May  1 12:00:10 web-01 sshd[1003]: Invalid user mallory from 203.0.113.10\n"
    )
    path = _write_bytes(tmp_path / "auth.log", content)

    results = list(parse_linux_ssh_file(path))

    assert len(results) == 3
    error = results[1]
    assert isinstance(error, ProcessingError)
    assert error.category is ErrorCategory.INVALID_ENCODING
    assert error.record_number == 2
    assert error.line_number == 2
    assert isinstance(results[2], LinuxSSHRecord)


def test_bom_and_crlf_are_handled(tmp_path: Path) -> None:
    content = b"\xef\xbb\xbf" + CLASSIC_LINE.encode() + b"\r\n"
    path = _write_bytes(tmp_path / "auth.log", content)

    results = list(parse_linux_ssh_file(path))

    assert isinstance(results[0], LinuxSSHRecord)
    assert results[0].raw_line == CLASSIC_LINE


@pytest.mark.parametrize("content", [b"", b"\n  \r\n"])
def test_empty_file_raises_empty_input(tmp_path: Path, content: bytes) -> None:
    path = _write_bytes(tmp_path / "auth.log", content)

    with pytest.raises(InputFileError) as exc_info:
        list(parse_linux_ssh_file(path))

    assert exc_info.value.category is ErrorCategory.EMPTY_INPUT


def test_missing_file_is_unreadable(tmp_path: Path) -> None:
    with pytest.raises(InputFileError) as exc_info:
        list(parse_linux_ssh_file(tmp_path / "missing.log"))

    assert exc_info.value.category is ErrorCategory.UNREADABLE_INPUT


def test_error_contains_source_path(tmp_path: Path) -> None:
    path = _write_text(tmp_path / "auth.log", "not a log line\n")

    results = list(parse_linux_ssh_file(path))

    assert isinstance(results[0], ProcessingError)
    assert results[0].source == str(path)


def test_nanosecond_fraction_is_rejected_as_malformed(tmp_path: Path) -> None:
    line = (
        "2026-05-01T12:00:00.123456789Z web-02 sshd[2001]: "
        "Accepted password for carol from 192.0.2.44 port 22 ssh2"
    )
    path = _write_text(tmp_path / "auth.log", line + "\n")

    results = list(parse_linux_ssh_file(path))

    assert isinstance(results[0], ProcessingError)
    assert results[0].category is ErrorCategory.MALFORMED_LOG_LINE


def test_oversized_line_reports_error_and_continues(tmp_path: Path) -> None:
    marker = "synthetic-oversize-user"
    content = (
        "May  1 12:00:00 web-01 sshd[1]: Invalid user eve from 203.0.113.9\n"
        + f"May  1 12:00:05 web-01 sshd[2]: Invalid user {marker * 10} from 203.0.113.10\n"
        + "May  1 12:00:10 web-01 sshd[3]: Invalid user mallory from 203.0.113.11\n"
    )
    path = _write_text(tmp_path / "auth.log", content)

    results = list(parse_linux_ssh_file(path, max_record_bytes=80))

    assert len(results) == 3
    assert isinstance(results[0], LinuxSSHRecord)
    error = results[1]
    assert isinstance(error, ProcessingError)
    assert error.category is ErrorCategory.RECORD_TOO_LARGE
    assert error.record_number == 2
    assert error.line_number == 2
    assert error.context["limit_bytes"] == 80
    assert error.context["observed_bytes"] > 80
    assert marker not in error.message
    assert marker not in str(error.context)
    assert isinstance(results[2], LinuxSSHRecord)


def test_linux_ssh_line_exactly_at_byte_limit_is_parsed(tmp_path: Path) -> None:
    limit = len(CLASSIC_LINE.encode("utf-8"))
    path = _write_text(tmp_path / "auth.log", CLASSIC_LINE + "\n")

    results = list(parse_linux_ssh_file(path, max_record_bytes=limit))

    assert len(results) == 1
    assert isinstance(results[0], LinuxSSHRecord)
