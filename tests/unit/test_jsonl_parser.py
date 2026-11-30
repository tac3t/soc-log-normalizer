"""Tests for streaming JSON Lines parsing and record-level recovery."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from soc_normalizer.parsers.jsonl_parser import parse_jsonl_file
from soc_normalizer.parsers.types import InputFileError, ParsedRecord
from soc_normalizer.schemas.errors import ErrorCategory, ProcessingError


def _write_text(path: Path, content: str) -> Path:
    path.write_text(content, encoding="utf-8")
    return path


def _write_bytes(path: Path, content: bytes) -> Path:
    path.write_bytes(content)
    return path


def test_blank_lines_are_ignored_but_physical_lines_are_tracked(tmp_path: Path) -> None:
    content = "\n" + json.dumps({"n": 1}) + "\n   \n" + json.dumps({"n": 2}) + "\n"
    path = _write_text(tmp_path / "events.jsonl", content)

    results = list(parse_jsonl_file(path))

    assert len(results) == 2
    first, second = results
    assert isinstance(first, ParsedRecord)
    assert isinstance(second, ParsedRecord)
    assert (first.record_number, first.line_number) == (1, 2)
    assert (second.record_number, second.line_number) == (2, 4)


def test_malformed_line_reports_line_and_continues(tmp_path: Path) -> None:
    marker = "synthetic-do-not-leak-marker"
    content = (
        json.dumps({"n": 1}) + "\n" + '{"message": "' + marker + '"\n' + json.dumps({"n": 2}) + "\n"
    )
    path = _write_text(tmp_path / "events.jsonl", content)

    results = list(parse_jsonl_file(path))

    assert len(results) == 3
    assert isinstance(results[0], ParsedRecord)
    assert isinstance(results[1], ProcessingError)
    assert isinstance(results[2], ParsedRecord)

    error = results[1]
    assert error.category is ErrorCategory.MALFORMED_JSON
    assert error.record_number == 2
    assert error.line_number == 2
    assert "column" in error.context
    assert marker not in error.message
    assert marker not in json.dumps(error.context)
    assert results[2].record_number == 3
    assert results[2].line_number == 3


@pytest.mark.parametrize("line", ["null", '"scalar"', "[1, 2]", "true", "42"])
def test_non_object_one_line_records_are_parsed_for_validation(tmp_path: Path, line: str) -> None:
    path = _write_text(tmp_path / "events.jsonl", f"{line}\n")

    results = list(parse_jsonl_file(path))

    assert len(results) == 1
    assert isinstance(results[0], ParsedRecord)
    assert results[0].payload is not None or line == "null"


def test_invalid_utf8_line_reports_and_continues(tmp_path: Path) -> None:
    content = b'{"n": 1}\n{"message": "\xff"}\n{"n": 2}\n'
    path = _write_bytes(tmp_path / "events.jsonl", content)

    results = list(parse_jsonl_file(path))

    assert len(results) == 3
    error = results[1]
    assert isinstance(error, ProcessingError)
    assert error.category is ErrorCategory.INVALID_ENCODING
    assert error.record_number == 2
    assert error.line_number == 2
    assert "byte_offset" in error.context
    assert isinstance(results[2], ParsedRecord)


def test_duplicate_keys_report_error_and_continue(tmp_path: Path) -> None:
    content = '{"a": 1, "a": 2}\n{"n": 2}\n'
    path = _write_text(tmp_path / "events.jsonl", content)

    results = list(parse_jsonl_file(path))

    assert isinstance(results[0], ProcessingError)
    assert results[0].category is ErrorCategory.MALFORMED_JSON
    assert "duplicate JSON object key" in results[0].message
    assert isinstance(results[1], ParsedRecord)


def test_non_finite_number_reports_error_and_continues(tmp_path: Path) -> None:
    content = '{"value": NaN}\n{"n": 2}\n'
    path = _write_text(tmp_path / "events.jsonl", content)

    results = list(parse_jsonl_file(path))

    assert isinstance(results[0], ProcessingError)
    assert results[0].category is ErrorCategory.MALFORMED_JSON
    assert isinstance(results[1], ParsedRecord)


def test_bom_and_crlf_lines_are_handled(tmp_path: Path) -> None:
    content = b'\xef\xbb\xbf{"n": 1}\r\n{"n": 2}\r\n'
    path = _write_bytes(tmp_path / "events.jsonl", content)

    results = list(parse_jsonl_file(path))

    assert [record.payload for record in results if isinstance(record, ParsedRecord)] == [
        {"n": 1},
        {"n": 2},
    ]


@pytest.mark.parametrize("content", [b"", b"\n\r\n   \n"])
def test_empty_file_raises_empty_input(tmp_path: Path, content: bytes) -> None:
    path = _write_bytes(tmp_path / "empty.jsonl", content)

    with pytest.raises(InputFileError) as exc_info:
        list(parse_jsonl_file(path))

    assert exc_info.value.category is ErrorCategory.EMPTY_INPUT


def test_missing_file_is_unreadable(tmp_path: Path) -> None:
    with pytest.raises(InputFileError) as exc_info:
        list(parse_jsonl_file(tmp_path / "missing.jsonl"))

    assert exc_info.value.category is ErrorCategory.UNREADABLE_INPUT


def test_error_contains_source_path(tmp_path: Path) -> None:
    path = _write_text(tmp_path / "events.jsonl", "not-json\n")

    results = list(parse_jsonl_file(path))

    assert isinstance(results[0], ProcessingError)
    assert results[0].source == str(path)


def test_last_line_without_newline_is_parsed(tmp_path: Path) -> None:
    path = _write_text(tmp_path / "events.jsonl", '{"n": 1}\n{"n": 2}')

    results = list(parse_jsonl_file(path))

    assert len(results) == 2
    assert all(isinstance(result, ParsedRecord) for result in results)


def test_unicode_line_is_preserved(tmp_path: Path) -> None:
    payload = {"message": "café 日本語 🔐"}
    path = _write_text(tmp_path / "events.jsonl", json.dumps(payload, ensure_ascii=False) + "\n")

    results = list(parse_jsonl_file(path))

    assert isinstance(results[0], ParsedRecord)
    assert results[0].payload == payload


def test_oversized_line_reports_error_and_continues(tmp_path: Path) -> None:
    marker = "synthetic-oversize-marker"
    content = (
        json.dumps({"n": 1})
        + "\n"
        + json.dumps({"message": marker * 20})
        + "\n"
        + json.dumps({"n": 2})
        + "\n"
    )
    path = _write_text(tmp_path / "events.jsonl", content)

    results = list(parse_jsonl_file(path, max_record_bytes=80))

    assert len(results) == 3
    assert isinstance(results[0], ParsedRecord)
    error = results[1]
    assert isinstance(error, ProcessingError)
    assert error.category is ErrorCategory.RECORD_TOO_LARGE
    assert error.record_number == 2
    assert error.line_number == 2
    assert error.context["limit_bytes"] == 80
    assert error.context["observed_bytes"] > 80
    assert marker not in error.message
    assert marker not in json.dumps(error.context)
    assert isinstance(results[2], ParsedRecord)


def test_jsonl_line_exactly_at_byte_limit_is_parsed(tmp_path: Path) -> None:
    line = json.dumps({"message": "x" * 20}, separators=(",", ":"))
    limit = len(line.encode("utf-8"))
    path = _write_text(tmp_path / "events.jsonl", line + "\n")

    results = list(parse_jsonl_file(path, max_record_bytes=limit))

    assert len(results) == 1
    assert isinstance(results[0], ParsedRecord)
    assert results[0].payload == {"message": "x" * 20}


def test_utf8_multibyte_line_over_byte_limit_is_oversized(tmp_path: Path) -> None:
    line = json.dumps({"message": "ééé"}, ensure_ascii=False, separators=(",", ":"))
    limit = len(line.encode("utf-8")) - 1
    path = _write_text(tmp_path / "events.jsonl", line + "\n")

    results = list(parse_jsonl_file(path, max_record_bytes=limit))

    assert isinstance(results[0], ProcessingError)
    assert results[0].category is ErrorCategory.RECORD_TOO_LARGE
