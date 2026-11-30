"""Tests for whole-document JSON parsing."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from soc_normalizer.parsers.json_parser import parse_json_file
from soc_normalizer.parsers.types import InputFileError, ParsedRecord
from soc_normalizer.schemas.errors import ErrorCategory


def _write_text(path: Path, content: str) -> Path:
    path.write_text(content, encoding="utf-8")
    return path


def _write_bytes(path: Path, content: bytes) -> Path:
    path.write_bytes(content)
    return path


def test_single_object_yields_one_record(tmp_path: Path) -> None:
    payload = {"message": "hello", "count": 1}
    path = _write_text(tmp_path / "event.json", json.dumps(payload))

    results = list(parse_json_file(path))

    assert len(results) == 1
    record = results[0]
    assert isinstance(record, ParsedRecord)
    assert record.record_number == 1
    assert record.line_number is None
    assert record.payload == payload


def test_array_yields_records_in_order(tmp_path: Path) -> None:
    payloads = [{"message": "first"}, {"message": "second"}]
    path = _write_text(tmp_path / "events.json", json.dumps(payloads))

    results = list(parse_json_file(path))

    records = [record for record in results if isinstance(record, ParsedRecord)]
    assert [record.payload for record in records] == payloads
    assert [record.record_number for record in records] == [1, 2]


def test_empty_array_yields_no_records(tmp_path: Path) -> None:
    path = _write_text(tmp_path / "events.json", "[]")

    assert list(parse_json_file(path)) == []


def test_malformed_json_raises_file_error_without_echoing_content(tmp_path: Path) -> None:
    marker = "synthetic-secret-marker"
    path = _write_text(tmp_path / "broken.json", f'{{"message": "{marker}"')

    with pytest.raises(InputFileError) as exc_info:
        list(parse_json_file(path))

    error = exc_info.value
    assert error.category is ErrorCategory.MALFORMED_JSON
    assert "malformed JSON" in error.message
    assert error.line_number == 1
    assert "column" in error.context
    assert marker not in error.message
    assert marker not in json.dumps(error.context)


@pytest.mark.parametrize("content", ["", "   ", "\n\t\r\n"])
def test_empty_documents_raise_empty_input(tmp_path: Path, content: str) -> None:
    path = _write_text(tmp_path / "empty.json", content)

    with pytest.raises(InputFileError) as exc_info:
        list(parse_json_file(path))

    assert exc_info.value.category is ErrorCategory.EMPTY_INPUT


def test_invalid_utf8_raises_invalid_encoding(tmp_path: Path) -> None:
    path = _write_bytes(tmp_path / "bad-encoding.json", b'{"message": "\xff"}')

    with pytest.raises(InputFileError) as exc_info:
        list(parse_json_file(path))

    error = exc_info.value
    assert error.category is ErrorCategory.INVALID_ENCODING
    assert "UTF-8" in error.message
    assert error.context == {"encoding": "utf-8"}


def test_utf8_bom_is_tolerated(tmp_path: Path) -> None:
    content = b'\xef\xbb\xbf{"message": "hello"}'
    path = _write_bytes(tmp_path / "bom.json", content)

    results = list(parse_json_file(path))

    assert len(results) == 1
    assert isinstance(results[0], ParsedRecord)
    assert results[0].payload == {"message": "hello"}


def test_scalar_root_is_emitted_for_validator(tmp_path: Path) -> None:
    path = _write_text(tmp_path / "scalar.json", json.dumps("hello"))

    results = list(parse_json_file(path))

    assert len(results) == 1
    assert isinstance(results[0], ParsedRecord)
    assert results[0].payload == "hello"


def test_duplicate_keys_are_rejected(tmp_path: Path) -> None:
    path = _write_text(tmp_path / "duplicate.json", '{"a": 1, "a": 2}')

    with pytest.raises(InputFileError) as exc_info:
        list(parse_json_file(path))

    error = exc_info.value
    assert error.category is ErrorCategory.MALFORMED_JSON
    assert "duplicate JSON object key 'a'" in error.message


@pytest.mark.parametrize("value", ["NaN", "Infinity", "-Infinity", "1e400"])
def test_non_finite_numbers_are_rejected(tmp_path: Path, value: str) -> None:
    path = _write_text(tmp_path / "nonfinite.json", f'{{"value": {value}}}')

    with pytest.raises(InputFileError) as exc_info:
        list(parse_json_file(path))

    assert exc_info.value.category is ErrorCategory.MALFORMED_JSON


def test_missing_file_is_unreadable(tmp_path: Path) -> None:
    with pytest.raises(InputFileError) as exc_info:
        list(parse_json_file(tmp_path / "missing.json"))

    assert exc_info.value.category is ErrorCategory.UNREADABLE_INPUT


def test_multiline_error_reports_decoder_line(tmp_path: Path) -> None:
    path = _write_text(tmp_path / "broken.json", '{\n  "a": 1,\n  "b": \n}\n')

    with pytest.raises(InputFileError) as exc_info:
        list(parse_json_file(path))

    assert exc_info.value.category is ErrorCategory.MALFORMED_JSON
    assert exc_info.value.line_number == 4


def test_unicode_content_is_preserved(tmp_path: Path) -> None:
    payload = {"message": "café 日本語 🔐"}
    path = _write_text(tmp_path / "unicode.json", json.dumps(payload, ensure_ascii=False))

    results = list(parse_json_file(path))

    assert isinstance(results[0], ParsedRecord)
    assert results[0].payload == payload
