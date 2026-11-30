"""Tests for bounded binary line iteration."""

from __future__ import annotations

import io

import pytest

from soc_normalizer.parsers.lines import BoundedLine, OversizedLine, iter_bounded_lines


def _read(data: bytes, limit: int) -> list[BoundedLine | OversizedLine]:
    return list(iter_bounded_lines(io.BytesIO(data), max_bytes=limit))


def test_line_exactly_at_lf_limit_is_accepted() -> None:
    results = _read(b"abcde\n", 5)

    assert results == [BoundedLine(line_number=1, content=b"abcde")]


def test_line_exactly_at_crlf_limit_is_accepted() -> None:
    results = _read(b"abcde\r\n", 5)

    assert results == [BoundedLine(line_number=1, content=b"abcde")]


def test_one_byte_over_limit_is_oversized_and_next_line_continues() -> None:
    results = _read(b"abcdef\nnext\n", 5)

    assert results[0] == OversizedLine(line_number=1, limit_bytes=5, observed_bytes=6)
    assert results[1] == BoundedLine(line_number=2, content=b"next")


def test_crlf_over_limit_is_oversized() -> None:
    results = _read(b"abcdef\r\nnext\r\n", 5)

    assert results[0] == OversizedLine(line_number=1, limit_bytes=5, observed_bytes=6)
    assert results[1] == BoundedLine(line_number=2, content=b"next")


def test_large_oversized_line_is_discarded_and_resynchronizes() -> None:
    next_line = b'{"ok": true}'
    data = b"x" * 200_000 + b"\n" + next_line + b"\n"

    results = _read(data, 16)

    assert results[0] == OversizedLine(
        line_number=1,
        limit_bytes=16,
        observed_bytes=200_000,
    )
    assert results[1] == BoundedLine(line_number=2, content=next_line)


def test_multiple_oversized_lines_keep_physical_line_numbers() -> None:
    data = b"long-line-one\nok\nlong-line-two-long\nend\n"

    results = _read(data, 5)

    assert [type(result) for result in results] == [
        OversizedLine,
        BoundedLine,
        OversizedLine,
        BoundedLine,
    ]
    assert [result.line_number for result in results] == [1, 2, 3, 4]
    assert results[1] == BoundedLine(line_number=2, content=b"ok")
    assert results[3] == BoundedLine(line_number=4, content=b"end")


def test_blank_lines_are_returned_to_the_parser() -> None:
    results = _read(b"\n\r\nvalue\n", 10)

    assert results == [
        BoundedLine(line_number=1, content=b""),
        BoundedLine(line_number=2, content=b""),
        BoundedLine(line_number=3, content=b"value"),
    ]


def test_eof_line_at_or_over_limit() -> None:
    assert _read(b"abcde", 5) == [BoundedLine(line_number=1, content=b"abcde")]
    assert _read(b"abcdef", 5) == [OversizedLine(line_number=1, limit_bytes=5, observed_bytes=6)]


def test_trailing_cr_without_newline_is_treated_as_a_terminator() -> None:
    assert _read(b"abcde\r", 5) == [BoundedLine(line_number=1, content=b"abcde")]


def test_limit_counts_utf8_bytes_not_characters() -> None:
    accepted = "éé\n".encode()  # four content bytes
    oversized = "ééé\n".encode()  # six content bytes

    assert _read(accepted, 4) == [BoundedLine(line_number=1, content=accepted[:-1])]
    assert _read(oversized, 4) == [OversizedLine(line_number=1, limit_bytes=4, observed_bytes=6)]


@pytest.mark.parametrize("limit", [0, -1, 2_147_483_648])
def test_out_of_range_limit_is_rejected(limit: int) -> None:
    with pytest.raises(ValueError):
        _read(b"x\n", limit)
