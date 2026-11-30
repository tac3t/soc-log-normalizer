"""Bounded iteration over untrusted binary lines.

Python's normal file iteration reads a complete line before yielding it, so a
post-read length check does not bound memory. This reader caps the initial
allocation at ``max_bytes + 2`` and discards any excess in fixed-size chunks,
resynchronizing at the next newline. A physical line that exceeds the limit is
reported without retaining or returning its content.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from typing import BinaryIO, Final

from soc_normalizer.config import MAX_RECORD_BYTES_LIMIT

_DISCARD_CHUNK_BYTES: Final = 64 * 1024


@dataclass(frozen=True, slots=True)
class BoundedLine:
    """A complete physical line without its CR/LF terminator."""

    line_number: int
    content: bytes


@dataclass(frozen=True, slots=True)
class OversizedLine:
    """A physical line whose content exceeded the configured limit."""

    line_number: int
    limit_bytes: int
    observed_bytes: int


BoundedLineResult = BoundedLine | OversizedLine


def iter_bounded_lines(stream: BinaryIO, *, max_bytes: int) -> Iterator[BoundedLineResult]:
    """Yield physical lines without ever retaining more than the byte limit.

    ``max_bytes`` counts line content, excluding a trailing LF or CRLF. Reads use
    ``readline(max_bytes + 2)`` so a CRLF-terminated line at the limit is
    accepted. An oversized line's remaining bytes are consumed in 64 KiB chunks
    until the next newline or EOF, allowing later lines to continue. The
    ``observed_bytes`` value in :class:`OversizedLine` is a diagnostic count and
    may include a stray trailing CR at a chunk boundary.
    """

    if not 1 <= max_bytes <= MAX_RECORD_BYTES_LIMIT:
        raise ValueError(f"max_bytes must be between 1 and {MAX_RECORD_BYTES_LIMIT}")

    requested = max_bytes + 2
    line_number = 0

    while True:
        chunk = stream.readline(requested)
        if not chunk:
            return

        line_number += 1

        if chunk.endswith(b"\n"):
            content = chunk[:-1]
            if content.endswith(b"\r"):
                content = content[:-1]
            if len(content) <= max_bytes:
                yield BoundedLine(line_number=line_number, content=content)
            else:
                yield OversizedLine(
                    line_number=line_number,
                    limit_bytes=max_bytes,
                    observed_bytes=len(content),
                )
            continue

        content = chunk[:-1] if chunk.endswith(b"\r") else chunk

        if len(content) <= max_bytes:
            # A short read without a newline means EOF.
            yield BoundedLine(line_number=line_number, content=content)
            return

        observed_bytes = len(content)
        if len(chunk) == requested:
            observed_bytes += _discard_rest_of_line(stream)
        yield OversizedLine(
            line_number=line_number,
            limit_bytes=max_bytes,
            observed_bytes=observed_bytes,
        )


def _discard_rest_of_line(stream: BinaryIO) -> int:
    """Consume an oversized line's remainder and return discarded content bytes."""

    discarded = 0
    while True:
        chunk = stream.readline(_DISCARD_CHUNK_BYTES)
        if not chunk:
            return discarded
        if chunk.endswith(b"\n"):
            tail = chunk[:-1]
            if tail.endswith(b"\r"):
                tail = tail[:-1]
            return discarded + len(tail)
        discarded += len(chunk)
