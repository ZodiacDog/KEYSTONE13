# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab
# KEYSTONE13 · contributor: Korg (AI assistant)
"""DataBlock and its canonical header bytes (docs/SPEC.md section 3)."""

from __future__ import annotations

import struct
import sys
from array import array
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass

from . import crypto

HEADER_MAGIC = b"K13B\x01"
U32_MAX = (1 << 32) - 1
U64_MAX = (1 << 64) - 1
I64_MAX = (1 << 63) - 1
MAX_ID_BYTES = 255
MAX_META_ENTRIES = 64
MAX_META_VALUE = 65535
_LITTLE = sys.byteorder == "little"


class BlockError(ValueError):
    """A block field is out of range or not canonical."""


def payload_bytes(values: array[float] | Sequence[float] | Iterable[float]) -> bytes:
    """float64 values -> IEEE-754 little-endian bytes (bits kept exactly)."""
    arr = values if isinstance(values, array) and values.typecode == "d" else array("d", values)
    if not _LITTLE:  # pragma: no cover - big-endian hosts
        arr = array("d", arr)
        arr.byteswap()
    return arr.tobytes()


def payload_values(payload: bytes) -> array[float]:
    if len(payload) % 8:
        raise BlockError("payload length must be a multiple of 8")
    arr = array("d")
    arr.frombytes(payload)
    if not _LITTLE:  # pragma: no cover
        arr.byteswap()
    return arr


def canonical_metadata(metadata: Mapping[str, str] | Iterable[tuple[str, str]] | None) -> tuple[tuple[str, str], ...]:
    """Validate metadata and sort it by the UTF-8 bytes of each key."""
    if metadata is None:
        return ()
    items = list(metadata.items()) if isinstance(metadata, Mapping) else list(metadata)
    if len(items) > MAX_META_ENTRIES:
        raise BlockError(f"at most {MAX_META_ENTRIES} metadata entries")
    seen = set()
    out = []
    for key, value in items:
        if not isinstance(key, str) or not isinstance(value, str):
            raise BlockError("metadata keys and values must be strings")
        raw_key = _utf8(key, "metadata key")
        if not 1 <= len(raw_key) <= MAX_ID_BYTES:
            raise BlockError(f"metadata keys must be 1-{MAX_ID_BYTES} UTF-8 bytes")
        if len(_utf8(value, "metadata value")) > MAX_META_VALUE:
            raise BlockError(f"metadata values must be at most {MAX_META_VALUE} UTF-8 bytes")
        if key in seen:
            raise BlockError(f"duplicate metadata key {key!r}")
        seen.add(key)
        out.append((key, value))
    out.sort(key=lambda kv: kv[0].encode("utf-8"))
    return tuple(out)


def _utf8(text: str, what: str) -> bytes:
    try:
        return text.encode("utf-8")
    except UnicodeEncodeError:
        raise BlockError(f"{what} is not valid Unicode") from None


def check_fields(index: int, block_id: str, generation: int, timestamp_ns: int) -> None:
    for name, value, hi in (("index", index, U64_MAX), ("generation", generation, U32_MAX),
                            ("timestamp_ns", timestamp_ns, I64_MAX)):
        if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= hi:
            raise BlockError(f"{name} must be an integer in 0..{hi}")
    if not isinstance(block_id, str) or not 1 <= len(_utf8(block_id, "block_id")) <= MAX_ID_BYTES:
        raise BlockError(f"block_id must be 1-{MAX_ID_BYTES} UTF-8 bytes")


def header_bytes(index: int, block_id: str, generation: int, timestamp_ns: int, dim: int,
                 metadata: tuple[tuple[str, str], ...]) -> bytes:
    raw_id = block_id.encode("utf-8")
    out = bytearray(HEADER_MAGIC)
    out += struct.pack("<QIQI", index, generation, timestamp_ns, dim)
    out += struct.pack("<H", len(raw_id)) + raw_id
    out += struct.pack("<H", len(metadata))
    for key, value in metadata:
        raw_key, raw_value = key.encode("utf-8"), value.encode("utf-8")
        out += struct.pack("<H", len(raw_key)) + raw_key + struct.pack("<I", len(raw_value)) + raw_value
    return bytes(out)


@dataclass(frozen=True)
class DataBlock:
    """One signed block. `payload` is the float64 vector as little-endian bytes."""

    index: int
    block_id: str
    generation: int
    timestamp_ns: int
    metadata: tuple[tuple[str, str], ...]
    payload: bytes
    prev_hash: bytes
    block_hash: bytes
    hmac_tag: bytes

    @property
    def dim(self) -> int:
        return len(self.payload) // 8

    @property
    def values(self) -> array[float]:
        return payload_values(self.payload)

    def header(self) -> bytes:
        return header_bytes(self.index, self.block_id, self.generation, self.timestamp_ns, self.dim,
                            self.metadata)

    def compute_hash(self) -> bytes:
        return crypto.sha256(self.header() + self.payload)

    def merkle_leaf(self, position: int) -> bytes:
        return crypto.merkle_leaf(position, self.block_hash, self.hmac_tag)
