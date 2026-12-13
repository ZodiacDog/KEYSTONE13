# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab
# KEYSTONE13 · contributor: Korg (AI assistant)
"""k13-srle1: byte-shuffle + run-length codec for float64 payloads (docs/SPEC.md section 7).

The payload's eight byte planes are stored one after another (plane p holds byte p of every
value), so the sign/exponent bytes, which barely change between nearby values, sit together and
form long runs. The shuffled bytes are then run-length coded (a PackBits variant):

    control 0x00-0x7F  -> (control + 1) literal bytes follow
    control 0x80-0xFF  -> the next byte repeats (control - 0x80 + 3) times, 3..130

Runs are found greedily from the left. This is deterministic, so Python and Rust write identical
bytes. It is a narrow codec, not general-purpose compression: random 64-bit mantissas do not
compress, while low-precision data (for example float32 values widened to float64) compresses well.
"""

from __future__ import annotations

import re

from . import native

CODEC_RAW = "raw"
CODEC_SRLE = "k13-srle1"
CODECS = (CODEC_RAW, CODEC_SRLE)
_RUN = re.compile(rb"(.)\1{2,}", re.DOTALL)
MAX_RUN = 130
MAX_LITERAL = 128


class CodecError(ValueError):
    """Compressed data is malformed or does not decode to the declared length."""


def shuffle(data: bytes) -> bytes:
    if len(data) % 8:
        raise CodecError("float64 payload length must be a multiple of 8")
    return b"".join(data[p::8] for p in range(8))


def unshuffle(data: bytes) -> bytes:
    if len(data) % 8:
        raise CodecError("float64 payload length must be a multiple of 8")
    n = len(data) // 8
    out = bytearray(len(data))
    for p in range(8):
        out[p::8] = data[p * n:(p + 1) * n]
    return bytes(out)


def _literals(out: bytearray, chunk: bytes) -> None:
    for i in range(0, len(chunk), MAX_LITERAL):
        part = chunk[i:i + MAX_LITERAL]
        out.append(len(part) - 1)
        out += part


def rle_encode(data: bytes) -> bytes:
    out = bytearray()
    pending = 0  # start of bytes not yet written
    for match in _RUN.finditer(data):
        start, end = match.span()
        byte = data[start]
        length = end - start
        while length >= 3:
            run = min(length, MAX_RUN)
            if pending < start:
                _literals(out, data[pending:start])
            out.append(0x80 + run - 3)
            out.append(byte)
            start += run
            length -= run
            pending = start
        # 1-2 leftover bytes of a long run join the following literal bytes
    if pending < len(data):
        _literals(out, data[pending:])
    return bytes(out)


def rle_decode(data: bytes, expected: int) -> bytes:
    out = bytearray()
    i = 0
    n = len(data)
    while i < n:
        control = data[i]
        i += 1
        if control < 0x80:
            count = control + 1
            if i + count > n:
                raise CodecError("literal run is truncated")
            out += data[i:i + count]
            i += count
        else:
            if i >= n:
                raise CodecError("repeat run is truncated")
            out += bytes((data[i],)) * (control - 0x80 + 3)
            i += 1
        if len(out) > expected:
            raise CodecError("decoded data is longer than declared")
    if len(out) != expected:
        raise CodecError(f"decoded {len(out)} bytes, expected {expected}")
    return bytes(out)


def encode(payload: bytes, codec: str, *, use_native: bool = False) -> bytes:
    if codec == CODEC_RAW:
        return payload
    if codec != CODEC_SRLE:
        raise CodecError(f"unknown codec {codec!r}")
    if use_native and native.available():
        return native.srle_encode(payload)
    return rle_encode(shuffle(payload))


def decode(data: bytes, codec: str, length: int, *, use_native: bool = False) -> bytes:
    if codec == CODEC_RAW:
        if len(data) != length:
            raise CodecError(f"raw payload is {len(data)} bytes, expected {length}")
        return data
    if codec != CODEC_SRLE:
        raise CodecError(f"unknown codec {codec!r}")
    if length % 8:
        raise CodecError("float64 payload length must be a multiple of 8")
    if use_native and native.available():
        return native.srle_decode(data, length)
    return unshuffle(rle_decode(data, length))
