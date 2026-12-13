# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab
# KEYSTONE13 · contributor: Korg (AI assistant)
"""FLUX 2.1 wire frames (FLX2, and FLX3 with the HMAC-SHA256 SIGNED flag), standalone.

This is a byte-exact implementation of the FLUX 2.1 value encoding and frame layout from
https://github.com/ZodiacDog/FLUX (docs/WIRE_FORMAT.md), so KEYSTONE13 needs no FLUX install.
The tests check it against FLUX's own golden vectors and, when `flux_protocol` is importable,
against the reference encoder. Pre-shared dictionaries and streaming sessions are not
implemented: such frames are rejected exactly as a FLUX decoder without a dictionary or session
rejects them (DICTIONARY_MISMATCH / SESSION_MISMATCH).
"""

from __future__ import annotations

import hashlib
import hmac
import struct
import zlib
from collections.abc import Callable
from typing import Any

MAGIC_V1 = b"FLX1"
MAGIC_V2 = b"FLX2"
MAGIC_V3 = b"FLX3"
FLAG_DICTIONARY = 0x01
FLAG_SESSION = 0x02
FLAG_SIGNED = 0x04
FLAGS_KNOWN = 0x07
TAG_SIZE = 32
MAX_DEPTH = 64
MAX_PAYLOAD = 64 * 1024 * 1024
INT_MIN = -(1 << 63)
INT_MAX = (1 << 63) - 1
U64_MAX = (1 << 64) - 1
_DOUBLE = struct.Struct("<d")
_U32 = struct.Struct("<I")

T_NULL, T_FALSE, T_TRUE, T_INT, T_FLOAT, T_STRING, T_BYTES, T_LIST, T_DICT, T_REF = range(10)

# error codes, numbered as in FLUX 2.1
BAD_MAGIC = 1
UNSUPPORTED_VERSION = 2
TOO_LARGE = 3
TRUNCATED = 4
TRAILING_BYTES = 5
CRC_MISMATCH = 6
DEPTH_EXCEEDED = 7
MALFORMED = 8
UNSUPPORTED_TYPE = 9
INT_OUT_OF_RANGE = 10
INVALID_STRING = 11
INVALID_KEY = 12
INVALID_MESSAGE_TYPE = 14
DICTIONARY_MISMATCH = 16
AUTH_REQUIRED = 17
AUTH_FAILED = 18
SESSION_MISMATCH = 19
UNSUPPORTED_FEATURE = 20
ERROR_NAMES = {BAD_MAGIC: "BAD_MAGIC", UNSUPPORTED_VERSION: "UNSUPPORTED_VERSION", TOO_LARGE: "TOO_LARGE",
               TRUNCATED: "TRUNCATED", TRAILING_BYTES: "TRAILING_BYTES", CRC_MISMATCH: "CRC_MISMATCH",
               DEPTH_EXCEEDED: "DEPTH_EXCEEDED", MALFORMED: "MALFORMED", UNSUPPORTED_TYPE: "UNSUPPORTED_TYPE",
               INT_OUT_OF_RANGE: "INT_OUT_OF_RANGE", INVALID_STRING: "INVALID_STRING", INVALID_KEY: "INVALID_KEY",
               INVALID_MESSAGE_TYPE: "INVALID_MESSAGE_TYPE",
               DICTIONARY_MISMATCH: "DICTIONARY_MISMATCH", AUTH_REQUIRED: "AUTH_REQUIRED",
               AUTH_FAILED: "AUTH_FAILED", SESSION_MISMATCH: "SESSION_MISMATCH",
               UNSUPPORTED_FEATURE: "UNSUPPORTED_FEATURE"}


class FluxError(ValueError):
    def __init__(self, code: int, message: str = "") -> None:
        super().__init__(f"{ERROR_NAMES.get(code, code)}: {message}" if message else ERROR_NAMES.get(code, str(code)))
        self.code = code


def frame_verdict(magic_state: int, length_state: int, oversize: int, crc_ok: int, payload_state: int,
                  auth_state: int = 0, context_state: int = 0) -> int:
    """FLUX 2.1 admission order: the first failing check wins."""
    if magic_state == 1:
        return BAD_MAGIC
    if magic_state == 2:
        return UNSUPPORTED_VERSION
    if magic_state >= 3:
        return UNSUPPORTED_FEATURE
    if oversize:
        return TOO_LARGE
    if length_state == 1:
        return TRUNCATED
    if length_state >= 2:
        return TRAILING_BYTES
    if auth_state == 1:
        return AUTH_REQUIRED
    if auth_state >= 2:
        return AUTH_FAILED
    if not crc_ok:
        return CRC_MISMATCH
    if context_state == 1:
        return DICTIONARY_MISMATCH
    if context_state >= 2:
        return SESSION_MISMATCH
    if payload_state == 1:
        return DEPTH_EXCEEDED
    if payload_state >= 2:
        return MALFORMED
    return 0


def _varint(out: bytearray, n: int) -> None:
    while n >= 0x80:
        out.append((n & 0x7F) | 0x80)
        n >>= 7
    out.append(n)


def _scan_varint(buf: bytes, i: int, end: int) -> tuple[int, int, int]:
    """-> (value, next index, status 0 ok / 1 truncated / 2 too long / 3 non-canonical)."""
    n = shift = 0
    for count in range(10):
        if i >= end:
            return 0, i, 1
        byte = buf[i]
        i += 1
        n |= (byte & 0x7F) << shift
        if byte < 0x80:
            if n > U64_MAX:
                return 0, i, 2
            if byte == 0 and count > 0:
                return n, i, 3
            return n, i, 0
        shift += 7
    return 0, i, 2


class _Encoder:
    def __init__(self) -> None:
        self.out = bytearray()
        self.table: dict[str, int] = {}

    def string(self, s: str) -> None:
        index = self.table.get(s)
        if index is not None:
            self.out.append(T_REF)
            _varint(self.out, index)
            return
        try:
            raw = s.encode("utf-8")
        except UnicodeEncodeError:
            raise FluxError(INVALID_STRING, "string is not valid Unicode") from None
        self.table[s] = len(self.table)
        self.out.append(T_STRING)
        _varint(self.out, len(raw))
        self.out += raw

    def value(self, v: Any, depth: int) -> None:
        out = self.out
        if v is None:
            out.append(T_NULL)
        elif v is True:
            out.append(T_TRUE)
        elif v is False:
            out.append(T_FALSE)
        elif isinstance(v, int):
            if not INT_MIN <= v <= INT_MAX:
                raise FluxError(INT_OUT_OF_RANGE, f"integer {v} is outside signed 64-bit range")
            v = int(v)
            out.append(T_INT)
            _varint(out, ((v << 1) ^ (v >> 63)) & U64_MAX)
        elif isinstance(v, float):
            out.append(T_FLOAT)
            out += _DOUBLE.pack(v)
        elif isinstance(v, str):
            self.string(v)
        elif isinstance(v, (bytes, bytearray, memoryview)):
            raw = bytes(v)
            out.append(T_BYTES)
            _varint(out, len(raw))
            out += raw
        elif isinstance(v, (list, tuple)):
            if depth >= MAX_DEPTH:
                raise FluxError(DEPTH_EXCEEDED, f"nesting deeper than {MAX_DEPTH}")
            out.append(T_LIST)
            _varint(out, len(v))
            for item in v:
                self.value(item, depth + 1)
        elif isinstance(v, dict):
            if depth >= MAX_DEPTH:
                raise FluxError(DEPTH_EXCEEDED, f"nesting deeper than {MAX_DEPTH}")
            out.append(T_DICT)
            _varint(out, len(v))
            for key, item in v.items():
                if not isinstance(key, str):
                    raise FluxError(INVALID_KEY, "dict keys must be strings")
                self.string(key)
                self.value(item, depth + 1)
        else:
            raise FluxError(UNSUPPORTED_TYPE, type(v).__name__)


def encode_payload(value: Any) -> bytes:
    enc = _Encoder()
    enc.value(value, 0)
    return bytes(enc.out)


def encode(value: Any, message_type: int = 0, *, key: bytes | None = None) -> bytes:
    """One value -> FLX2 frame, or FLX3 (flags = SIGNED) with a trailing HMAC-SHA256 tag when key is set."""
    if not 0 <= message_type <= 255:
        raise FluxError(INVALID_MESSAGE_TYPE, "message type must be 0-255")
    payload = encode_payload(value)
    if len(payload) > MAX_PAYLOAD:
        raise FluxError(TOO_LARGE, "payload above 64 MiB")
    if key is None:
        body = bytearray(MAGIC_V2)
        body.append(message_type)
        _varint(body, len(payload))
        body += payload
        return bytes(body) + _U32.pack(zlib.crc32(body))
    if not key:
        raise FluxError(AUTH_FAILED, "HMAC key must not be empty")
    out = bytearray(MAGIC_V3)
    out.append(message_type)
    out.append(FLAG_SIGNED)
    _varint(out, len(payload))
    out += payload
    out += _U32.pack(zlib.crc32(out))
    out += hmac.new(key, out, hashlib.sha256).digest()
    return bytes(out)


class _Fault(Exception):
    def __init__(self, kind: int, message: str) -> None:
        super().__init__(message)
        self.kind = kind  # 1 depth, 2 malformed


class _Reader:
    def __init__(self, buf: bytes, start: int, end: int) -> None:
        self.buf, self.i, self.end = buf, start, end
        self.table: list[str] = []

    def varint(self) -> int:
        n, self.i, status = _scan_varint(self.buf, self.i, self.end)
        if status == 1:
            raise _Fault(2, "truncated varint")
        if status == 2:
            raise _Fault(2, "varint longer than 64 bits")
        if status == 3:
            raise _Fault(2, "non-canonical varint")
        return n

    def take(self, n: int) -> bytes:
        if n > self.end - self.i:
            raise _Fault(2, "length runs past the end of the payload")
        out = self.buf[self.i:self.i + n]
        self.i += n
        return out

    def new_string(self) -> str:
        raw = self.take(self.varint())
        try:
            s = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise _Fault(2, "invalid UTF-8 in string") from None
        self.table.append(s)
        return s

    def ref(self) -> str:
        index = self.varint()
        if index >= len(self.table):
            raise _Fault(2, f"string reference {index} is not in the string table")
        return self.table[index]

    def value(self, depth: int) -> Any:
        if self.i >= self.end:
            raise _Fault(2, "truncated value")
        tag = self.buf[self.i]
        self.i += 1
        handler = _DECODERS.get(tag)
        if handler is None:
            raise _Fault(2, f"unknown type tag 0x{tag:02x}")
        return handler(self, depth)


def _d_list(r: _Reader, depth: int) -> Any:
    if depth >= MAX_DEPTH:
        raise _Fault(1, "nesting deeper than max_depth")
    n = r.varint()
    if n > r.end - r.i:
        raise _Fault(2, "list count exceeds the remaining payload")
    return [r.value(depth + 1) for _ in range(n)]


def _d_dict(r: _Reader, depth: int) -> Any:
    if depth >= MAX_DEPTH:
        raise _Fault(1, "nesting deeper than max_depth")
    n = r.varint()
    if n > (r.end - r.i) // 2:
        raise _Fault(2, "dict count exceeds the remaining payload")
    out: dict[str, Any] = {}
    for _ in range(n):
        if r.i >= r.end:
            raise _Fault(2, "truncated value")
        tag = r.buf[r.i]
        r.i += 1
        if tag == T_STRING:
            key = r.new_string()
        elif tag == T_REF:
            key = r.ref()
        else:
            raise _Fault(2, "dict key is not a string")
        if key in out:
            raise _Fault(2, f"duplicate dict key {key!r}")
        out[key] = r.value(depth + 1)
    return out


def _d_int(r: _Reader, depth: int) -> Any:
    z = r.varint()
    return (z >> 1) ^ -(z & 1)


_DECODERS: dict[int, Callable[[_Reader, int], Any]] = {
    T_NULL: lambda r, d: None,
    T_FALSE: lambda r, d: False,
    T_TRUE: lambda r, d: True,
    T_INT: _d_int,
    T_FLOAT: lambda r, d: _DOUBLE.unpack(r.take(8))[0],
    T_STRING: lambda r, d: r.new_string(),
    T_BYTES: lambda r, d: bytes(r.take(r.varint())),
    T_LIST: _d_list,
    T_DICT: _d_dict,
    T_REF: lambda r, d: r.ref(),
}


def decode(data: bytes, *, key: bytes | None = None, require_auth: bool | None = None) -> tuple[int, Any]:
    """Frame -> (message_type, value). With a key, unsigned frames are AUTH_REQUIRED by default."""
    buf = bytes(data)
    need_auth = (key is not None) if require_auth is None else require_auth
    magic_state = length_state = oversize = payload_state = 0
    version = message_type = flags = start = end = 0
    complete = False
    canon: str | None = None
    head = buf[:4]
    if head == MAGIC_V2:
        version = 2
    elif head == MAGIC_V3:
        version = 3
    elif head == MAGIC_V1:
        version = 1
    elif len(head) < 4 and (MAGIC_V2.startswith(head) or MAGIC_V1.startswith(head)):
        length_state = 1
    elif head[:3] == b"FLX":
        magic_state = 2
    else:
        magic_state = 1
    n = len(buf)
    while version and not magic_state and not length_state:  # one pass; 'break' ends the scan
        if n < 5:
            length_state = 1
            break
        message_type = buf[4]
        i = 5
        if version == 3:
            if n < 6:
                length_state = 1
                break
            flags = buf[5]
            i = 6
            if flags & ~FLAGS_KNOWN & 0xFF:
                magic_state = 3
                break
            if flags == 0:
                canon = "FLX3 frame with no flags"
            if flags & FLAG_DICTIONARY:
                if n < i + 4:
                    length_state = 1
                    break
                i += 4
            if flags & FLAG_SESSION:
                if n < i + 4:
                    length_state = 1
                    break
                _, i, status = _scan_varint(buf, i + 4, n)
                if status == 1:
                    length_state = 1
                    break
                if status == 2:
                    payload_state = 2
                    break
                if status == 3 and canon is None:
                    canon = "non-canonical session sequence number"
        length, start, status = _scan_varint(buf, i, n)
        if status == 1:
            length_state = 1
            break
        if status == 2 or length > MAX_PAYLOAD:
            oversize = 1
            break
        if status == 3 and canon is None:
            canon = "non-canonical payload length"
        if length == 0 and canon is None:
            canon = "empty payload"
        end = start + length
        total = end + 4 + (TAG_SIZE if flags & FLAG_SIGNED else 0)
        if n < total:
            length_state = 1
        elif n > total:
            length_state = 2
        else:
            complete = True
        break
    crc_ok, auth_state, context_state = 1, 0, 0
    if complete:
        if flags & FLAG_SIGNED:
            if not key or not hmac.compare_digest(hmac.new(key, buf[:end + 4], hashlib.sha256).digest(),
                                                  buf[end + 4:]):
                auth_state = 2
        elif need_auth:
            auth_state = 1
        covered = buf[:end] if version >= 2 else buf[start:end]
        crc_ok = int(zlib.crc32(covered) == _U32.unpack_from(buf, end)[0])
        if flags & FLAG_DICTIONARY:
            context_state = 1
        elif flags & FLAG_SESSION:
            context_state = 2
        if canon is not None:
            payload_state = 2
    verdict = frame_verdict(magic_state, length_state, oversize, crc_ok, payload_state, auth_state, context_state)
    if verdict:
        raise FluxError(verdict, canon if verdict == MALFORMED and canon else "")
    reader = _Reader(buf, start, end)
    try:
        value = reader.value(0)
        if reader.i != reader.end:
            raise _Fault(2, "unconsumed bytes after the value")
    except _Fault as fault:
        raise FluxError(DEPTH_EXCEEDED if fault.kind == 1 else MALFORMED, str(fault)) from None
    return message_type, value
