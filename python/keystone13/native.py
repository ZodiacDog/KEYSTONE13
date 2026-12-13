# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab
# KEYSTONE13 · contributor: Korg (AI assistant)
"""Optional Rust accelerator loaded with ctypes (`libkeystone13.so` from `rust/`).

Search order: $K13_NATIVE_LIB, then rust/target/release next to the source tree, then this package
directory. Set K13_NO_NATIVE=1 to never load it. Everything works without it; the parity tests
check that both backends return bit-identical results.
"""

from __future__ import annotations

import ctypes
import os
import sys
from array import array
from collections.abc import Sequence
from typing import Any

ABI_VERSION = 1
_NAMES = {"linux": "libkeystone13.so", "darwin": "libkeystone13.dylib", "win32": "keystone13.dll"}
_LIB: Any = None
_ERROR: str | None = None
_TRIED = False


def _candidates() -> list[str]:
    name = _NAMES.get(sys.platform, "libkeystone13.so")
    here = os.path.dirname(os.path.abspath(__file__))
    root = os.path.dirname(os.path.dirname(here))
    out = []
    env = os.environ.get("K13_NATIVE_LIB")
    if env:
        out.append(env)
    out.append(os.path.join(root, "rust", "target", "release", name))
    out.append(os.path.join(here, name))
    return out


def _load() -> Any:
    global _LIB, _ERROR, _TRIED
    if _TRIED:
        return _LIB
    _TRIED = True
    if os.environ.get("K13_NO_NATIVE") == "1":
        _ERROR = "disabled by K13_NO_NATIVE=1"
        return None
    errors = []
    for path in _candidates():
        if not os.path.isfile(path):
            continue
        try:
            lib = ctypes.CDLL(path)
        except OSError as exc:
            errors.append(f"{path}: {exc}")
            continue
        try:
            lib.k13_abi_version.restype = ctypes.c_uint32
            if lib.k13_abi_version() != ABI_VERSION:
                errors.append(f"{path}: ABI version mismatch")
                continue
            _bind(lib)
        except AttributeError as exc:
            errors.append(f"{path}: {exc}")
            continue
        _LIB = lib
        _ERROR = None
        return lib
    _ERROR = "; ".join(errors) if errors else "libkeystone13 not found (build rust/ with cargo build --release)"
    return None


def _bind(lib: Any) -> None:
    f64p = ctypes.POINTER(ctypes.c_double)
    u64p = ctypes.POINTER(ctypes.c_uint64)
    u8p = ctypes.POINTER(ctypes.c_uint8)
    lib.k13_summarize.argtypes = [f64p, ctypes.c_size_t, ctypes.c_double, ctypes.c_double, ctypes.c_double,
                                  u64p, f64p]
    lib.k13_summarize.restype = ctypes.c_int32
    lib.k13_srle_bound.argtypes = [ctypes.c_size_t]
    lib.k13_srle_bound.restype = ctypes.c_size_t
    lib.k13_srle_encode.argtypes = [u8p, ctypes.c_size_t, u8p, ctypes.c_size_t]
    lib.k13_srle_encode.restype = ctypes.c_int64
    lib.k13_srle_decode.argtypes = [u8p, ctypes.c_size_t, u8p, ctypes.c_size_t]
    lib.k13_srle_decode.restype = ctypes.c_int64


def available() -> bool:
    return _load() is not None


def load_error() -> str | None:
    _load()
    return _ERROR


def library_path() -> str | None:
    lib = _load()
    return None if lib is None else str(lib._name)


def _require() -> Any:
    lib = _load()
    if lib is None:
        raise RuntimeError(f"native backend unavailable: {_ERROR}")
    return lib


def _as_doubles(values: array[float] | Sequence[float]) -> array[float]:
    if isinstance(values, array) and values.typecode == "d":
        return values
    return array("d", values)


def summarize(values: array[float] | Sequence[float], value_min: float, value_max: float,
              mad_floor: float) -> tuple[tuple[int, ...], tuple[float, ...]]:
    lib = _require()
    data = _as_doubles(values)
    n = len(data)
    counts = (ctypes.c_uint64 * 5)()
    floats = (ctypes.c_double * 6)()
    if n:
        addr, _ = data.buffer_info()
        ptr = ctypes.cast(addr, ctypes.POINTER(ctypes.c_double))
    else:
        ptr = ctypes.POINTER(ctypes.c_double)()  # NULL; Rust accepts it only with n == 0
    status = lib.k13_summarize(ptr, n, value_min, value_max, mad_floor, counts, floats)
    if status != 0:
        raise RuntimeError(f"k13_summarize failed with status {status}")
    return tuple(int(c) for c in counts), tuple(float(f) for f in floats)


def _buffer(data: bytes) -> Any:
    return (ctypes.c_uint8 * max(len(data), 1)).from_buffer_copy(data or b"\0")


def srle_encode(payload: bytes) -> bytes:
    lib = _require()
    if len(payload) % 8:
        raise ValueError("float64 payload length must be a multiple of 8")
    cap = lib.k13_srle_bound(len(payload))
    out = (ctypes.c_uint8 * max(cap, 1))()
    written = lib.k13_srle_encode(_buffer(payload), len(payload), out, cap)
    if written < 0:
        raise RuntimeError(f"k13_srle_encode failed with status {written}")
    return bytes(out[:written])


def srle_decode(data: bytes, length: int) -> bytes:
    from .codec import CodecError

    lib = _require()
    out = (ctypes.c_uint8 * max(length, 1))()
    written = lib.k13_srle_decode(_buffer(data), len(data), out, length)
    if written < 0:
        raise CodecError(f"k13-srle1 data is malformed (native status {written})")
    return bytes(out[:written])
