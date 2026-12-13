# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab
# KEYSTONE13 · contributor: Korg (AI assistant)
from __future__ import annotations

import math
import struct

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from keystone13 import codec, native, stats
from keystone13.vectors import SplitMix64

floats = st.floats(allow_nan=True, allow_infinity=True, width=64)


def test_summary_basics() -> None:
    s = stats.summarize_python([1.0, 2.0, 3.0, 4.0], -10, 10, 1e-12)
    assert (s.n, s.nan, s.posinf, s.neginf, s.out_of_bounds) == (4, 0, 0, 0, 0)
    assert s.mean == 2.5 and s.minimum == 1.0 and s.maximum == 4.0 and s.value_range == 3.0
    assert math.isclose(s.std, math.sqrt(1.25))
    assert s.finite
    bad = stats.summarize_python([math.nan, math.inf, -math.inf, 50.0, 1.0], -10, 10, 1e-12)
    assert (bad.nan, bad.posinf, bad.neginf, bad.out_of_bounds) == (1, 1, 1, 1)
    assert not bad.finite


def test_median_mad_and_helpers() -> None:
    assert stats.median_mad([1.0, 2.0, 3.0, 4.0, 100.0]) == (3.0, 1.0)
    assert stats.scale_tenths(5.04) == 50 and stats.scale_tenths(-5.06) == 50
    assert stats.scale_tenths(math.inf) == 255 and stats.scale_tenths(math.nan) == 255
    assert stats.percent(1.0, 4.0) == 25 and stats.percent(1.0, 0.0) == 255 and stats.percent(9.0, 1.0) == 255
    assert stats.robust_z(1.0, 0.0, 0.0, 0.5) == pytest.approx(0.6745 / 0.5)


def test_backend_switch() -> None:
    with pytest.raises(ValueError):
        stats.set_backend("gpu")
    stats.set_backend("python")
    assert stats.backend() == "python"
    stats.set_backend("auto")


@pytest.mark.skipif(not native.available(), reason="Rust accelerator not built")
@settings(max_examples=300, deadline=None)
@given(st.lists(floats, min_size=1, max_size=300))
def test_native_summary_is_bit_identical(values: list[float]) -> None:
    py = stats.summarize_python(values, -1e6, 1e6, 1e-12)
    counts, fl = native.summarize(values, -1e6, 1e6, 1e-12)
    rs = stats.BlockSummary(*counts, *fl)
    for name in py.__dataclass_fields__:
        a, b = getattr(py, name), getattr(rs, name)
        if isinstance(a, float):
            assert struct.pack("<d", a) == struct.pack("<d", b), name
        else:
            assert a == b, name


@pytest.mark.skipif(not native.available(), reason="Rust accelerator not built")
def test_native_summary_on_seeded_vectors() -> None:
    rng = SplitMix64(99)
    for dim in (1, 2, 7, 64, 1000):
        v = rng.vector(dim, 3.0, 0.1)
        counts, fl = native.summarize(v, -1e6, 1e6, 1e-12)
        assert stats.summarize_python(v, -1e6, 1e6, 1e-12) == stats.BlockSummary(*counts, *fl)


@settings(max_examples=300, deadline=None)
@given(st.binary(max_size=2000))
def test_rle_round_trip(data: bytes) -> None:
    enc = codec.rle_encode(data)
    assert codec.rle_decode(enc, len(data)) == data


@settings(max_examples=200, deadline=None)
@given(st.lists(floats, max_size=200))
def test_codec_round_trip_and_native_agreement(values: list[float]) -> None:
    payload = struct.pack(f"<{len(values)}d", *values)
    enc = codec.encode(payload, codec.CODEC_SRLE, use_native=False)
    assert codec.decode(enc, codec.CODEC_SRLE, len(payload), use_native=False) == payload
    assert codec.unshuffle(codec.shuffle(payload)) == payload
    if native.available():
        assert native.srle_encode(payload) == enc
        assert native.srle_decode(enc, len(payload)) == payload


def test_codec_runs_and_errors() -> None:
    assert codec.rle_encode(b"\x00" * 130) == b"\xff\x00"
    assert codec.rle_encode(b"\x00" * 131) == b"\xff\x00\x00\x00"
    assert codec.rle_encode(b"ab") == b"\x01ab"
    payload = struct.pack("<4d", 1.0, 1.0, 1.0, 1.0)
    assert len(codec.encode(payload, codec.CODEC_SRLE, use_native=False)) < len(payload)
    assert codec.encode(payload, codec.CODEC_RAW) == payload
    for bad, n in ((b"\x05ab", 6), (b"\x80", 3), (b"\x80\x01", 2), (b"\x00a", 5), (b"\x00ab", 2)):
        with pytest.raises(codec.CodecError):
            codec.rle_decode(bad, n)
    with pytest.raises(codec.CodecError):
        codec.encode(b"x", "zip")
    with pytest.raises(codec.CodecError):
        codec.decode(b"\x00\x00", codec.CODEC_SRLE, 3, use_native=False)
    with pytest.raises(codec.CodecError):
        codec.decode(b"abc", codec.CODEC_RAW, 4)
    if native.available():
        with pytest.raises(codec.CodecError):
            codec.decode(b"\x05ab", codec.CODEC_SRLE, 8, use_native=True)
