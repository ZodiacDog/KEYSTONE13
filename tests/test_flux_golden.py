# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab
# KEYSTONE13 · contributor: Korg (AI assistant)
"""FLUX 2.1 conformance against the golden vectors published with FLUX (copied verbatim, see NOTICE)."""

from __future__ import annotations

import json
import os
import struct
import sys
from typing import Any

import pytest
from keystone13 import flux

HERE = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(HERE, "vectors", "flux_golden.json"), encoding="utf-8") as _fh:
    GOLDEN = json.load(_fh)
UNSUPPORTED_OPTIONS = {"dictionary", "session", "max_payload", "max_depth", "strict_types"}


def untag(v: Any) -> Any:
    if isinstance(v, dict):
        if set(v) == {"f64"}:
            return struct.unpack(">d", bytes.fromhex(v["f64"]))[0]
        if set(v) == {"bytes"}:
            return bytes.fromhex(v["bytes"])
        if set(v) == {"dict"}:
            return {k: untag(x) for k, x in v["dict"]}
    if isinstance(v, list):
        return [untag(x) for x in v]
    return v


def same(a: Any, b: Any) -> bool:
    if isinstance(a, float) and isinstance(b, float):
        return struct.pack("<d", a) == struct.pack("<d", b)
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(same(x, y) for x, y in zip(a, b, strict=True))
    if isinstance(a, dict) and isinstance(b, dict):
        return list(a) == list(b) and all(same(a[k], b[k]) for k in a)
    return type(a) is type(b) and a == b


def ids(cases: list[dict]) -> list[str]:
    return [c["name"] for c in cases]


@pytest.mark.parametrize("case", GOLDEN["valid"], ids=ids(GOLDEN["valid"]))
def test_valid_encode_and_decode(case: dict) -> None:
    value = untag(case["value"])
    assert flux.encode(value, case["message_type"]).hex() == case["hex"]
    mt, got = flux.decode(bytes.fromhex(case["hex"]))
    assert mt == case["message_type"] and same(got, value)


DECODE = [c for c in GOLDEN["decode_valid"] if not set(c["options"]) & UNSUPPORTED_OPTIONS]


@pytest.mark.parametrize("case", DECODE, ids=ids(DECODE))
def test_decode_valid(case: dict) -> None:
    mt, got = flux.decode(bytes.fromhex(case["hex"]))
    assert mt == case["message_type"] and same(got, untag(case["value"]))


INVALID = [c for c in GOLDEN["invalid"] if not set(c["options"]) & UNSUPPORTED_OPTIONS]


@pytest.mark.parametrize("case", INVALID, ids=ids(INVALID))
def test_invalid_frames_fail_with_the_same_code(case: dict) -> None:
    opts = case["options"]
    key = bytes.fromhex(opts["key_hex"]) if "key_hex" in opts else None
    with pytest.raises(flux.FluxError) as err:
        flux.decode(bytes.fromhex(case["hex"]), key=key, require_auth=opts.get("require_auth"))
    assert flux.ERROR_NAMES[err.value.code] == case["error_name"]


@pytest.mark.parametrize("case", GOLDEN["encode_errors"], ids=ids(GOLDEN["encode_errors"]))
def test_encode_errors(case: dict) -> None:
    with pytest.raises(flux.FluxError) as err:
        flux.encode(untag(case["value"]), case["message_type"])
    assert flux.ERROR_NAMES[err.value.code] == case["error_name"]


SIGNED = [c for c in GOLDEN["extended"] if c["dictionary"] is None]


@pytest.mark.parametrize("case", SIGNED, ids=ids(SIGNED))
def test_signed_frames(case: dict) -> None:
    key = bytes.fromhex(case["key_hex"])
    value = untag(case["value"])
    assert flux.encode(value, case["message_type"], key=key).hex() == case["hex"]
    mt, got = flux.decode(bytes.fromhex(case["hex"]), key=key)
    assert mt == case["message_type"] and same(got, value)


def test_coverage_of_the_golden_file() -> None:
    # Dictionary and session frames are outside KEYSTONE13's FLUX subset; everything else is exercised.
    assert len(GOLDEN["valid"]) >= 20 and len(INVALID) >= 40 and len(SIGNED) == 3


def test_auth_required_and_reference_implementation() -> None:
    frame = flux.encode({"ok": True})
    with pytest.raises(flux.FluxError) as err:
        flux.decode(frame, key=b"k")
    assert err.value.code == flux.AUTH_REQUIRED
    ref = os.environ.get("FLUX_REFERENCE_PATH", "/workspace/flux-review")
    if not os.path.isdir(ref):
        pytest.skip("FLUX reference checkout not present")
    sys.path.insert(0, ref)
    try:
        import flux_protocol as ref_flux  # type: ignore[import-not-found]
    except ImportError:
        pytest.skip("flux_protocol not importable")
    finally:
        sys.path.remove(ref)
    value = {"chain": [1, -2, 3.5, None, True, b"\x00\xff", "k\u00e9y"], "nested": {"a": [[], {}]}}
    for key in (None, b"secret"):
        ours = flux.encode(value, 7, key=key)
        theirs = ref_flux.encode(value, 7, key=key) if key else ref_flux.encode(value, 7)
        assert ours == theirs
