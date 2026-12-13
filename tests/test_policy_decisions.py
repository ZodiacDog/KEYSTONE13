# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab
# KEYSTONE13 · contributor: Korg (AI assistant)
from __future__ import annotations

import dataclasses
import itertools
import math

import pytest
from keystone13 import decisions as d
from keystone13.policy import POLICY_SIZE, PolicyError, VerificationPolicy


def test_canonical_layout_and_round_trip() -> None:
    p = VerificationPolicy(dim=64)
    raw = p.canonical_bytes()
    assert len(raw) == POLICY_SIZE == 74
    assert raw.startswith(b"K13POLICY\x01")
    assert VerificationPolicy.from_canonical(raw) == p
    assert len(p.digest()) == 32
    assert VerificationPolicy(dim=64, z_limit_t=51).digest() != p.digest()
    assert VerificationPolicy.from_dict(p.to_dict()) == p


@pytest.mark.parametrize("change", [
    {"dim": 0}, {"dim": True}, {"z_limit_t": 255}, {"z_limit_t": 2.5}, {"collapse_pct": 0}, {"baseline_blocks": 2},
    {"quarantine_strikes": 4}, {"reject_constant": 2}, {"value_min": 5.0, "value_max": 5.0},
    {"value_max": math.inf}, {"mad_floor": 0.0}, {"mad_floor": "x"}, {"drift_window": 0},
])
def test_policy_validation(change: dict) -> None:
    args = {"dim": 8, **change}
    with pytest.raises(PolicyError):
        VerificationPolicy(**args)


def test_policy_is_frozen_and_rejects_unknown_fields() -> None:
    p = VerificationPolicy(dim=8)
    with pytest.raises(dataclasses.FrozenInstanceError):
        p.z_limit_t = 254  # type: ignore[misc]
    with pytest.raises(PolicyError):
        VerificationPolicy.from_dict({"dim": 8, "bogus": 1})
    with pytest.raises(PolicyError):
        VerificationPolicy.from_canonical(b"nope")
    raw = bytearray(p.canonical_bytes())
    raw[10:14] = (0).to_bytes(4, "little")
    with pytest.raises(PolicyError):
        VerificationPolicy.from_canonical(bytes(raw))


def test_verdict_matrix_is_total_and_ordered() -> None:
    for n, q, c, s, t in itertools.product((0, 1), repeat=5):
        v = d.kagami_verdict(n, q, c, s, t)
        layer1 = n or (q and not c)
        failed = int(bool(layer1)) + c + s
        if failed >= 2:
            assert v == d.CRITICAL_MULTI_LAYER
        elif layer1:
            assert v == d.CORRUPTED_NUMERIC
        elif c:
            assert v == d.TAMPERED_CRYPTO
        elif s:
            assert v == d.DRIFT_OR_POISONED
        elif t:
            assert v == d.COLLAPSE_WARNING
        else:
            assert v == d.VERIFIED
    # the headline disagreement: signed and well-formed but statistically abnormal
    assert d.kagami_verdict(0, 0, 0, 1, 0) == d.DRIFT_OR_POISONED
    assert d.kagami_verdict(0, 1, 1, 0, 0) == d.TAMPERED_CRYPTO  # reorder/drop


def test_router() -> None:
    assert d.quarantine_route(d.VERIFIED, 3, 3) == (d.ACCEPT, 0, 0)
    assert d.quarantine_route(d.COLLAPSE_WARNING, 0, 3) == (d.ACCEPT_MONITOR, 0, 0)
    assert d.quarantine_route(d.COLLAPSE_WARNING, 2, 3) == (d.ACCEPT_MONITOR, 2, 1)
    assert d.quarantine_route(d.DRIFT_OR_POISONED, 0, 3) == (d.QUARANTINE, 1, 1)
    assert d.quarantine_route(d.CORRUPTED_NUMERIC, 1, 3) == (d.REJECT, 2, 1)
    assert d.quarantine_route(d.CORRUPTED_NUMERIC, 2, 3) == (d.HALT, 3, 2)
    assert d.quarantine_route(d.DRIFT_OR_POISONED, 3, 3) == (d.HALT, 3, 2)
    assert d.quarantine_route(d.DRIFT_OR_POISONED, 0, 1) == (d.HALT, 1, 2)
    assert d.quarantine_route(d.TAMPERED_CRYPTO, 0, 3) == (d.HALT, 1, 2)
    assert d.quarantine_route(d.CRITICAL_MULTI_LAYER, 0, 3) == (d.HALT, 1, 2)
    for bad in ((6, 0, 3), (0, 4, 3), (0, 0, 0), (-1, 0, 1)):
        with pytest.raises(ValueError):
            d.quarantine_route(*bad)


def test_l2_gate() -> None:
    assert d.l2_gate(50, 50, 120, 120, 25, 25) == (0, 0)
    assert d.l2_gate(51, 50, 0, 120, 100, 25) == (1, 1)
    assert d.l2_gate(0, 50, 121, 120, 100, 25) == (1, 2)
    assert d.l2_gate(0, 50, 0, 120, 24, 25) == (1, 4)
    assert d.l2_gate(255, 0, 255, 0, 0, 255) == (1, 7)
    with pytest.raises(ValueError):
        d.l2_gate(256, 0, 0, 0, 0, 0)
