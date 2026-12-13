# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab
# KEYSTONE13 · contributor: Korg (AI assistant)
from __future__ import annotations

import math

import pytest
from keystone13 import ChainHalted, KeystoneChain, VerificationPolicy, bundle, codec, flux
from keystone13 import decisions as d
from keystone13.block import BlockError, canonical_metadata
from keystone13.crypto import ChainKeyError, merkle_root, sha256
from keystone13.demo import build_scenario
from keystone13.vectors import SplitMix64

from .conftest import KEY, small_policy


def calibrated(policy: VerificationPolicy | None = None, n: int = 8, seed: int = 1) -> tuple[KeystoneChain, SplitMix64]:
    policy = policy or small_policy()
    chain = KeystoneChain.create(policy, KEY, "t")
    rng = SplitMix64(seed)
    for i in range(n):
        r = chain.ingest(rng.vector(policy.dim), timestamp_ns=i)
        assert r.appended
    return chain, rng


def test_clean_scenario_verifies(clean_chain: KeystoneChain) -> None:
    rep = clean_chain.verify()
    assert rep.verdict == "VERIFIED" and rep.ok and len(clean_chain) == 48
    assert rep.counts()["VERIFIED"] == 48 and rep.chain_faults == [] and rep.disagreements() == 0


def test_key_and_metadata_validation() -> None:
    with pytest.raises(ChainKeyError):
        KeystoneChain.create(small_policy(), b"short")
    chain = KeystoneChain.create(small_policy(), KEY)
    with pytest.raises(BlockError):
        chain.ingest([0.0] * 16, metadata={"": "x"})
    with pytest.raises(BlockError):
        chain.ingest([0.0] * 16, timestamp_ns=-1)
    assert canonical_metadata({"b": "1", "a": "2"}) == (("a", "2"), ("b", "1"))


def test_numeric_faults_are_rejected_not_appended() -> None:
    chain, _ = calibrated()
    for bad, fault in (([math.nan] + [0.0] * 15, "NAN"), ([math.inf] + [0.0] * 15, "POS_INF"),
                       ([-math.inf] + [0.0] * 15, "NEG_INF"), ([2e6] + [0.0] * 15, "BOUNDS"),
                       ([0.5] * 16, "CONSTANT"), ([0.0] * 15, "DIMENSION")):
        chain.resume()
        r = chain.ingest(bad, timestamp_ns=100)
        assert r.verdict == "CORRUPTED_NUMERIC" and not r.appended and r.block is None
        assert fault in r.assessment.numeric_faults
        assert r.assessment.action in (d.REJECT, d.HALT)
    assert len(chain) == 8 and chain.verify().ok


def test_strikes_escalate_to_halt_and_resume() -> None:
    chain, rng = calibrated()
    actions = [chain.ingest([math.nan] * 16, timestamp_ns=50).action for _ in range(3)]
    assert actions == ["REJECT", "REJECT", "HALT"] and chain.halted
    with pytest.raises(ChainHalted):
        chain.ingest(rng.vector(16), timestamp_ns=60)
    chain.resume()
    assert chain.ingest(rng.vector(16), timestamp_ns=60).verdict == "VERIFIED"


def test_centroid_shift_is_quarantined_but_signed() -> None:
    chain, rng = calibrated()
    r = chain.ingest(rng.vector(16, center=2.5), timestamp_ns=99)
    assert r.verdict == "DRIFT_OR_POISONED" and r.action == "QUARANTINE" and r.appended
    assert r.assessment.l2_mask & d.L2_MASK_ZSCORE and r.assessment.disagreement
    rep = chain.verify()
    assert rep.verdict == "DRIFT_OR_POISONED" and rep.assessments[-1].crypto_faults == []


def test_spike_and_collapse() -> None:
    chain, rng = calibrated()
    v = rng.vector(16)
    v[3] = 40.0
    assert chain.ingest(v, timestamp_ns=99).assessment.l2_mask & d.L2_MASK_SPIKE
    r = chain.ingest(rng.vector(16, scale=0.05), timestamp_ns=100)
    assert r.assessment.l2_mask & d.L2_MASK_COLLAPSE and r.verdict == "DRIFT_OR_POISONED"


def test_generation_trend_raises_collapse_warning() -> None:
    chain, _ = build_scenario("collapse", 32, 13, KEY)
    counts = chain.verify().counts()
    assert counts["COLLAPSE_WARNING"] >= 1


def test_sequence_faults_on_ingest() -> None:
    chain, rng = calibrated()
    chain.ingest(rng.vector(16), generation=2, timestamp_ns=100)
    r = chain.ingest(rng.vector(16), generation=1, timestamp_ns=50)
    assert set(r.assessment.sequence_faults) == {"GENERATION", "TIMESTAMP"}
    assert r.verdict == "CORRUPTED_NUMERIC" and not r.appended


def test_head_merkle_and_round_trip(clean_chain: KeystoneChain) -> None:
    head = clean_chain.head()
    assert head.count == 48 and head.merkle_root == clean_chain.merkle_root()
    assert merkle_root([]) == sha256(b"")
    for name in codec.CODECS:
        data = bundle.dump_chain(clean_chain, name, use_native=False)
        back = bundle.load_chain(data, KEY)
        assert back.head() == head and back.stored_head == head
        assert bundle.dump_chain(back) == bundle.dump_chain(clean_chain)
    with pytest.raises(bundle.BundleError):
        bundle.load_chain(flux.encode({"format": "other"}), KEY)
    with pytest.raises(bundle.BundleError):
        bundle.load_chain(flux.encode([1, 2]), KEY)


def test_loaded_chain_can_be_extended() -> None:
    chain, rng = calibrated()
    back = bundle.load_chain(bundle.dump_chain(chain), KEY)
    r = back.ingest(rng.vector(16), timestamp_ns=1000)
    assert r.appended and back.verify().ok and len(back) == 9


def test_signed_envelope_round_trip(clean_chain: KeystoneChain) -> None:
    fk = b"flux-envelope-key"
    data = bundle.dump_chain(clean_chain, codec.CODEC_SRLE, flux_key=fk)
    assert data[:4] == b"FLX3"
    assert bundle.load_chain(data, KEY, flux_key=fk).verify().ok
    report = clean_chain.verify().to_dict()
    blob = bundle.dump_report(report, flux_key=fk)
    assert bundle.load_report(blob, flux_key=fk)["verdict"] == "VERIFIED"


def test_policy_pin(clean_chain: KeystoneChain) -> None:
    assert clean_chain.verify(expected_policy_digest=clean_chain.policy_digest()).ok
    rep = clean_chain.verify(expected_policy_digest=b"\x00" * 32)
    assert "POLICY_PIN" in rep.chain_faults and rep.verdict == "TAMPERED_CRYPTO"
