# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab
# KEYSTONE13 · contributor: Korg (AI assistant)
"""Adversarial suite: every attack must be caught, and by the layer the docs say catches it."""

from __future__ import annotations

import math

import pytest
from keystone13 import KeystoneChain, attacks, bundle, codec, flux
from keystone13.demo import build_scenario

from .conftest import KEY, verdict_of

ATTACKER = bytes(range(100, 132))


def faults(rep: object) -> set[str]:
    out = set(rep.chain_faults) | set(rep.head_faults)  # type: ignore[attr-defined]
    for a in rep.assessments:  # type: ignore[attr-defined]
        out |= set(a.numeric_faults) | set(a.sequence_faults) | set(a.crypto_faults)
    return out


def test_payload_bit_flip(clean_value: dict) -> None:
    rep = verdict_of(attacks.bitflip(clean_value, 5, 0))
    assert rep.verdict == "TAMPERED_CRYPTO"
    assert rep.assessments[5].crypto_faults == ["HASH", "HMAC"]
    assert rep.head_faults == []  # the head commits to stored hashes; the recomputed HASH is what catches it
    assert all(not a.crypto_faults for i, a in enumerate(rep.assessments) if i != 5)


@pytest.mark.parametrize("bad", [math.nan, math.inf, -math.inf, 5e6])
def test_injected_non_finite_is_critical(clean_value: dict, bad: float) -> None:
    rep = verdict_of(attacks.set_value(clean_value, 7, 3, bad))
    a = rep.assessments[7]
    assert a.verdict_name == "CRITICAL_MULTI_LAYER" and a.numeric_faults and "HASH" in a.crypto_faults
    assert rep.verdict == "CRITICAL_MULTI_LAYER"


def test_reorder(clean_value: dict) -> None:
    rep = verdict_of(attacks.reorder(clean_value, 3, 4))
    assert rep.verdict == "TAMPERED_CRYPTO" and {"INDEX", "LINK"} <= faults(rep)


def test_drop(clean_value: dict) -> None:
    rep = verdict_of(attacks.drop(clean_value, 10))
    assert rep.verdict == "TAMPERED_CRYPTO" and {"LINK", "HEAD_COUNT"} <= faults(rep)


def test_truncation(clean_value: dict) -> None:
    rep = verdict_of(attacks.truncate(clean_value, 20))
    assert rep.verdict == "TAMPERED_CRYPTO" and "HEAD_COUNT" in rep.head_faults
    rep = verdict_of(attacks.truncate_and_fix_head(clean_value, 20))
    assert rep.verdict == "TAMPERED_CRYPTO" and rep.head_faults == ["HEAD_TAG"]


def test_genesis_forgery(clean_value: dict) -> None:
    rep = verdict_of(attacks.forge_genesis(clean_value, ATTACKER))
    assert rep.verdict == "TAMPERED_CRYPTO" and not rep.genesis_ok and "POLICY_LOCK" in rep.chain_faults


def test_atk12_full_chain_rebuild(clean_value: dict) -> None:
    edited = attacks.set_value(clean_value, 12, 0, 0.123)
    forged = attacks.rebuild(edited, ATTACKER)
    rep = verdict_of(forged)
    assert rep.verdict == "TAMPERED_CRYPTO"
    assert all("HMAC" in a.crypto_faults for a in rep.assessments)
    assert not rep.genesis_ok and "HEAD_TAG" in rep.head_faults
    # Honest limit: the attacker's own key accepts the forgery. Key secrecy is the root of trust.
    assert verdict_of(forged, ATTACKER).verdict == "VERIFIED"


def test_atk14_threshold_manipulation(clean_value: dict) -> None:
    loosened = attacks.swap_policy(clean_value, z_limit_t=254, spike_limit_t=254, collapse_pct=1)
    rep = verdict_of(loosened)
    assert rep.verdict == "TAMPERED_CRYPTO" and "POLICY_LOCK" in rep.chain_faults
    assert all("HMAC" in a.crypto_faults for a in rep.assessments)


def test_atk14_rebuild_with_loosened_policy_is_caught_by_pin(clean_chain: KeystoneChain, clean_value: dict) -> None:
    forged = attacks.rebuild(clean_value, ATTACKER, policy_changes={"z_limit_t": 254})
    assert verdict_of(forged).verdict == "TAMPERED_CRYPTO"
    rep = verdict_of(forged, ATTACKER, expected_policy_digest=clean_chain.policy_digest())
    assert rep.verdict == "TAMPERED_CRYPTO" and "POLICY_PIN" in rep.chain_faults


def test_atk14_runtime_mutation_of_frozen_policy() -> None:
    chain, _ = build_scenario("clean", 16, 3, KEY)
    object.__setattr__(chain.policy, "z_limit_t", 254)
    with pytest.raises(PermissionError):
        chain.ingest([0.1] * 15 + [0.2], timestamp_ns=2**62)
    rep = chain.verify()
    assert "POLICY_LOCK" in rep.chain_faults and rep.verdict == "TAMPERED_CRYPTO"


def test_tampered_chain_cannot_be_extended(clean_value: dict) -> None:
    chain = bundle.load_chain(flux.encode(attacks.bitflip(clean_value, 2, 9)), KEY)
    with pytest.raises(PermissionError):
        chain.ingest([0.0] * 31 + [1.0], timestamp_ns=2**62)


def test_poisoning_and_collapse_scenarios() -> None:
    chain, log = build_scenario("mixed", 32, 13, KEY)
    names = [a.verdict_name for a in log]
    assert names[32] == "DRIFT_OR_POISONED" and names[33] == "DRIFT_OR_POISONED"  # centroid shift, spike
    assert chain.verify().verdict == "DRIFT_OR_POISONED"
    chain, log = build_scenario("collapse", 32, 13, KEY)
    assert any(a.verdict_name == "COLLAPSE_WARNING" for a in log)


def test_flux_envelope_tampering(clean_chain: KeystoneChain) -> None:
    fk = b"envelope-key"
    signed = bytearray(bundle.dump_chain(clean_chain, codec.CODEC_SRLE, flux_key=fk))
    signed[len(signed) // 2] ^= 1
    with pytest.raises(flux.FluxError) as err:
        bundle.load_chain(bytes(signed), KEY, flux_key=fk)
    assert err.value.code == flux.AUTH_FAILED
    plain = bytearray(bundle.dump_chain(clean_chain))
    plain[len(plain) // 2] ^= 1
    with pytest.raises(flux.FluxError) as err:
        bundle.load_chain(bytes(plain), KEY)
    assert err.value.code == flux.CRC_MISMATCH
    with pytest.raises(flux.FluxError) as err:
        bundle.load_chain(bundle.dump_chain(clean_chain), KEY, flux_key=fk)
    assert err.value.code == flux.AUTH_REQUIRED
    with pytest.raises(flux.FluxError) as err:
        bundle.load_chain(bundle.dump_chain(clean_chain)[:-3], KEY)
    assert err.value.code == flux.TRUNCATED


def test_wrong_verification_key(clean_value: dict) -> None:
    assert verdict_of(clean_value, ATTACKER).verdict == "TAMPERED_CRYPTO"
