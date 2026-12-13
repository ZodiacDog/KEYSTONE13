# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab
# KEYSTONE13 · contributor: Korg (AI assistant)
"""Quick built-in checks: published test vectors, round trips and the main attack classes."""

from __future__ import annotations

import math
from collections.abc import Callable
from typing import Any

from . import attacks, bundle, crypto, flux, native, stats
from .chain import KeystoneChain
from .demo import build_scenario, demo_key
from .policy import VerificationPolicy
from .vectors import SplitMix64


def _verdict(value: dict[str, Any], key: bytes) -> str:
    chain = bundle.load_chain(flux.encode(value), key)
    return str(chain.verify().verdict)


def run_selftest(verbose: bool = False) -> bool:
    results: list[tuple[str, bool]] = []

    def check(name: str, fn: Callable[[], bool]) -> None:
        try:
            ok = bool(fn())
        except Exception as exc:
            ok = False
            name += f" ({type(exc).__name__}: {exc})"
        results.append((name, ok))
        if verbose:
            print(f"  {'PASS' if ok else 'FAIL'}  {name}")

    check("HMAC-SHA256 RFC 4231 test case 2", lambda: crypto.hmac256(b"Jefe", b"what do ya want for nothing?").hex()
          == "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
    check("SHA-256 empty Merkle tree (RFC 6962)", lambda: crypto.merkle_root([]).hex()
          == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    check("FLUX 2.1 worked example {'ok': True}", lambda: flux.encode({"ok": True}, 1).hex()
          == "464c58320107080105026f6b02df046625")
    key = demo_key(13)
    clean, _ = build_scenario("clean", 32, 13, key)
    value = flux.decode(bundle.dump_chain(clean))[1]
    check("clean chain -> VERIFIED", lambda: _verdict(value, key) == "VERIFIED")
    check("FLUX round trip (k13-srle1, signed FLX3)", lambda: bundle.load_chain(
        bundle.dump_chain(clean, "k13-srle1", flux_key=b"t" * 32), key, flux_key=b"t" * 32).blocks == clean.blocks)
    check("bit flip -> TAMPERED_CRYPTO", lambda: _verdict(attacks.bitflip(value, 40, 0), key) == "TAMPERED_CRYPTO")
    check("NaN injected into stored block -> CRITICAL_MULTI_LAYER",
          lambda: _verdict(attacks.set_value(value, 40, 3, math.nan), key) == "CRITICAL_MULTI_LAYER")
    check("block reorder -> TAMPERED_CRYPTO", lambda: _verdict(attacks.reorder(value, 40, 41), key) == "TAMPERED_CRYPTO")
    check("block drop -> TAMPERED_CRYPTO", lambda: _verdict(attacks.drop(value, 39), key) == "TAMPERED_CRYPTO")
    check("truncation -> TAMPERED_CRYPTO", lambda: _verdict(attacks.truncate(value, 40), key) == "TAMPERED_CRYPTO")
    check("ATK-12 full chain rebuild without the key -> TAMPERED_CRYPTO",
          lambda: _verdict(attacks.rebuild(attacks.bitflip(value, 5, 40), b"\x01" * 32), key) == "TAMPERED_CRYPTO")
    check("ATK-14 policy downgrade (z limit 5.0 -> 25.4) -> TAMPERED_CRYPTO",
          lambda: _verdict(attacks.swap_policy(value, z_limit_t=254), key) == "TAMPERED_CRYPTO")

    def ingest_nan() -> bool:
        chain = KeystoneChain.create(VerificationPolicy(dim=4), key)
        r = chain.ingest([1.0, math.nan, 2.0, 3.0])
        return not r.appended and r.verdict == "CORRUPTED_NUMERIC"

    check("NaN at ingest -> CORRUPTED_NUMERIC, not appended", ingest_nan)

    def drift() -> bool:
        chain = KeystoneChain.create(VerificationPolicy(dim=32, baseline_blocks=8), key)
        rng = SplitMix64(7)
        for _ in range(8):
            chain.ingest(rng.vector(32))
        r = chain.ingest(rng.vector(32, center=3.0))
        return r.appended and r.verdict == "DRIFT_OR_POISONED" and r.action == "QUARANTINE"

    check("signed but shifted data -> DRIFT_OR_POISONED (quarantined)", drift)

    if native.available():
        def parity() -> bool:
            rng = SplitMix64(99)
            for dim in (1, 2, 3, 64, 257):
                vec = rng.vector(dim, 0.5, 2.0)
                if stats.summarize_python(vec, -10.0, 10.0, 1e-12) != stats.BlockSummary(
                        *native.summarize(vec, -10.0, 10.0, 1e-12)[0], *native.summarize(vec, -10.0, 10.0, 1e-12)[1]):
                    return False
            return True

        check("Rust native summaries == pure Python (bit for bit)", parity)
    passed = sum(ok for _, ok in results)
    if verbose:
        print(f"{passed}/{len(results)} self-test checks passed"
              + ("" if native.available() else " (native library not loaded; parity check skipped)"))
    return passed == len(results)
