#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab
# KEYSTONE13 · contributor: Korg (AI assistant)
"""Five-minute tour: build a chain, feed it good and bad data, tamper with the file, read the verdicts."""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "python"))

from keystone13 import KeystoneChain, VerificationPolicy, attacks, bundle, flux
from keystone13.vectors import SplitMix64


def main() -> int:
    key = os.urandom(32)  # in real use, keep this in a secrets manager
    chain = KeystoneChain.create(VerificationPolicy(dim=64), key, "sensor-array-7")
    rng = SplitMix64(7)

    # 1. Normal readings: the first 32 calibrate Layer 2, the rest are checked against that baseline.
    for _ in range(40):
        chain.ingest(rng.vector(64, center=20.0, scale=0.5), generation=0)
    print(f"after 40 normal readings: {chain.verify().verdict}")

    # 2. A broken sensor sends NaN: Layer 1 rejects it and it never enters the chain.
    bad = rng.vector(64, center=20.0, scale=0.5)
    bad[5] = float("nan")
    r = chain.ingest(bad, generation=0)
    print(f"NaN reading:      {r.verdict:<18} -> {r.action} (appended: {r.appended})")

    # 3. A drifted sensor sends plausible, well-formed numbers that are statistically off.
    r = chain.ingest(rng.vector(64, center=21.5, scale=0.5), generation=0)
    print(f"shifted reading:  {r.verdict:<18} -> {r.action} (appended: {r.appended})")
    print(f"  why: {r.assessment.explanation}")

    # 4. Someone edits a stored reading in the saved file.
    saved = bundle.dump_chain(chain)
    value = flux.decode(saved)[1]
    edited = flux.encode(attacks.set_value(value, 10, 0, 19.9))
    report = bundle.load_chain(edited, key).verify()
    a = report.assessments[10]
    print(f"edited block 10:  {a.verdict_name:<18} ({', '.join(a.crypto_faults)} check failed)")
    # The chain-level verdict combines every block: tampering (block 10) plus the quarantined drift
    # (the shifted reading) are two independent layers failing, so the whole file is CRITICAL_MULTI_LAYER.
    print(f"whole file:       {report.verdict}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
