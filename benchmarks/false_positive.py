#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab
# KEYSTONE13 · contributor: Korg (AI assistant)
"""Measure Layer 2 false-positive and detection rates with the default policy on seeded synthetic data.

Clean data: i.i.d. approximately normal values (Irwin-Hall, 4 uniforms), the same generator the demos use.
A false positive is any clean block after calibration whose verdict is not VERIFIED. Detection runs add one
altered block after calibration (and after 64 clean blocks) and record whether it is flagged. These are
synthetic numbers: real data with heavier tails or seasonality will behave differently, so calibrate on
your own data before relying on the thresholds.
"""

from __future__ import annotations

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "python"))

from keystone13 import KeystoneChain, VerificationPolicy
from keystone13.demo import demo_key
from keystone13.vectors import SplitMix64


def false_positives(dim: int, blocks: int, seeds: int) -> dict[str, float]:
    flagged = total = 0
    for seed in range(1, seeds + 1):
        policy = VerificationPolicy(dim=dim)
        chain = KeystoneChain.create(policy, demo_key(seed), "fp")
        rng = SplitMix64(seed * 7919)
        for i in range(blocks):
            r = chain.ingest(rng.vector(dim), generation=0, timestamp_ns=i)
            if chain.halted:
                chain.resume()
            if i >= policy.baseline_blocks:
                total += 1
                flagged += r.verdict != "VERIFIED"
    return {"blocks": total, "flagged": flagged, "rate_pct": 100.0 * flagged / total}


def detection(dim: int, seeds: int, kind: str, size: float) -> float:
    hits = 0
    for seed in range(1, seeds + 1):
        policy = VerificationPolicy(dim=dim)
        chain = KeystoneChain.create(policy, demo_key(seed), "det")
        rng = SplitMix64(seed * 104729)
        for i in range(policy.baseline_blocks + 64):
            chain.ingest(rng.vector(dim), generation=0, timestamp_ns=i)
            if chain.halted:
                chain.resume()
        if kind == "shift":
            v = rng.vector(dim, center=size)
        elif kind == "scale":
            v = rng.vector(dim, scale=size)
        else:  # one outlier of the given size
            v = rng.vector(dim)
            v[dim // 2] = size
        hits += chain.ingest(v, generation=0, timestamp_ns=10**9).verdict != "VERIFIED"
    return 100.0 * hits / seeds


def main() -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").split("\n")[0])
    ap.add_argument("--blocks", type=int, default=400)
    ap.add_argument("--seeds", type=int, default=10)
    ap.add_argument("--dims", default="16,64,256")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    out: dict[str, object] = {"blocks_per_stream": args.blocks, "seeds": args.seeds, "dims": {}}
    for dim in (int(x) for x in args.dims.split(",")):
        out["dims"][dim] = {  # type: ignore[index]
            "false_positive": false_positives(dim, args.blocks, args.seeds),
            "detect_mean_shift_pct": {s: detection(dim, args.seeds, "shift", s) for s in (0.1, 0.25, 0.5, 1.0)},
            "detect_spread_scale_pct": {s: detection(dim, args.seeds, "scale", s) for s in (0.2, 0.5, 1.5, 2.0)},
            "detect_single_outlier_pct": {s: detection(dim, args.seeds, "outlier", s) for s in (6.0, 10.0, 20.0)},
        }
    if args.json:
        print(json.dumps(out, indent=2))
    else:
        print(f"default policy, {args.seeds} seeds, {args.blocks}-block clean streams (synthetic, approximately normal)")
        for dim, r in out["dims"].items():  # type: ignore[attr-defined]
            fp = r["false_positive"]
            print(f"dim {dim:>4}: false positives {fp['flagged']}/{fp['blocks']} = {fp['rate_pct']:.2f}%")
            for name in ("detect_mean_shift_pct", "detect_spread_scale_pct", "detect_single_outlier_pct"):
                cells = "  ".join(f"{k}: {v:.0f}%" for k, v in r[name].items())
                print(f"           {name[7:-4]:<18} {cells}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
