#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab
# KEYSTONE13 · contributor: Korg (AI assistant)
"""Cross-language parity: Python vs Rust (and SCRAWL on the rosetta VM) on real chains.

Checks, each counted and reported:
  1. demo chains (3 scenarios x 2 dims x 2 codecs): Rust and Python write byte-identical FLUX files
  2. verification reports of those chains: parse-equal JSON
  3. attacked chains (bit flip, NaN, reorder, drop, truncation, genesis forgery, ATK-12, ATK-14): equal reports
  4. signed FLUX envelopes (FLX3 + k13-srle1): byte-identical
  5. block summaries: bit-identical float64 on seeded and hostile vectors
  6. SCRAWL: the three decision programs over their full domains (scrawl/check_scrawl.py) and a replay of
     every distinct real decision (verdict, route, Layer 2 gate) taken in the chains above
Exit status 0 only if everything agrees.
"""

from __future__ import annotations

import argparse
import json
import os
import struct
import subprocess
import sys
import tempfile
from collections.abc import Callable
from typing import Any

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "python"))
sys.path.insert(0, os.path.join(ROOT, "scrawl"))

import check_scrawl  # noqa: E402
from keystone13 import attacks, bundle, codec, flux, report  # noqa: E402
from keystone13.demo import build_scenario, demo_key  # noqa: E402
from keystone13.stats import summarize_python  # noqa: E402
from keystone13.vectors import SplitMix64  # noqa: E402

ATTACKS: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {
    "bitflip": lambda v: attacks.bitflip(v, 4, 3),
    "nan": lambda v: attacks.set_value(v, 6, 1, float("nan")),
    "inf": lambda v: attacks.set_value(v, 8, 0, float("inf")),
    "reorder": lambda v: attacks.reorder(v, 2, 9),
    "drop": lambda v: attacks.drop(v, 5),
    "truncate": lambda v: attacks.truncate(v, 30),
    "truncate_fix_head": lambda v: attacks.truncate_and_fix_head(v, 30),
    "genesis_forgery": lambda v: attacks.forge_genesis(v, b"\x07" * 32),
    "atk12_rebuild": lambda v: attacks.rebuild(attacks.set_value(v, 3, 0, 9.0), b"\x09" * 32),
    "atk14_policy_swap": lambda v: attacks.swap_policy(v, z_limit_t=254, collapse_pct=1),
    "atk14_rebuild": lambda v: attacks.rebuild(v, b"\x09" * 32, policy_changes={"z_limit_t": 254}),
}


class Parity:
    def __init__(self, rust: str, tmp: str) -> None:
        self.rust, self.tmp = rust, tmp
        self.results: dict[str, list[int]] = {}
        self.failures: list[str] = []
        self.reports: list[Any] = []
        key_path = os.path.join(tmp, "demo.key")
        with open(key_path, "w", encoding="utf-8") as fh:
            fh.write(demo_key(13).hex())
        self.key_path = key_path

    def check(self, group: str, ok: bool, label: str) -> None:
        passed, total = self.results.get(group, [0, 0])
        self.results[group] = [passed + ok, total + 1]
        if not ok:
            self.failures.append(f"{group}: {label}")

    def rs(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run([self.rust, *args], capture_output=True, text=True, timeout=600, check=False)

    def rs_report(self, path: str) -> Any:
        return json.loads(self.rs("verify", "--chain", path, "--key-file", self.key_path, "--json").stdout)

    def demo_chains(self) -> None:
        for scenario in ("clean", "mixed", "collapse"):
            for dim in (16, 64):
                for name in codec.CODECS:
                    chain, _ = build_scenario(scenario, dim, 13)
                    ours = bundle.dump_chain(chain, name)
                    path = os.path.join(self.tmp, f"{scenario}-{dim}-{name}.k13")
                    self.rs("demo", "--scenario", scenario, "--dim", str(dim), "--chain", path, "--codec", name)
                    with open(path, "rb") as fh:
                        self.check("chain_bytes", fh.read() == ours, f"{scenario}/{dim}/{name}")
                    loaded = bundle.load_chain(ours, demo_key(13)).verify()
                    self.reports.append(loaded)
                    self.check("reports", self.rs_report(path) == json.loads(report.to_json(loaded.to_dict())),
                               f"{scenario}/{dim}/{name}")

    def attacked(self) -> None:
        for scenario in ("clean", "mixed"):
            chain, _ = build_scenario(scenario, 64, 13)
            base = flux.decode(bundle.dump_chain(chain))[1]
            for name, attack in ATTACKS.items():
                frame = flux.encode(attack(base))
                path = os.path.join(self.tmp, f"atk-{scenario}-{name}.k13")
                with open(path, "wb") as fh:
                    fh.write(frame)
                py = bundle.load_chain(frame, demo_key(13)).verify()
                self.reports.append(py)
                same = self.rs_report(path) == json.loads(report.to_json(py.to_dict()))
                self.check("attacked_reports", same and py.verdict != "VERIFIED", f"{scenario}/{name}")

    def envelopes(self) -> None:
        for scenario in ("clean", "collapse"):
            chain, _ = build_scenario(scenario, 32, 13)
            plain = os.path.join(self.tmp, f"env-{scenario}.k13")
            out = os.path.join(self.tmp, f"env-{scenario}.flux")
            with open(plain, "wb") as fh:
                fh.write(bundle.dump_chain(chain))
            self.rs("pack-flux", "--chain", plain, "--key-file", self.key_path, "-o", out,
                    "--flux-key-file", self.key_path)
            with open(out, "rb") as fh:
                ours = bundle.dump_chain(chain, codec.CODEC_SRLE, flux_key=demo_key(13))
                self.check("signed_envelopes", fh.read() == ours, scenario)

    def summaries(self) -> None:
        rng = SplitMix64(2026)
        hostile = [float("nan"), float("inf"), -float("inf"), 1e300, -1e-310, 0.0, -0.0, 5e6]
        for dim in (1, 2, 3, 8, 64, 255, 1024):
            vectors = [rng.vector(dim, rng.normal() * 100, abs(rng.normal()) + 1e-9) for _ in range(20)]
            vectors.append([hostile[i % len(hostile)] for i in range(dim)])
            path = os.path.join(self.tmp, f"sum-{dim}.f64")
            with open(path, "wb") as fh:
                fh.write(b"".join(struct.pack(f"<{dim}d", *v) for v in vectors))
            rows = json.loads(self.rs("summarize", "--dim", str(dim), "--input", path).stdout)
            for v, row in zip(vectors, rows, strict=True):
                s = summarize_python(v, -1e6, 1e6, 1e-12)
                ok = row["counts"] == [s.n, s.nan, s.posinf, s.neginf, s.out_of_bounds] and row["bits"] == [
                    struct.pack(">d", x).hex() for x in (s.minimum, s.maximum, s.mean, s.std, s.rms, s.spike_z)]
                self.check("summaries", ok, f"dim {dim}")

    def scrawl(self, rosetta: str) -> None:
        tables = check_scrawl.check_tables(rosetta, check_scrawl.rust_tables(self.rust))
        for name, r in tables.items():
            self.check("scrawl_tables", r["python_agree"] == r["cases"] == r["rust_agree"] and not r["failures"],
                       f"{name}: {r['python_agree']}/{r['cases']}")
        self.results["scrawl_table_cases"] = [sum(r["python_agree"] for r in tables.values()),
                                              sum(r["cases"] for r in tables.values())]
        sources = {}
        for name in check_scrawl.PROGRAMS:
            with open(os.path.join(ROOT, "scrawl", name), encoding="utf-8") as fh:
                sources[name] = fh.read()
        decisions: dict[tuple[str, tuple[int, ...]], list[int]] = {}
        for rep in self.reports:
            limit = rep.policy["quarantine_strikes"]
            prev = 0
            for a in rep.assessments:
                stat = 1 if a.l2_status == "fail" else 0
                bits = (int(bool(a.numeric_faults)), int(bool(a.sequence_faults)), int(bool(a.crypto_faults)),
                        stat, a.trend)
                decisions[("kagami_verdict.scrawl", bits)] = [a.verdict]
                decisions[("quarantine_router.scrawl", (a.verdict, prev, limit))] = [a.action, a.strikes, a.tier]
                if a.l2_status in ("pass", "fail"):
                    p = rep.policy
                    gate = (a.zt_max, p["z_limit_t"], a.spike_t, p["spike_limit_t"], a.std_pct, p["collapse_pct"])
                    decisions[("l2_gate.scrawl", gate)] = [stat, a.l2_mask]
                prev = a.strikes
        for (name, values), want in sorted(decisions.items()):
            spec = check_scrawl.PROGRAMS[name]
            code, got, _ = check_scrawl.run_source(rosetta, check_scrawl.render_inputs(sources[name], spec["registers"], values))
            self.check("scrawl_replay", code == 0 and got == want, f"{name} {values} -> {got}, chain said {want}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").split("\n")[0])
    ap.add_argument("--rust", default=os.path.join(ROOT, "rust", "target", "release", "keystone13-rs"))
    ap.add_argument("--rosetta", default=check_scrawl.find_rosetta())
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    if not os.path.isfile(args.rust):
        print(f"parity: keystone13-rs not found at {args.rust} (cargo build --release)", file=sys.stderr)
        return 2
    with tempfile.TemporaryDirectory(prefix="k13-parity-") as tmp:
        p = Parity(args.rust, tmp)
        p.demo_chains()
        p.attacked()
        p.envelopes()
        p.summaries()
        if args.rosetta:
            p.scrawl(args.rosetta)
        else:
            p.failures.append("scrawl: rosetta not found (set ROSETTA or put rosetta on PATH)")
    if args.json:
        print(json.dumps({"results": p.results, "failures": p.failures}, indent=2))
    else:
        for group, (ok, total) in p.results.items():
            print(f"{group:<20} {ok:>5}/{total:<5} {'PASS' if ok == total else 'FAIL'}")
        for f in p.failures[:20]:
            print("  FAIL", f)
        print("PARITY: ALL PASS" if not p.failures else f"PARITY: {len(p.failures)} FAILURES")
    return 0 if not p.failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
