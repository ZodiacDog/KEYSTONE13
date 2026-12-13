#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab
# KEYSTONE13 · contributor: Korg (AI assistant)
"""Compile, round-trip and run the KEYSTONE13 SCRAWL policy programs on the real rosetta 1.4.0 VM.

  python3 scrawl/check_scrawl.py [--rust rust/target/release/keystone13-rs] [--write-frames] [--json]

1. Every program: `rosetta check` (no notes), `rosetta compile` to frames/<name>.syn, `rosetta
   decompile` and recompile (bytes must be identical), the committed frame must match, and the
   shipped sample input must give its documented yields.
2. Every input in each program's domain is rendered into its '# @inputs-begin' block, run on the
   VM, and the yields are compared with python/keystone13/decisions.py and, with --rust, with
   `keystone13-rs policy-table` (rust/src/decisions.rs).
rosetta is found via $ROSETTA or PATH. Exits 1 on any mismatch, 2 if rosetta is missing.
"""

from __future__ import annotations

import argparse
import itertools
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Callable
from typing import Any

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "python"))

from keystone13 import decisions  # noqa: E402


def _pairs(limits: list[int]) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    for lim in limits:
        for v in (0, lim - 1, lim, lim + 1, 255):
            if 0 <= v <= 255 and (v, lim) not in out:
                out.append((v, lim))
    return out


def l2_domain() -> list[tuple[int, ...]]:
    """Boundary cases for each comparison plus 400 seeded random cases over the full 0-255 range."""
    z_pairs = _pairs([0, 1, 50, 120, 254])
    s_pairs = _pairs([0, 1, 120, 254])
    c_pairs = [(p, c) for (c, p) in _pairs([0, 1, 25, 100, 255])]  # (std_pct, collapse_pct)
    s_fixed = [(121, 120), (120, 120)]
    c_fixed = [(24, 25), (25, 25)]
    z_fixed = [(51, 50), (50, 50)]
    cases: list[tuple[int, ...]] = []
    for z in z_pairs:
        for s in s_fixed:
            for c in c_fixed:
                cases.append((*z, *s, *c))
    for s in s_pairs:
        for z in z_fixed:
            for c in c_fixed:
                cases.append((*z, *s, *c))
    for c in c_pairs:
        for z in z_fixed:
            for s in s_fixed:
                cases.append((*z, *s, *c))
    rng = random.Random(13)
    for _ in range(400):
        cases.append(tuple(rng.randint(0, 255) for _ in range(6)))
    seen: set[tuple[int, ...]] = set()
    unique = []
    for case in cases:
        if case not in seen:
            seen.add(case)
            unique.append(case)
    return unique


PROGRAMS: dict[str, dict[str, Any]] = {
    "kagami_verdict.scrawl": {
        "registers": ["R1", "R2", "R3", "R4", "R5"],
        "domain": list(itertools.product(range(2), repeat=5)),
        "expected": lambda i: [decisions.kagami_verdict(*i)],
        "sample": [3],
        "rust": "kagami_verdict",
    },
    "quarantine_router.scrawl": {
        "registers": ["R1", "R2", "R3"],
        "domain": list(itertools.product(range(6), range(4), range(1, 4))),
        "expected": lambda i: list(decisions.quarantine_route(*i)),
        "sample": [2, 1, 1],
        "rust": "quarantine_route",
    },
    "l2_gate.scrawl": {
        "registers": ["R1", "R2", "R3", "R4", "R5", "R6"],
        "domain": l2_domain(),
        "expected": lambda i: list(decisions.l2_gate(*i)),
        "sample": [1, 5],
        "rust": "l2_gate",
    },
}


def find_rosetta() -> str | None:
    env = os.environ.get("ROSETTA")
    if env and os.path.isfile(env):
        return env
    return shutil.which("rosetta")


def run(rosetta: str, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([rosetta, *args], capture_output=True, text=True, timeout=60, check=False)


def yielded(output: str) -> list[int]:
    match = re.search(r"yielded: \[(.*?)\]", output)
    return [int(x) for x in match.group(1).split(",") if x.strip()] if match else []


def render_inputs(source: str, registers: list[str], values: tuple[int, ...]) -> str:
    lines = source.split("\n")
    start, end = lines.index("# @inputs-begin"), lines.index("# @inputs-end")
    sets = [f"R9 = state.compare_and_swap({reg}, expected=0, new={val})"
            for reg, val in zip(registers, values, strict=True) if val]
    return "\n".join(lines[: start + 1] + sets + lines[end:])


def run_source(rosetta: str, source: str) -> tuple[int, list[int], str]:
    with tempfile.NamedTemporaryFile("w", suffix=".scrawl", delete=False, encoding="utf-8") as tmp:
        tmp.write(source)
    try:
        result = run(rosetta, "run", tmp.name)
    finally:
        os.unlink(tmp.name)
    return result.returncode, yielded(result.stdout), result.stderr


def check_program(rosetta: str, name: str, write: bool) -> dict[str, Any]:
    path = os.path.join(HERE, name)
    frame_path = os.path.join(HERE, "frames", name.replace(".scrawl", ".syn"))
    check = run(rosetta, "check", path)
    original = run(rosetta, "compile", path).stdout.split()
    frame = bytes.fromhex("".join(original)) if original else b""
    if write:
        os.makedirs(os.path.dirname(frame_path), exist_ok=True)
        with open(frame_path, "wb") as handle:
            handle.write(frame)
    committed = b""
    if os.path.isfile(frame_path):
        with open(frame_path, "rb") as handle:
            committed = handle.read()
    decompiled = run(rosetta, "decompile", frame_path).stdout if committed else ""
    with tempfile.NamedTemporaryFile("w", suffix=".scrawl", delete=False, encoding="utf-8") as tmp:
        tmp.write(decompiled)
    again = run(rosetta, "compile", tmp.name).stdout.split()
    os.unlink(tmp.name)
    round_trip = bool(original) and again == original and committed == frame
    sample = run(rosetta, "run", path)
    ok = (check.returncode == 0 and not check.stderr.strip() and round_trip
          and sample.returncode == 0 and yielded(sample.stdout) == PROGRAMS[name]["sample"])
    return {"program": name, "ok": ok, "check": check.stdout.strip().replace(HERE + os.sep, ""),
            "notes": check.stderr.strip(), "frame_bytes": len(frame), "round_trip": round_trip,
            "sample_yields": yielded(sample.stdout)}


def rust_tables(binary: str) -> dict[str, dict[tuple[int, ...], list[int]]]:
    stdin = json.dumps({"l2_gate": [list(c) for c in PROGRAMS["l2_gate.scrawl"]["domain"]]})
    out = subprocess.run([binary, "policy-table"], input=stdin, capture_output=True, text=True, timeout=120, check=True)
    tables = json.loads(out.stdout)
    return {prog: {tuple(row["inputs"]): row["yields"] for row in rows} for prog, rows in tables.items()}


def check_tables(rosetta: str, rust: dict[str, dict[tuple[int, ...], list[int]]] | None) -> dict[str, Any]:
    report: dict[str, Any] = {}
    for name, spec in PROGRAMS.items():
        with open(os.path.join(HERE, name), encoding="utf-8") as handle:
            source = handle.read()
        expected: Callable[[tuple[int, ...]], list[int]] = spec["expected"]
        cases = agree_py = agree_rust = 0
        failures: list[dict[str, Any]] = []
        rows = rust.get(spec["rust"]) if rust is not None else None
        if rows is not None and len(rows) != len(spec["domain"]):
            failures.append({"error": f"Rust table has {len(rows)} rows, expected {len(spec['domain'])}"})
        for values in spec["domain"]:
            code, got, err = run_source(rosetta, render_inputs(source, spec["registers"], values))
            want = expected(values)
            cases += 1
            py_ok = code == 0 and got == want
            agree_py += py_ok
            rust_ok = True
            if rows is not None:
                rust_ok = code == 0 and rows.get(tuple(values)) == got
                agree_rust += rust_ok
            if not (py_ok and rust_ok):
                failures.append({"inputs": list(values), "scrawl": got, "python": want,
                                 "rust": rows.get(tuple(values)) if rows else None, "stderr": err.strip()})
        report[name] = {"cases": cases, "python_agree": agree_py,
                        "rust_agree": agree_rust if rows is not None else None, "failures": failures[:5]}
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n")[0])
    parser.add_argument("--rust", help="path to keystone13-rs for three-way parity")
    parser.add_argument("--write-frames", action="store_true", help="rewrite scrawl/frames/*.syn")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    rosetta = find_rosetta()
    if not rosetta:
        print("rosetta 1.4 not found; install with: cargo install --git "
              "https://github.com/ZodiacDog/SCRAWL-v1.1 --tag v1.4.0 --bin rosetta", file=sys.stderr)
        return 2
    version = run(rosetta, "--version").stdout.strip()
    programs = [check_program(rosetta, name, args.write_frames) for name in PROGRAMS]
    tables = check_tables(rosetta, rust_tables(args.rust) if args.rust else None)
    failures = sum(not p["ok"] for p in programs) + sum(bool(t["failures"]) for t in tables.values())
    report = {"rosetta": version, "programs": programs, "tables": tables, "ok": failures == 0}
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(version)
        print("\n[1] check, compile, decompile/recompile round trip, committed frame, shipped sample")
        for p in programs:
            print(f"  {'PASS' if p['ok'] else 'FAIL'} {p['program']}: {p['check']}; round-trip "
                  f"{'identical' if p['round_trip'] else 'DIFFERENT'}; sample yields {p['sample_yields']}")
        print("\n[2] VM tables (SCRAWL VM vs Python" + (" vs Rust)" if args.rust else ")"))
        total = 0
        for name, t in tables.items():
            total += t["cases"]
            rust_part = f", Rust {t['rust_agree']}/{t['cases']}" if t["rust_agree"] is not None else ""
            print(f"  {'PASS' if not t['failures'] else 'FAIL'} {name}: Python {t['python_agree']}/{t['cases']}{rust_part}")
            for f in t["failures"]:
                print(f"      {f}")
        print(f"\n{total} VM runs; {'ALL PASS' if failures == 0 else f'{failures} FAILURE(S)'}")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
