# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab
# KEYSTONE13 · contributor: Korg (AI assistant)
"""Python vs Rust: identical chain bytes, identical reports, identical summaries. Skips without the binary
unless K13_REQUIRE_TOOLS=1 (as in CI)."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest
from keystone13 import attacks, bundle, codec, flux, report
from keystone13.demo import build_scenario, demo_key

from .conftest import require_tools, rust_binary

RS = rust_binary()
pytestmark = pytest.mark.skipif(RS is None and not require_tools(), reason="keystone13-rs not built")


def rs(*args: str, stdin: str | None = None) -> subprocess.CompletedProcess[str]:
    assert RS is not None, "keystone13-rs is required"
    return subprocess.run([RS, *args], capture_output=True, text=True, input=stdin, timeout=300)


@pytest.mark.parametrize("scenario", ["clean", "mixed", "collapse"])
@pytest.mark.parametrize("name", codec.CODECS)
def test_demo_chains_and_reports_match(tmp_path: Path, scenario: str, name: str) -> None:
    chain, _ = build_scenario(scenario, 64, 13)
    ours = bundle.dump_chain(chain, name)
    out = tmp_path / "rs.k13"
    assert rs("demo", "--scenario", scenario, "--chain", str(out), "--codec", name).returncode == 0
    assert out.read_bytes() == ours
    key = tmp_path / "k"
    key.write_text(demo_key(13).hex())
    proc = rs("verify", "--chain", str(out), "--key-file", str(key), "--json")
    loaded = bundle.load_chain(ours, demo_key(13)).verify()
    assert json.loads(proc.stdout) == json.loads(report.to_json(loaded.to_dict()))
    assert proc.returncode == loaded.verdict_code


ATTACKS = {
    "bitflip": lambda v: attacks.bitflip(v, 4, 3),
    "nan": lambda v: attacks.set_value(v, 6, 1, float("nan")),
    "reorder": lambda v: attacks.reorder(v, 2, 9),
    "drop": lambda v: attacks.drop(v, 5),
    "truncate_fix": lambda v: attacks.truncate_and_fix_head(v, 30),
    "genesis": lambda v: attacks.forge_genesis(v, b"\x07" * 32),
    "atk12": lambda v: attacks.rebuild(attacks.set_value(v, 3, 0, 9.0), b"\x09" * 32),
    "atk14": lambda v: attacks.swap_policy(v, z_limit_t=254),
}


@pytest.mark.parametrize("attack", sorted(ATTACKS))
def test_rust_verifier_agrees_on_attacked_chains(tmp_path: Path, attack: str) -> None:
    chain, _ = build_scenario("mixed", 64, 13)
    value = ATTACKS[attack](flux.decode(bundle.dump_chain(chain))[1])
    path, key = tmp_path / "a.k13", tmp_path / "k"
    path.write_bytes(flux.encode(value))
    key.write_text(demo_key(13).hex())
    py = bundle.load_chain(flux.encode(value), demo_key(13)).verify()
    proc = rs("verify", "--chain", str(path), "--key-file", str(key), "--json")
    assert json.loads(proc.stdout) == json.loads(report.to_json(py.to_dict()))
    assert py.verdict != "VERIFIED"


def test_signed_envelope_cross_reads(tmp_path: Path) -> None:
    chain, _ = build_scenario("clean", 32, 13)
    key = tmp_path / "k"
    key.write_text(demo_key(13).hex())
    plain = tmp_path / "c.k13"
    plain.write_bytes(bundle.dump_chain(chain))
    packed = tmp_path / "p.flux"
    proc = rs("pack-flux", "--chain", str(plain), "--key-file", str(key), "-o", str(packed),
              "--flux-key-file", str(key))
    assert proc.returncode == 0, proc.stderr
    assert packed.read_bytes() == bundle.dump_chain(chain, codec.CODEC_SRLE, flux_key=demo_key(13))


def test_summaries_match_bit_for_bit(tmp_path: Path) -> None:
    import struct

    from keystone13.stats import summarize_python
    from keystone13.vectors import SplitMix64

    rng = SplitMix64(5)
    for dim in (1, 3, 64, 257):
        vectors = [rng.vector(dim, 1.0, 3.0) for _ in range(5)]
        vectors.append([float("nan"), float("inf"), -float("inf"), 2e7, *rng.vector(dim)][:dim])
        path = tmp_path / f"v{dim}.f64"
        path.write_bytes(b"".join(struct.pack(f"<{dim}d", *v) for v in vectors))
        out = rs("summarize", "--dim", str(dim), "--input", str(path))
        assert out.returncode == 0, out.stderr
        for v, row in zip(vectors, json.loads(out.stdout), strict=True):
            s = summarize_python(v, -1e6, 1e6, 1e-12)
            assert row["counts"] == [s.n, s.nan, s.posinf, s.neginf, s.out_of_bounds]
            assert row["bits"] == [struct.pack(">d", x).hex() for x in (s.minimum, s.maximum, s.mean, s.std, s.rms, s.spike_z)]
