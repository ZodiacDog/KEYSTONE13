# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab
# KEYSTONE13 · contributor: Korg (AI assistant)
from __future__ import annotations

import json
import os
import struct
from pathlib import Path

import pytest
from keystone13 import cli, keys

from .conftest import rust_binary


def run(*args: str) -> int:
    return cli.main(list(args))


def test_init_ingest_verify_audit(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    chain, key = str(tmp_path / "c.k13"), str(tmp_path / "k.key")
    assert run("init", "--chain", chain, "--key-file", key, "--dim", "4", "--baseline-blocks", "4") == 0
    assert oct(os.stat(key).st_mode & 0o777) == "0o600" and len(keys.read_key(key)) == 32
    with pytest.raises(SystemExit):  # refuses to overwrite
        run("init", "--chain", chain, "--key-file", key, "--dim", "4")
    rows = [{"vector": [0.1 * i, 0.2, -0.3 + 0.01 * i, 1.0 + 0.02 * i], "metadata": {"src": "t"}} for i in range(6)]
    rows.append({"vector": [float("nan"), 0, 0, 0]})
    jsonl = tmp_path / "in.jsonl"
    jsonl.write_text("\n".join(json.dumps(r) for r in rows))
    f64 = tmp_path / "in.f64"
    f64.write_bytes(struct.pack("<8d", 0.11, 0.2, -0.25, 1.01, 0.12, 0.21, -0.26, 1.02))
    run("ingest", "--chain", chain, "--key-file", key, "--input", str(jsonl))
    # block 5 (spread jump), then the two raw vectors: the third abnormal block in a row HALTs ingestion
    assert run("ingest", "--chain", chain, "--key-file", key, "--input", str(f64), "--quiet") == 2
    capsys.readouterr()
    code = run("verify", "--chain", chain, "--key-file", key, "--json")
    rep = json.loads(capsys.readouterr().out)
    assert code == rep["verdict_code"] and rep["blocks"] == 7 and rep["first_halt"] is None  # a HALTed vector is not appended
    for fmt in ("json", "md", "text"):
        out = tmp_path / f"r.{fmt}"
        run("audit", "--chain", chain, "--key-file", key, "--format", fmt, "-o", str(out),
            "--flux-out", str(tmp_path / "r.flux"), "--flux-key-file", key)
        assert out.stat().st_size > 100
    assert run("verify", "--chain", chain, "--key-file", key, "--expect-policy", "00" * 32) == 2


def test_pack_unpack_demo_info_selftest(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    chain = str(tmp_path / "d.k13")
    assert run("demo", "--scenario", "clean", "--chain", chain, "--dim", "16") == 0
    demo_key = tmp_path / "demo.key"
    demo_key.write_text(bytes((13 + i * 13) & 255 for i in range(32)).hex())
    packed, plain = str(tmp_path / "p.flux"), str(tmp_path / "u.k13")
    assert run("pack-flux", "--chain", chain, "--key-file", str(demo_key), "-o", packed,
               "--flux-key-file", str(demo_key)) == 0
    assert os.path.getsize(packed) < os.path.getsize(chain)
    assert run("unpack-flux", "--input", packed, "--key-file", str(demo_key), "-o", plain,
               "--flux-key-file", str(demo_key)) == 0
    assert Path(plain).read_bytes() == Path(chain).read_bytes()
    assert run("info") == 0
    assert run("--backend", "python", "selftest") == 0
    assert "PASS" in capsys.readouterr().out


def test_benchmark_command(capsys: pytest.CaptureFixture[str]) -> None:
    args = ["benchmark", "--blocks", "40", "--dim", "16", "--repeat", "1", "--json"]
    rs = rust_binary()
    if rs:
        args += ["--rust", rs]
    assert run(*args) == 0
    res = json.loads(capsys.readouterr().out)
    assert res["blocks"] == 40 and "python-pure" in res["backends"]
    assert res["compression"]["integer_counts"]["srle_ratio"] > 1.0


def test_bad_inputs(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        keys.parse_key(b"abc")
    assert keys.parse_key(b"\x01" * 32) == b"\x01" * 32
    assert keys.parse_key(("ab" * 32 + "\n").encode()) == b"\xab" * 32
    with pytest.raises(SystemExit):
        run("verify")
