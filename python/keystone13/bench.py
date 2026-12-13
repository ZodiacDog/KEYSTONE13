# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab
# KEYSTONE13 · contributor: Korg (AI assistant)
"""Honest throughput and size measurements on the current machine.

Numbers depend on the CPU, Python version and load; `keystone13 benchmark --json` records the
platform with the results. The same seeded vectors are used for every backend.
"""

from __future__ import annotations

import json
import platform
import struct
import subprocess
import sys
import time
import zlib
from collections.abc import Callable
from typing import Any

from . import __version__, bundle, codec, native, stats
from .chain import KeystoneChain
from .demo import demo_key
from .policy import VerificationPolicy
from .vectors import SplitMix64


def _best(repeat: int, fn: Callable[[], Any]) -> tuple[float, Any]:
    best = float("inf")
    result = None
    for _ in range(max(1, repeat)):
        t0 = time.perf_counter()
        result = fn()
        best = min(best, time.perf_counter() - t0)
    return best, result


def _rate(seconds: float, blocks: int, mb: float) -> dict[str, float]:
    return {"seconds": seconds, "blocks_per_sec": blocks / seconds, "mb_per_sec": mb / seconds}


def _build(vectors: list[list[float]], dim: int) -> KeystoneChain:
    chain = KeystoneChain.create(VerificationPolicy(dim=dim), demo_key(1), "bench")
    for i, vec in enumerate(vectors):
        chain.ingest(vec, generation=0, timestamp_ns=i)
        if chain.halted:
            chain.resume()
    return chain


def _chain_from(vectors: list[list[float]], dim: int) -> KeystoneChain:
    previous = stats.backend()
    stats.set_backend("native" if native.available() else "python")
    try:
        return _build(vectors, dim)
    finally:
        stats.set_backend("auto" if previous == "native" else previous)


def compression(vectors: list[list[float]], dim: int) -> dict[str, Any]:
    """FLUX envelope sizes for three kinds of float64 data, raw vs k13-srle1 (zlib shown for reference)."""
    as_f32 = [[struct.unpack("<f", struct.pack("<f", x))[0] for x in v] for v in vectors]
    counts = [[float(int((x + 4.0) * 512.0)) for x in v] for v in vectors]  # 12-bit ADC-style readings
    out = {}
    for name, data in (("gaussian_float64", vectors), ("float32_widened", as_f32), ("integer_counts", counts)):
        chain = _chain_from(data, dim)
        raw = bundle.dump_chain(chain, codec.CODEC_RAW)
        packed = bundle.dump_chain(chain, codec.CODEC_SRLE)
        payload = b"".join(b.payload for b in chain.blocks)
        out[name] = {"payload_bytes": len(payload), "flux_raw_bytes": len(raw), "flux_srle_bytes": len(packed),
                     "srle_ratio": len(raw) / len(packed),
                     "zlib6_payload_ratio_reference": len(payload) / len(zlib.compress(payload, 6))}
    return out


def run_benchmarks(blocks: int = 2000, dim: int = 256, repeat: int = 3, rust_binary: str | None = None) -> dict[str, Any]:
    rng = SplitMix64(42)
    vectors = [rng.vector(dim) for _ in range(blocks)]
    mb = blocks * dim * 8 / 1e6
    results: dict[str, Any] = {
        "keystone13": __version__, "python": sys.version.split()[0], "platform": platform.platform(),
        "machine": platform.machine(), "blocks": blocks, "dim": dim, "payload_mb": mb, "repeat": repeat,
        "backends": {},
    }
    backends = ["python"] + (["native"] if native.available() else [])
    previous = stats.backend()
    for name in backends:
        stats.set_backend(name)
        use_native = name == "native"
        t_ingest, chain = _best(repeat, lambda: _build(vectors, dim))
        t_verify, _ = _best(repeat, chain.verify)
        p = chain.policy

        def summarize_all(p: VerificationPolicy = p) -> list[stats.BlockSummary]:
            return [stats.summarize(v, p.value_min, p.value_max, p.mad_floor) for v in vectors]

        def pack(c: KeystoneChain = chain, nat: bool = use_native) -> bytes:
            return bundle.dump_chain(c, codec.CODEC_SRLE, use_native=nat)

        t_summary, _ = _best(repeat, summarize_all)
        t_pack, packed = _best(repeat, pack)

        def unpack(data: bytes = packed, nat: bool = use_native) -> KeystoneChain:
            return bundle.load_chain(data, demo_key(1), use_native=nat)

        t_unpack, _ = _best(repeat, unpack)
        results["backends"]["python-pure" if name == "python" else "python+rust-ctypes"] = {
            "ingest": _rate(t_ingest, blocks, mb), "verify": _rate(t_verify, blocks, mb),
            "summarize": _rate(t_summary, blocks, mb), "pack_srle": _rate(t_pack, blocks, mb),
            "unpack_srle": _rate(t_unpack, blocks, mb),
        }
    stats.set_backend("auto" if previous == "native" else previous)
    if rust_binary:
        out = subprocess.run([rust_binary, "benchmark", "--blocks", str(blocks), "--dim", str(dim),
                              "--repeat", str(repeat), "--json"], capture_output=True, text=True, check=True, timeout=900)
        rust = json.loads(out.stdout)
        results["backends"]["rust-native"] = {k: rust[k] for k in ("ingest", "verify", "summarize", "pack_srle", "unpack_srle")}
    results["compression"] = compression(vectors[: min(blocks, 400)], dim)
    return results


def format_results(r: dict[str, Any]) -> str:
    lines = [f"KEYSTONE13 {r['keystone13']} benchmark · {r['blocks']} blocks x {r['dim']} float64 "
             f"({r['payload_mb']:.2f} MB payload) · best of {r['repeat']} · Python {r['python']} · {r['machine']}",
             "", f"{'backend':<20} {'operation':<12} {'blocks/s':>12} {'MB/s':>10}"]
    for backend, ops in r["backends"].items():
        for op, m in ops.items():
            lines.append(f"{backend:<20} {op:<12} {m['blocks_per_sec']:>12,.0f} {m['mb_per_sec']:>10.2f}")
    lines += ["", f"{'FLUX envelope (400 blocks)':<26} {'raw bytes':>11} {'k13-srle1':>11} {'ratio':>7} {'zlib-6 ref':>11}"]
    for name, c in r["compression"].items():
        lines.append(f"{name:<26} {c['flux_raw_bytes']:>11,} {c['flux_srle_bytes']:>11,} {c['srle_ratio']:>6.3f}x "
                     f"{c['zlib6_payload_ratio_reference']:>10.3f}x")
    return "\n".join(lines)
