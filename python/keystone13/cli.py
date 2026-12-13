# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab
# KEYSTONE13 · contributor: Korg (AI assistant)
"""keystone13 command-line tool."""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any

from . import __version__, bundle, codec, native, report, stats
from .chain import KeystoneChain
from .keys import read_key, write_new_key
from .policy import VerificationPolicy

POLICY_FLAGS = ("value_min", "value_max", "baseline_blocks", "z_limit_t", "spike_limit_t", "collapse_pct",
                "mad_floor", "drift_window", "drift_step_pct", "drift_total_pct", "quarantine_strikes",
                "reject_constant")


def _load(path: str, key: bytes, flux_key: bytes | None = None) -> KeystoneChain:
    with open(path, "rb") as handle:
        return bundle.load_chain(handle.read(), key, flux_key=flux_key)


def _save(path: str, chain: KeystoneChain, codec_name: str = codec.CODEC_RAW, flux_key: bytes | None = None) -> int:
    data = bundle.dump_chain(chain, codec_name, flux_key=flux_key)
    tmp = path + ".tmp"
    with open(tmp, "wb") as handle:
        handle.write(data)
    os.replace(tmp, path)
    return len(data)


def _policy_from_args(args: argparse.Namespace) -> VerificationPolicy:
    data: dict[str, Any] = {}
    if args.policy:
        with open(args.policy, encoding="utf-8") as handle:
            data.update(json.load(handle))
    for name in POLICY_FLAGS:
        value = getattr(args, name, None)
        if value is not None:
            data[name] = value
    if args.dim is not None:
        data["dim"] = args.dim
    if "dim" not in data:
        raise SystemExit("init: --dim (or a policy file with 'dim') is required")
    return VerificationPolicy.from_dict(data)


def _read_vectors(path: str, dim: int | None) -> list[dict[str, Any]]:
    if path.endswith(".f64"):
        if not dim:
            raise SystemExit("ingest: --dim is required for raw .f64 input")
        from .block import payload_values

        with open(path, "rb") as handle:
            raw = handle.read()
        if len(raw) % (8 * dim):
            raise SystemExit(f"ingest: {path} is not a whole number of {dim}-value float64 vectors")
        values = payload_values(raw)
        return [{"vector": values[i:i + dim]} for i in range(0, len(values), dim)]
    items: list[dict[str, Any]] = []
    with open(path, encoding="utf-8") as handle:
        text = handle.read()
    stripped = text.lstrip()
    if stripped.startswith("[") and stripped.rstrip().endswith("]") and "\n[" not in stripped:
        rows = json.loads(stripped)
        rows = rows if rows and isinstance(rows[0], (list, dict)) else [rows]
    else:
        rows = [json.loads(line) for line in text.splitlines() if line.strip()]
    for row in rows:
        items.append(row if isinstance(row, dict) else {"vector": row})
    return items


def cmd_init(args: argparse.Namespace) -> int:
    if os.path.exists(args.chain) and not args.force:
        raise SystemExit(f"init: {args.chain} exists (use --force to overwrite)")
    if os.path.exists(args.key_file):
        key = read_key(args.key_file)
        print(f"using existing key {args.key_file}")
    else:
        key = write_new_key(args.key_file)
        print(f"wrote new 32-byte key to {args.key_file} (mode 0600): keep it secret, keep a backup")
    policy = _policy_from_args(args)
    chain = KeystoneChain.create(policy, key, args.chain_id)
    _save(args.chain, chain)
    print(f"initialized {args.chain}: dim={policy.dim} policy digest {policy.digest().hex()}")
    return 0


def cmd_ingest(args: argparse.Namespace) -> int:
    key = read_key(args.key_file)
    chain = _load(args.chain, key)
    rows = _read_vectors(args.input, args.dim or chain.policy.dim)
    appended = 0
    worst = 0
    for row in rows:
        result = chain.ingest(row["vector"], generation=row.get("generation", args.generation),
                              metadata=row.get("metadata"), block_id=row.get("id"),
                              timestamp_ns=row.get("timestamp_ns"))
        a = result.assessment
        appended += result.appended
        worst = max(worst, a.verdict)
        if not args.quiet or a.verdict:
            print(f"{a.position:>6} {a.verdict_name:<21} {a.action_name:<14} {a.explanation}")
        if chain.halted:
            print("ingestion HALTED by the quarantine router; review the verdicts above", file=sys.stderr)
            break
    _save(args.chain, chain)
    print(f"appended {appended} of {len(rows)} vectors; chain now has {len(chain)} blocks")
    return 2 if chain.halted else 0


def _report(args: argparse.Namespace) -> dict[str, Any]:
    key = read_key(args.key_file)
    chain = _load(args.chain, key)
    pin = bytes.fromhex(args.expect_policy) if args.expect_policy else None
    return chain.verify(expected_policy_digest=pin).to_dict()


def cmd_verify(args: argparse.Namespace) -> int:
    rep = _report(args)
    if args.json:
        print(report.to_json(rep))
    else:
        print(report.to_text(rep, limit=args.limit), end="")
    return int(rep["verdict_code"])


def cmd_audit(args: argparse.Namespace) -> int:
    rep = _report(args)
    if args.format == "json":
        text = report.to_json(rep)
    elif args.format == "md":
        text = report.to_markdown(rep)
    else:
        text = report.to_text(rep)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as handle:
            handle.write(text if text.endswith("\n") else text + "\n")
        print(f"wrote {args.format} report to {args.output}: {rep['verdict']}")
    else:
        print(text, end="" if text.endswith("\n") else "\n")
    if args.flux_out:
        flux_key = read_key(args.flux_key_file) if args.flux_key_file else None
        with open(args.flux_out, "wb") as handle:
            handle.write(bundle.dump_report(json.loads(report.to_json(rep, indent=None)), flux_key=flux_key))
    return int(rep["verdict_code"])


def cmd_pack(args: argparse.Namespace) -> int:
    key = read_key(args.key_file)
    chain = _load(args.chain, key)
    flux_key = read_key(args.flux_key_file) if args.flux_key_file else None
    raw = len(bundle.dump_chain(chain, codec.CODEC_RAW))
    size = _save(args.output, chain, args.codec, flux_key)
    payload = sum(len(b.payload) for b in chain.blocks)
    print(f"packed {len(chain)} blocks ({payload} payload bytes) into {args.output}: {size} bytes "
          f"[{args.codec}{', FLX3 signed' if flux_key else ', FLX2'}]; raw envelope {raw} bytes, "
          f"ratio {raw / size:.3f}x")
    return 0


def cmd_unpack(args: argparse.Namespace) -> int:
    key = read_key(args.key_file)
    flux_key = read_key(args.flux_key_file) if args.flux_key_file else None
    chain = _load(args.input, key, flux_key)
    rep = chain.verify()
    _save(args.output, chain)
    print(f"unpacked {len(chain)} blocks to {args.output}: {rep.verdict}")
    return int(rep.verdict_code)


def cmd_demo(args: argparse.Namespace) -> int:
    from .demo import build_scenario, demo_key

    key = read_key(args.key_file) if args.key_file else demo_key(args.seed)
    chain, log = build_scenario(args.scenario, args.dim, args.seed, key)
    _save(args.chain, chain, args.codec)
    rejected = sum(1 for a in log if a.action not in (0, 1, 2))
    print(f"{args.scenario}: {len(log)} vectors, {len(chain)} blocks appended, {rejected} rejected/halted -> {args.chain}")
    if not args.key_file:
        print("(signed with the public demo key; never use it for real data)")
    return 0


def cmd_benchmark(args: argparse.Namespace) -> int:
    from .bench import format_results, run_benchmarks

    results = run_benchmarks(blocks=args.blocks, dim=args.dim, repeat=args.repeat, rust_binary=args.rust)
    print(json.dumps(results, indent=2) if args.json else format_results(results))
    return 0


def cmd_selftest(args: argparse.Namespace) -> int:
    from .selftest import run_selftest

    return 0 if run_selftest(verbose=True) else 1


def cmd_info(args: argparse.Namespace) -> int:
    print(f"keystone13 {__version__}")
    print(f"summary backend: {stats.backend()}")
    print(f"native library: {native.library_path() or native.load_error()}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="keystone13", description="KEYSTONE13: three-layer data verification "
                                "(numeric, statistical, keyed provenance) with KAGAMI editorial verdicts.")
    p.add_argument("--version", action="version", version=f"keystone13 {__version__}")
    p.add_argument("--backend", choices=("auto", "python", "native"), default="auto")
    sub = p.add_subparsers(dest="command", required=True)

    def chain_args(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("--chain", required=True, help="chain file (a FLUX 2.1 frame)")
        sp.add_argument("--key-file", required=True, help="32-byte key (raw or 64 hex characters)")

    sp = sub.add_parser("init", help="create a chain (and a key file if it does not exist)")
    chain_args(sp)
    sp.add_argument("--dim", type=int)
    sp.add_argument("--policy", help="JSON file with VerificationPolicy fields")
    sp.add_argument("--chain-id", default="keystone13")
    sp.add_argument("--force", action="store_true")
    for name in POLICY_FLAGS:
        sp.add_argument("--" + name.replace("_", "-"), dest=name,
                        type=float if name in ("value_min", "value_max", "mad_floor") else int)
    sp.set_defaults(func=cmd_init)

    sp = sub.add_parser("ingest", help="verify and append vectors (.jsonl, .json or raw .f64)")
    chain_args(sp)
    sp.add_argument("--input", required=True)
    sp.add_argument("--dim", type=int)
    sp.add_argument("--generation", type=int)
    sp.add_argument("--quiet", action="store_true", help="only print non-VERIFIED blocks")
    sp.set_defaults(func=cmd_ingest)

    for name, func, helptext in (("verify", cmd_verify, "verify a chain; exit code = verdict code"),
                                 ("audit", cmd_audit, "full KAGAMI report (json, md or text)")):
        sp = sub.add_parser(name, help=helptext)
        chain_args(sp)
        sp.add_argument("--expect-policy", help="pin the policy digest (hex); a different policy fails")
        if name == "verify":
            sp.add_argument("--json", action="store_true")
            sp.add_argument("--limit", type=int, default=50)
        else:
            sp.add_argument("--format", choices=("json", "md", "text"), default="md")
            sp.add_argument("--output", "-o")
            sp.add_argument("--flux-out", help="also write the report as a FLUX 2.1 audit bundle")
            sp.add_argument("--flux-key-file", help="sign the FLUX audit bundle (FLX3)")
        sp.set_defaults(func=func)

    sp = sub.add_parser("pack-flux", help="re-encode a chain as a compressed and/or signed FLUX envelope")
    chain_args(sp)
    sp.add_argument("--output", "-o", required=True)
    sp.add_argument("--codec", choices=codec.CODECS, default=codec.CODEC_SRLE)
    sp.add_argument("--flux-key-file", help="sign the envelope with FLUX FLX3 HMAC-SHA256")
    sp.set_defaults(func=cmd_pack)

    sp = sub.add_parser("unpack-flux", help="check a FLUX envelope, verify the chain, write a plain chain file")
    sp.add_argument("--input", required=True)
    sp.add_argument("--key-file", required=True)
    sp.add_argument("--output", "-o", required=True)
    sp.add_argument("--flux-key-file")
    sp.set_defaults(func=cmd_unpack)

    sp = sub.add_parser("demo", help="build a demo scenario chain (clean, mixed, collapse)")
    sp.add_argument("--scenario", default="mixed", choices=("clean", "mixed", "collapse"))
    sp.add_argument("--chain", required=True)
    sp.add_argument("--key-file", help="default: the public demo key")
    sp.add_argument("--dim", type=int, default=64)
    sp.add_argument("--seed", type=int, default=13)
    sp.add_argument("--codec", choices=codec.CODECS, default=codec.CODEC_RAW)
    sp.set_defaults(func=cmd_demo)

    sp = sub.add_parser("benchmark", help="measure throughput and FLUX envelope sizes on this machine")
    sp.add_argument("--blocks", type=int, default=2000)
    sp.add_argument("--dim", type=int, default=256)
    sp.add_argument("--repeat", type=int, default=3)
    sp.add_argument("--rust", help="path to keystone13-rs to include native Rust numbers")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=cmd_benchmark)

    sp = sub.add_parser("selftest", help="run the built-in checks (crypto vectors, FLUX vector, attacks)")
    sp.set_defaults(func=cmd_selftest)
    sp = sub.add_parser("info", help="version and backend")
    sp.set_defaults(func=cmd_info)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    stats.set_backend(args.backend)
    return int(args.func(args))
