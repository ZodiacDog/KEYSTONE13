# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab
# KEYSTONE13 · contributor: Korg (AI assistant)
"""KAGAMI report renderers: JSON (canonical), Markdown and plain text."""

from __future__ import annotations

import json
import math
from typing import Any


def _clean(obj: Any) -> Any:
    """Non-finite floats -> None so the JSON stays standard."""
    if isinstance(obj, float):
        return obj if math.isfinite(obj) else None
    if isinstance(obj, dict):
        return {k: _clean(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_clean(v) for v in obj]
    return obj


def to_json(report: dict[str, Any], *, indent: int | None = 2) -> str:
    return json.dumps(_clean(report), indent=indent, sort_keys=True, allow_nan=False)


def _z(a: dict[str, Any]) -> str:
    z = a["layer2"]["z"]
    if not z:
        return str(a["layer2"]["status"])
    return " ".join(f"{k}={v:+.2f}" if isinstance(v, float) else f"{k}=?" for k, v in dict(z).items())


def _head_state(report: dict[str, Any]) -> str:
    head = report["head"]
    if not head["present"]:
        return "missing"
    return "OK" if not head["faults"] else ", ".join(head["faults"])


def to_markdown(report: dict[str, Any], *, limit: int = 200) -> str:
    lines = [
        f"# KEYSTONE13 audit: `{report['chain_id']}`",
        "",
        f"**Chain verdict: {report['verdict']}**  ",
        f"Blocks: {report['blocks']} · layer disagreements: {report['disagreements']} · "
        f"first HALT: {report['first_halt'] if report['first_halt'] is not None else 'none'}  ",
        f"Policy digest: `{report['policy_digest']}` (genesis lock {'OK' if report['genesis_ok'] else 'BROKEN'})  ",
        f"Merkle root: `{report['head']['merkle_root']}` · signed head: "
        f"{_head_state(report)}",
        "",
        "| Verdict | Blocks |",
        "|---|---:|",
    ]
    lines += [f"| {name} | {count} |" for name, count in report["counts"].items()]
    if report["chain_faults"]:
        lines += ["", f"Chain-level faults: {', '.join(report['chain_faults'])}"]
    lines += ["", "## Blocks that need attention", ""]
    flagged = [a for a in report["assessments"] if a["verdict"] != "VERIFIED"]
    if not flagged:
        lines.append("None: every block is VERIFIED.")
    for a in flagged[:limit]:
        lines += [
            f"### #{a['index']} `{a['block_id']}` (generation {a['generation']}): {a['verdict']}",
            "",
            f"- Layers: L1 {'pass' if a['layer1']['pass'] else 'FAIL'} · L2 {a['layer2']['status']} · "
            f"L3 {'pass' if a['layer3']['pass'] else 'FAIL'} · disagreement: {'yes' if a['disagreement'] else 'no'}",
            f"- Robust z: {_z(a)}; spike z {a['layer2']['spike_t'] / 10:.1f}; std {a['layer2']['std_pct']}% of baseline",
            f"- Why: {a['explanation']}",
            f"- Do: {a['recommended_action']}",
            f"- Route: {a['route']['action']} (strikes {a['route']['strikes']}, tier {a['route']['tier']})",
            "",
        ]
    if len(flagged) > limit:
        lines.append(f"... and {len(flagged) - limit} more flagged blocks (see the JSON report).")
    return "\n".join(lines).rstrip() + "\n"


def to_text(report: dict[str, Any], *, limit: int = 50) -> str:
    lines = [
        f"KEYSTONE13 audit  chain={report['chain_id']}  blocks={report['blocks']}",
        f"VERDICT: {report['verdict']}   disagreements={report['disagreements']}   "
        f"first_halt={report['first_halt']}",
        f"policy {report['policy_digest'][:16]}...  genesis_lock={'ok' if report['genesis_ok'] else 'BROKEN'}  "
        f"head={'missing' if not report['head']['present'] else (','.join(report['head']['faults']) or 'ok')}",
        "  " + "  ".join(f"{k}={v}" for k, v in report["counts"].items() if v),
    ]
    flagged = [a for a in report["assessments"] if a["verdict"] != "VERIFIED"]
    for a in flagged[:limit]:
        lines.append(f"  #{a['index']:<5} {a['verdict']:<21} {a['route']['action']:<14} {a['explanation']}")
    if len(flagged) > limit:
        lines.append(f"  ... {len(flagged) - limit} more")
    return "\n".join(lines) + "\n"
