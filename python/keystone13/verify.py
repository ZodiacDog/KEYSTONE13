# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab
# KEYSTONE13 · contributor: Korg (AI assistant)
"""Full-chain verification: every block through Layers 1-3, then the chain-level checks."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from . import __version__, crypto
from . import decisions as d
from .block import BlockError, payload_values
from .engine import Analyzer, Assessment

if TYPE_CHECKING:
    from .chain import KeystoneChain


@dataclass
class ChainReport:
    chain_id: str
    policy: dict[str, Any]
    policy_digest: bytes
    genesis_ok: bool
    policy_pin_ok: bool | None
    head_present: bool
    head_faults: list[str]
    merkle_root: bytes
    stored_root: bytes | None
    assessments: list[Assessment]
    chain_faults: list[str]
    verdict_code: int
    first_halt: int | None
    analyzer: Analyzer = field(repr=False)

    @property
    def verdict(self) -> str:
        return d.VERDICT_NAMES[self.verdict_code]

    @property
    def ok(self) -> bool:
        return self.verdict_code == d.VERIFIED

    def counts(self) -> dict[str, int]:
        out = {name: 0 for name in d.VERDICT_NAMES}
        for a in self.assessments:
            out[a.verdict_name] += 1
        return out

    def disagreements(self) -> int:
        return sum(1 for a in self.assessments if a.disagreement)

    def to_dict(self) -> dict[str, Any]:
        return {
            "keystone13": __version__,
            "chain_id": self.chain_id,
            "policy": dict(self.policy),
            "policy_digest": self.policy_digest.hex(),
            "blocks": len(self.assessments),
            "verdict": self.verdict,
            "verdict_code": self.verdict_code,
            "chain_faults": list(self.chain_faults),
            "genesis_ok": self.genesis_ok,
            "policy_pin_ok": self.policy_pin_ok,
            "head": {"present": self.head_present, "faults": list(self.head_faults),
                     "merkle_root": self.merkle_root.hex(),
                     "stored_root": None if self.stored_root is None else self.stored_root.hex()},
            "counts": self.counts(),
            "disagreements": self.disagreements(),
            "first_halt": self.first_halt,
            "assessments": [a.to_dict() for a in self.assessments],
        }


def verify_chain(chain: KeystoneChain, *, expected_policy_digest: bytes | None = None) -> ChainReport:
    key = chain.key_for_verification()
    policy = chain.policy
    digest = policy.digest()
    chain_faults: list[str] = []
    genesis_ok = crypto.equal(crypto.genesis_tag(key, digest, chain.chain_id), chain.genesis_tag)
    if not genesis_ok:
        chain_faults.append("POLICY_LOCK")
    pin_ok: bool | None = None
    if expected_policy_digest is not None:
        pin_ok = crypto.equal(digest, expected_policy_digest)
        if not pin_ok:
            chain_faults.append("POLICY_PIN")
    policy_broken = bool(chain_faults)

    analyzer = Analyzer(policy)
    assessments: list[Assessment] = []
    blocks = chain.blocks
    first_halt: int | None = None
    for i, block in enumerate(blocks):
        seq: list[str] = []
        if block.index != i:
            seq.append("INDEX")
        if i > 0 and block.generation < blocks[i - 1].generation:
            seq.append("GENERATION")
        if i > 0 and block.timestamp_ns < blocks[i - 1].timestamp_ns:
            seq.append("TIMESTAMP")
        crypt: list[str] = []
        if policy_broken:
            crypt.append("POLICY")
        try:
            computed = block.compute_hash()
        except BlockError:
            computed = b""
        if not crypto.equal(computed, block.block_hash):
            crypt.append("HASH")
        expected_prev = chain.genesis_tag if i == 0 else blocks[i - 1].hmac_tag
        if not crypto.equal(block.prev_hash, expected_prev):
            crypt.append("LINK")
        if not crypto.equal(crypto.block_tag(key, digest, block.prev_hash, computed), block.hmac_tag):
            crypt.append("HMAC")
        a = analyzer.assess(i, block.block_id, block.generation, payload_values(block.payload), seq, crypt)
        analyzer.commit(a)
        if a.action == d.HALT and first_halt is None:
            first_halt = i
        assessments.append(a)

    root = crypto.merkle_root([b.merkle_leaf(i) for i, b in enumerate(blocks)])
    stored = chain.stored_head
    head_faults: list[str] = []
    if stored is not None:
        if stored.count != len(blocks):
            head_faults.append("HEAD_COUNT")
        if not crypto.equal(stored.merkle_root, root):
            head_faults.append("HEAD_ROOT")
        expected = crypto.head_tag(key, digest, chain.genesis_tag, stored.count, stored.merkle_root)
        if not crypto.equal(expected, stored.tag):
            head_faults.append("HEAD_TAG")
    chain_faults.extend(head_faults)

    n = any(a.numeric_faults for a in assessments)
    q = any(a.sequence_faults for a in assessments)
    c = bool(chain_faults) or any(a.crypto_faults for a in assessments)
    s = any(a.l2_status == "fail" for a in assessments)
    t = any(a.trend for a in assessments)
    verdict = d.kagami_verdict(int(n), int(q), int(c), int(s), int(t))
    return ChainReport(chain.chain_id, policy.to_dict(), digest, genesis_ok, pin_ok, stored is not None,
                       head_faults, root, None if stored is None else stored.merkle_root, assessments,
                       chain_faults, verdict, first_halt, analyzer)
