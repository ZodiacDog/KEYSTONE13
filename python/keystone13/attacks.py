# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab
# KEYSTONE13 · contributor: Korg (AI assistant)
"""Attacks on stored chains, used by the self-test, the adversarial tests and the parity check.

Each function takes the decoded bundle value (what `flux.decode` returns for a chain file, raw
codec) and returns a modified copy, exactly as an attacker with write access to the file but
without the 32-byte key could produce it.
"""

from __future__ import annotations

import copy
import struct
from typing import Any

from . import crypto
from .block import canonical_metadata, header_bytes
from .policy import VerificationPolicy

Value = dict[str, Any]


def _copy(value: Value) -> Value:
    return copy.deepcopy(value)


def bitflip(value: Value, block: int, bit: int) -> Value:
    """Flip one bit of a block's float64 payload (bit 0 = lowest mantissa bit of value 0)."""
    out = _copy(value)
    data = bytearray(out["blocks"][block]["data"])
    data[bit // 8] ^= 1 << (bit % 8)
    out["blocks"][block]["data"] = bytes(data)
    return out


def set_value(value: Value, block: int, position: int, new: float) -> Value:
    """Overwrite one float64 in a stored block (e.g. NaN or Inf injection)."""
    out = _copy(value)
    data = bytearray(out["blocks"][block]["data"])
    struct.pack_into("<d", data, position * 8, new)
    out["blocks"][block]["data"] = bytes(data)
    return out


def reorder(value: Value, i: int, j: int) -> Value:
    out = _copy(value)
    blocks = out["blocks"]
    blocks[i], blocks[j] = blocks[j], blocks[i]
    return out


def drop(value: Value, i: int) -> Value:
    out = _copy(value)
    del out["blocks"][i]
    return out


def truncate(value: Value, keep: int) -> Value:
    """Cut the chain to its first `keep` blocks, leaving the stored head untouched."""
    out = _copy(value)
    out["blocks"] = out["blocks"][:keep]
    return out


def truncate_and_fix_head(value: Value, keep: int) -> Value:
    """Truncate and recompute the head's count and Merkle root (the head tag cannot be recomputed)."""
    out = truncate(value, keep)
    leaves = [crypto.merkle_leaf(i, b["hash"], b["tag"]) for i, b in enumerate(out["blocks"])]
    out["head"]["count"] = keep
    out["head"]["root"] = crypto.merkle_root(leaves)
    return out


def forge_genesis(value: Value, attacker_key: bytes) -> Value:
    out = _copy(value)
    policy = VerificationPolicy.from_canonical(out["policy"])
    out["genesis"] = crypto.genesis_tag(attacker_key, policy.digest(), out["chain_id"])
    return out


def swap_policy(value: Value, **changes: Any) -> Value:
    """ATK-14: loosen thresholds in the stored policy, keeping every tag as it was."""
    out = _copy(value)
    policy = VerificationPolicy.from_canonical(out["policy"]).to_dict()
    policy.update(changes)
    out["policy"] = VerificationPolicy.from_dict(policy).canonical_bytes()
    return out


def rebuild(value: Value, attacker_key: bytes, *, policy_changes: dict[str, Any] | None = None) -> Value:
    """ATK-12 full chain rebuild: recompute every hash, link, tag, genesis and head with a key the
    attacker controls (optionally after loosening the policy too). Payload edits made before calling
    this become internally consistent; only the real key can tell."""
    out = swap_policy(value, **(policy_changes or {}))
    policy = VerificationPolicy.from_canonical(out["policy"])
    digest = policy.digest()
    out["genesis"] = crypto.genesis_tag(attacker_key, digest, out["chain_id"])
    prev = out["genesis"]
    leaves = []
    for i, b in enumerate(out["blocks"]):
        b["index"] = i
        header = header_bytes(i, b["id"], b["gen"], b["ts"], b["dim"], canonical_metadata(b["meta"]))
        b["prev"] = prev
        b["hash"] = crypto.sha256(header + b["data"])
        b["tag"] = crypto.block_tag(attacker_key, digest, prev, b["hash"])
        prev = b["tag"]
        leaves.append(crypto.merkle_leaf(i, b["hash"], b["tag"]))
    root = crypto.merkle_root(leaves)
    out["head"] = {"count": len(out["blocks"]), "root": root,
                   "tag": crypto.head_tag(attacker_key, digest, out["genesis"], len(out["blocks"]), root)}
    return out
