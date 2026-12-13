# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab
# KEYSTONE13 · contributor: Korg (AI assistant)
"""Layer 3 primitives: HMAC-SHA256 chain tags and an RFC 6962 SHA-256 Merkle tree.

All tags are HMAC-SHA256 (RFC 2104) under a 32-byte secret key, using the standard library
`hmac` and `hashlib` modules. Domain-separation prefixes keep a tag of one kind from ever being
accepted as another.
"""

from __future__ import annotations

import hashlib
import hmac
import struct

KEY_SIZE = 32
GENESIS_DOMAIN = b"K13-GENESIS-v1"
BLOCK_DOMAIN = b"K13-BLOCK-v1"
HEAD_DOMAIN = b"K13-HEAD-v1"
_U16 = struct.Struct("<H")
_U64 = struct.Struct("<Q")


class ChainKeyError(ValueError):
    """The chain key is not exactly 32 bytes."""


def check_key(key: bytes) -> bytes:
    if not isinstance(key, (bytes, bytearray)) or len(key) != KEY_SIZE:
        raise ChainKeyError(f"the chain key must be exactly {KEY_SIZE} bytes")
    return bytes(key)


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def hmac256(key: bytes, *parts: bytes) -> bytes:
    mac = hmac.new(key, digestmod=hashlib.sha256)
    for part in parts:
        mac.update(part)
    return mac.digest()


def equal(a: bytes, b: bytes) -> bool:
    """Constant-time comparison."""
    return hmac.compare_digest(a, b)


def genesis_tag(key: bytes, policy_digest: bytes, chain_id: str) -> bytes:
    raw = chain_id.encode("utf-8")
    return hmac256(key, GENESIS_DOMAIN, policy_digest, _U16.pack(len(raw)), raw)


def block_tag(key: bytes, policy_digest: bytes, prev: bytes, block_hash: bytes) -> bytes:
    return hmac256(key, BLOCK_DOMAIN, policy_digest, prev, block_hash)


def head_tag(key: bytes, policy_digest: bytes, genesis: bytes, count: int, root: bytes) -> bytes:
    return hmac256(key, HEAD_DOMAIN, policy_digest, genesis, _U64.pack(count), root)


def merkle_leaf(index: int, block_hash: bytes, tag: bytes) -> bytes:
    return sha256(b"\x00" + _U64.pack(index) + block_hash + tag)


def merkle_root(leaves: list[bytes]) -> bytes:
    """RFC 6962 Merkle Tree Hash over already-hashed leaves; empty tree = SHA-256('')."""
    if not leaves:
        return sha256(b"")
    return _mth(leaves, 0, len(leaves))


def _mth(leaves: list[bytes], lo: int, hi: int) -> bytes:
    n = hi - lo
    if n == 1:
        return leaves[lo]
    k = 1
    while k * 2 < n:
        k *= 2
    return sha256(b"\x01" + _mth(leaves, lo, lo + k) + _mth(leaves, lo + k, hi))
