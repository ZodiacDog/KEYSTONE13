# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab
# KEYSTONE13 · contributor: Korg (AI assistant)
"""Store and transport chains and audit reports as FLUX 2.1 frames (docs/SPEC.md section 6)."""

from __future__ import annotations

from typing import Any

from . import codec, flux
from .block import I64_MAX, BlockError, DataBlock, canonical_metadata, check_fields
from .chain import Head, KeystoneChain
from .policy import PolicyError, VerificationPolicy

CHAIN_FORMAT = "keystone13/chain/1"
AUDIT_FORMAT = "keystone13/audit/1"
MESSAGE_TYPE = 0  # FLUX GENERIC


class BundleError(ValueError):
    """The frame decoded, but it is not a well-formed KEYSTONE13 bundle."""


def chain_value(chain: KeystoneChain, codec_name: str = codec.CODEC_RAW, *, use_native: bool = False) -> dict[str, Any]:
    if codec_name not in codec.CODECS:
        raise BundleError(f"unknown codec {codec_name!r}")
    head = chain.head()
    blocks = []
    for b in chain.blocks:
        if b.index > I64_MAX:
            raise BundleError("block index does not fit a FLUX int")
        blocks.append({
            "index": b.index, "id": b.block_id, "gen": b.generation, "ts": b.timestamp_ns,
            "meta": dict(b.metadata), "dim": b.dim,
            "data": codec.encode(b.payload, codec_name, use_native=use_native),
            "prev": b.prev_hash, "hash": b.block_hash, "tag": b.hmac_tag,
        })
    return {
        "format": CHAIN_FORMAT, "chain_id": chain.chain_id, "policy": chain.policy.canonical_bytes(),
        "genesis": chain.genesis_tag, "codec": codec_name, "blocks": blocks,
        "head": {"count": head.count, "root": head.merkle_root, "tag": head.tag},
    }


def dump_chain(chain: KeystoneChain, codec_name: str = codec.CODEC_RAW, *, flux_key: bytes | None = None,
               use_native: bool = False) -> bytes:
    """Chain -> one FLUX frame (FLX2; FLX3 signed when flux_key is given)."""
    return flux.encode(chain_value(chain, codec_name, use_native=use_native), MESSAGE_TYPE, key=flux_key)


def _get(obj: Any, name: str, kind: type | tuple[type, ...]) -> Any:
    if not isinstance(obj, dict) or name not in obj:
        raise BundleError(f"missing field {name!r}")
    value = obj[name]
    if (isinstance(value, bool) and kind is not bool) or not isinstance(value, kind):
        raise BundleError(f"field {name!r} has the wrong type")
    return value


def _hash32(obj: Any, name: str) -> bytes:
    value = _get(obj, name, bytes)
    if len(value) != 32:
        raise BundleError(f"field {name!r} must be 32 bytes")
    return bytes(value)


def chain_from_value(value: Any, key: bytes, *, use_native: bool = False) -> KeystoneChain:
    if _get(value, "format", str) != CHAIN_FORMAT:
        raise BundleError("not a keystone13/chain/1 bundle")
    try:
        policy = VerificationPolicy.from_canonical(_get(value, "policy", bytes))
    except PolicyError as exc:
        raise BundleError(f"policy: {exc}") from None
    chain_id = _get(value, "chain_id", str)
    codec_name = _get(value, "codec", str)
    if codec_name not in codec.CODECS:
        raise BundleError(f"unknown codec {codec_name!r}")
    blocks = []
    for item in _get(value, "blocks", list):
        dim = _get(item, "dim", int)
        if not 0 <= dim <= 1 << 24:
            raise BundleError("dim out of range")
        meta_obj = _get(item, "meta", dict)
        try:
            meta = canonical_metadata(meta_obj)
            index, block_id = _get(item, "index", int), _get(item, "id", str)
            generation, ts = _get(item, "gen", int), _get(item, "ts", int)
            check_fields(index, block_id, generation, ts)
            payload = codec.decode(_get(item, "data", bytes), codec_name, dim * 8, use_native=use_native)
        except (BlockError, codec.CodecError) as exc:
            raise BundleError(f"block: {exc}") from None
        blocks.append(DataBlock(index, block_id, generation, ts, meta, payload, _hash32(item, "prev"),
                                _hash32(item, "hash"), _hash32(item, "tag")))
    head_obj = _get(value, "head", dict)
    count = _get(head_obj, "count", int)
    if count < 0:
        raise BundleError("head count is negative")
    head = Head(count, _hash32(head_obj, "root"), _hash32(head_obj, "tag"))
    return KeystoneChain(policy, key, chain_id, _hash32(value, "genesis"), blocks, head)


def load_chain(data: bytes, key: bytes, *, flux_key: bytes | None = None, use_native: bool = False) -> KeystoneChain:
    """FLUX frame -> KeystoneChain (structure only; call .verify() for the cryptographic checks)."""
    _, value = flux.decode(data, key=flux_key)
    return chain_from_value(value, key, use_native=use_native)


def dump_report(report: dict[str, Any], *, flux_key: bytes | None = None) -> bytes:
    return flux.encode({"format": AUDIT_FORMAT, "report": report}, MESSAGE_TYPE, key=flux_key)


def load_report(data: bytes, *, flux_key: bytes | None = None) -> dict[str, Any]:
    _, value = flux.decode(data, key=flux_key)
    if _get(value, "format", str) != AUDIT_FORMAT:
        raise BundleError("not a keystone13/audit/1 bundle")
    report = _get(value, "report", dict)
    return dict(report)
