# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab
# KEYSTONE13 · contributor: Korg (AI assistant)
"""KeystoneChain: an append-only, HMAC-chained, Merkle-anchored sequence of verified blocks."""

from __future__ import annotations

import time
from array import array
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING

from . import crypto
from . import decisions as d
from .block import DataBlock, canonical_metadata, check_fields, header_bytes, payload_bytes, payload_values
from .engine import Analyzer, Assessment
from .policy import VerificationPolicy

if TYPE_CHECKING:
    from .verify import ChainReport

DEFAULT_CHAIN_ID = "keystone13"
APPENDED_ACTIONS = (d.ACCEPT, d.ACCEPT_MONITOR, d.QUARANTINE)


class ChainHalted(RuntimeError):
    """Ingestion stopped because the quarantine router chose HALT; call resume() after review."""


@dataclass(frozen=True)
class Head:
    """The signed chain head: block count, Merkle root and an HMAC over both."""

    count: int
    merkle_root: bytes
    tag: bytes


@dataclass(frozen=True)
class IngestResult:
    appended: bool
    block: DataBlock | None
    assessment: Assessment

    @property
    def verdict(self) -> str:
        return self.assessment.verdict_name

    @property
    def action(self) -> str:
        return self.assessment.action_name


class KeystoneChain:
    """Build with `KeystoneChain.create(policy, key)`; load stored chains with `bundle.load_chain`."""

    def __init__(self, policy: VerificationPolicy, key: bytes, chain_id: str, genesis_tag: bytes,
                 blocks: Iterable[DataBlock] = (), head: Head | None = None) -> None:
        if not isinstance(policy, VerificationPolicy):
            raise TypeError("policy must be a VerificationPolicy")
        self._policy = policy
        self._key = crypto.check_key(key)
        self._chain_id = chain_id
        self._genesis = genesis_tag
        self._blocks: list[DataBlock] = list(blocks)
        self._stored_head = head
        self._analyzer: Analyzer | None = None
        self.halted = False

    @classmethod
    def create(cls, policy: VerificationPolicy, key: bytes, chain_id: str = DEFAULT_CHAIN_ID) -> KeystoneChain:
        key = crypto.check_key(key)
        raw = chain_id.encode("utf-8") if isinstance(chain_id, str) else b""
        if not 1 <= len(raw) <= 255:
            raise ValueError("chain_id must be 1-255 UTF-8 bytes")
        return cls(policy, key, chain_id, crypto.genesis_tag(key, policy.digest(), chain_id))

    # -- read-only views ------------------------------------------------------------------
    @property
    def policy(self) -> VerificationPolicy:
        return self._policy

    @property
    def chain_id(self) -> str:
        return self._chain_id

    @property
    def genesis_tag(self) -> bytes:
        return self._genesis

    @property
    def blocks(self) -> tuple[DataBlock, ...]:
        return tuple(self._blocks)

    def __len__(self) -> int:
        return len(self._blocks)

    def policy_digest(self) -> bytes:
        return self._policy.digest()

    def merkle_root(self) -> bytes:
        return crypto.merkle_root([b.merkle_leaf(i) for i, b in enumerate(self._blocks)])

    def head(self) -> Head:
        """A freshly signed head over the blocks currently in memory."""
        root = self.merkle_root()
        tag = crypto.head_tag(self._key, self.policy_digest(), self._genesis, len(self._blocks), root)
        return Head(len(self._blocks), root, tag)

    @property
    def stored_head(self) -> Head | None:
        """The head loaded from storage (None for a chain built in memory)."""
        return self._stored_head

    # -- ingest ---------------------------------------------------------------------------
    def _check_lock(self) -> None:
        if not crypto.equal(crypto.genesis_tag(self._key, self.policy_digest(), self._chain_id), self._genesis):
            raise PermissionError("policy lock violated: the policy no longer matches the signed genesis")

    def _ensure_analyzer(self) -> Analyzer:
        if self._analyzer is None:
            from .verify import verify_chain

            report = verify_chain(self)
            if report.verdict_code not in (d.VERIFIED, d.COLLAPSE_WARNING, d.DRIFT_OR_POISONED):
                raise PermissionError(f"refusing to extend a chain that verifies as {report.verdict}")
            self._analyzer = report.analyzer
        return self._analyzer

    def resume(self) -> None:
        """Clear a HALT after a human has reviewed it (resets the strike counter)."""
        self.halted = False
        if self._analyzer is not None:
            self._analyzer.strikes = 0

    def ingest(self, values: array[float] | Sequence[float], *, generation: int | None = None,
               metadata: Mapping[str, str] | None = None, block_id: str | None = None,
               timestamp_ns: int | None = None) -> IngestResult:
        """Run Layers 1 and 2 on new data, then sign and append it if the router allows."""
        if self.halted:
            raise ChainHalted("ingestion is halted; review the last verdict and call resume()")
        self._check_lock()
        analyzer = self._ensure_analyzer()
        last = self._blocks[-1] if self._blocks else None
        index = len(self._blocks)
        if generation is None:
            generation = last.generation if last else 0
        if timestamp_ns is None:
            timestamp_ns = max(time.time_ns(), last.timestamp_ns if last else 0)
        if block_id is None:
            block_id = f"blk-{index:08d}"
        check_fields(index, block_id, generation, timestamp_ns)
        meta = canonical_metadata(metadata)
        payload = payload_bytes(values)
        arr = payload_values(payload)
        seq: list[str] = []
        if last is not None and generation < last.generation:
            seq.append("GENERATION")
        if last is not None and timestamp_ns < last.timestamp_ns:
            seq.append("TIMESTAMP")
        assessment = analyzer.assess(index, block_id, generation, arr, seq, [])
        appended = assessment.action in APPENDED_ACTIONS
        analyzer.commit(assessment, feed_statistics=appended)
        if assessment.action == d.HALT:
            self.halted = True
        if not appended:
            return IngestResult(False, None, assessment)
        prev = last.hmac_tag if last else self._genesis
        header = header_bytes(index, block_id, generation, timestamp_ns, len(arr), meta)
        bhash = crypto.sha256(header + payload)
        tag = crypto.block_tag(self._key, self.policy_digest(), prev, bhash)
        block = DataBlock(index, block_id, generation, timestamp_ns, meta, payload, prev, bhash, tag)
        self._blocks.append(block)
        self._stored_head = None
        return IngestResult(True, block, assessment)

    def verify(self, expected_policy_digest: bytes | None = None) -> ChainReport:
        from .verify import verify_chain

        return verify_chain(self, expected_policy_digest=expected_policy_digest)

    def key_for_verification(self) -> bytes:
        """The key, for the verifier in this package."""
        return self._key
