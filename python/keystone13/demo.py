# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab
# KEYSTONE13 · contributor: Korg (AI assistant)
"""Build the named demo scenarios into signed chains (identical bytes to `keystone13-rs demo`)."""

from __future__ import annotations

from .chain import KeystoneChain
from .engine import Assessment
from .policy import VerificationPolicy
from .vectors import scenario_vectors

BASE_TIMESTAMP = 1_765_584_000_000_000_000  # 2025-12-13T00:00:00Z in ns
TIMESTAMP_STEP = 1_000_000


def demo_key(seed: int) -> bytes:
    """A fixed, public test key for demos and parity checks. Never use it for real data."""
    return bytes((seed + i * 13) & 0xFF for i in range(32))


def build_scenario(name: str, dim: int = 64, seed: int = 13, key: bytes | None = None,
                   policy: VerificationPolicy | None = None,
                   chain_id: str | None = None) -> tuple[KeystoneChain, list[Assessment]]:
    """Ingest a scenario. A HALT is recorded and then resumed so the whole stream is shown."""
    chain = KeystoneChain.create(policy or VerificationPolicy(dim=dim), key or demo_key(seed),
                                 chain_id or f"demo-{name}")
    log: list[Assessment] = []
    for i, (step, vec) in enumerate(scenario_vectors(name, dim, seed)):
        result = chain.ingest(vec, generation=step.generation, timestamp_ns=BASE_TIMESTAMP + i * TIMESTAMP_STEP,
                              block_id=f"{name}-{i:04d}", metadata={"scenario": name, "step": str(i)})
        log.append(result.assessment)
        if chain.halted:
            chain.resume()
    return chain, log
