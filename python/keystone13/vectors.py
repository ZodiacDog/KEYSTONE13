# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab
# KEYSTONE13 · contributor: Korg (AI assistant)
"""Deterministic test data shared with the Rust crate (same PRNG, same arithmetic, same bits).

splitmix64 drives an Irwin-Hall approximation of a standard normal (sum of four uniforms, centred
and scaled to unit variance). It uses only +, -, * on doubles, so Python and Rust agree bit for bit
(no libm calls such as log or cos, whose last bit can differ between platforms).
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass

M64 = (1 << 64) - 1
SQRT3 = 1.7320508075688772
TWO_NEG_53 = 1.0 / 9007199254740992.0


class SplitMix64:
    def __init__(self, seed: int) -> None:
        self.state = seed & M64

    def next_u64(self) -> int:
        self.state = (self.state + 0x9E3779B97F4A7C15) & M64
        z = self.state
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & M64
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & M64
        return z ^ (z >> 31)

    def uniform(self) -> float:
        return (self.next_u64() >> 11) * TWO_NEG_53

    def normal(self) -> float:
        u = self.uniform() + self.uniform() + self.uniform() + self.uniform()
        return (u - 2.0) * SQRT3

    def vector(self, dim: int, center: float = 0.0, scale: float = 1.0) -> list[float]:
        return [center + scale * self.normal() for _ in range(dim)]


@dataclass(frozen=True)
class Step:
    generation: int
    center: float
    scale: float
    spike: float | None = None


def scenario(name: str) -> list[Step]:
    """Named block sequences used by demos, tests and the cross-language parity check."""
    if name == "clean":
        return [Step(0, 0.0, 1.0) for _ in range(48)]
    if name == "mixed":
        steps = [Step(0, 0.0, 1.0) for _ in range(32)]
        steps.append(Step(0, 2.5, 1.0))            # centroid shift (poisoned feed)
        steps.append(Step(0, 0.0, 1.0, 30.0))      # single outlier spike
        steps += [Step(0, 0.0, 1.0) for _ in range(2)]
        scale = 1.0
        for g in range(1, 9):                      # slow recursive collapse: -5% spread per generation
            scale *= 0.95
            steps += [Step(g, 0.0, scale) for _ in range(3)]
        return steps
    if name == "collapse":
        steps = [Step(0, 0.0, 1.0) for _ in range(32)]
        scale = 1.0
        for g in range(1, 13):
            scale *= 0.95
            steps += [Step(g, 0.0, scale) for _ in range(4)]
        return steps
    raise ValueError(f"unknown scenario {name!r} (clean, mixed, collapse)")


SCENARIOS = ("clean", "mixed", "collapse")


def scenario_vectors(name: str, dim: int, seed: int) -> Iterator[tuple[Step, list[float]]]:
    rng = SplitMix64(seed)
    for step in scenario(name):
        vec = rng.vector(dim, step.center, step.scale)
        if step.spike is not None:
            vec[dim // 2] = step.spike
        yield step, vec
