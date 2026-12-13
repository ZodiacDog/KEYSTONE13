# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab
# KEYSTONE13 · contributor: Korg (AI assistant)
"""VerificationPolicy: the locked thresholds every block is checked against.

The policy is serialized to fixed canonical bytes and hashed (SHA-256). That digest is mixed into
the genesis tag and into every block's HMAC, so changing any threshold after the chain is created
(ATK-14, threshold manipulation) makes every tag fail.
"""

from __future__ import annotations

import hashlib
import math
import struct
from dataclasses import asdict, dataclass, fields
from typing import Any

POLICY_MAGIC = b"K13POLICY\x01"
_LAYOUT = struct.Struct("<IddIIIIdIIIII")
POLICY_SIZE = len(POLICY_MAGIC) + _LAYOUT.size

_INT_RANGES: dict[str, tuple[int, int]] = {
    "dim": (1, 1 << 24),
    "baseline_blocks": (3, 65535),
    "z_limit_t": (1, 254),
    "spike_limit_t": (1, 254),
    "collapse_pct": (1, 100),
    "drift_window": (1, 64),
    "drift_step_pct": (1, 100),
    "drift_total_pct": (1, 100),
    "quarantine_strikes": (1, 3),
    "reject_constant": (0, 1),
}


class PolicyError(ValueError):
    """A policy value is out of range or the canonical bytes are malformed."""


@dataclass(frozen=True)
class VerificationPolicy:
    """Thresholds for Layers 1 and 2 and the quarantine router. Immutable once built.

    z_limit_t / spike_limit_t are in tenths of a robust z-score (50 = 5.0). collapse_pct,
    drift_step_pct and drift_total_pct are integer percents.
    """

    dim: int
    value_min: float = -1.0e6
    value_max: float = 1.0e6
    baseline_blocks: int = 32
    z_limit_t: int = 50
    spike_limit_t: int = 120
    collapse_pct: int = 25
    mad_floor: float = 1.0e-12
    drift_window: int = 4
    drift_step_pct: int = 100
    drift_total_pct: int = 85
    quarantine_strikes: int = 3
    reject_constant: int = 1

    def __post_init__(self) -> None:
        for name, (lo, hi) in _INT_RANGES.items():
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int):
                raise PolicyError(f"{name} must be an integer, got {type(value).__name__}")
            if not lo <= value <= hi:
                raise PolicyError(f"{name}={value} is outside {lo}..{hi}")
        for name in ("value_min", "value_max", "mad_floor"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise PolicyError(f"{name} must be a number")
            if not math.isfinite(value):
                raise PolicyError(f"{name} must be finite")
            object.__setattr__(self, name, float(value))
        if not self.value_min < self.value_max:
            raise PolicyError("value_min must be below value_max")
        if not self.mad_floor > 0.0:
            raise PolicyError("mad_floor must be positive")

    def canonical_bytes(self) -> bytes:
        """Fixed little-endian layout (docs/SPEC.md section 2)."""
        return POLICY_MAGIC + _LAYOUT.pack(
            self.dim, self.value_min, self.value_max, self.baseline_blocks, self.z_limit_t,
            self.spike_limit_t, self.collapse_pct, self.mad_floor, self.drift_window,
            self.drift_step_pct, self.drift_total_pct, self.quarantine_strikes, self.reject_constant)

    def digest(self) -> bytes:
        """SHA-256 of the canonical bytes."""
        return hashlib.sha256(self.canonical_bytes()).digest()

    @classmethod
    def from_canonical(cls, data: bytes) -> VerificationPolicy:
        if len(data) != POLICY_SIZE or not data.startswith(POLICY_MAGIC):
            raise PolicyError("not a KEYSTONE13 v1 canonical policy")
        values = _LAYOUT.unpack(data[len(POLICY_MAGIC):])
        policy = cls(*values)
        if policy.canonical_bytes() != data:
            raise PolicyError("policy bytes are not canonical")
        return policy

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> VerificationPolicy:
        known = {f.name for f in fields(cls)}
        unknown = set(data) - known
        if unknown:
            raise PolicyError(f"unknown policy field(s): {', '.join(sorted(unknown))}")
        return cls(**data)
