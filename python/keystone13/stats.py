# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab
# KEYSTONE13 · contributor: Korg (AI assistant)
"""Per-block numeric summaries and the robust statistics behind Layers 1 and 2.

Every sum is a plain left-to-right loop (never Python's compensated `sum()`), and medians use the
same sort and midpoint rule as the Rust core, so the two produce bit-identical floats.
"""

from __future__ import annotations

import math
from array import array
from collections.abc import Sequence
from dataclasses import dataclass

from . import native

MAD_SCALE = 0.6745  # Iglewicz-Hoaglin modified z-score: 0.6745 * (x - median) / MAD
_INF = math.inf


@dataclass(frozen=True)
class BlockSummary:
    """Layer 1 counts plus the four Layer 2 features of one payload."""

    n: int
    nan: int
    posinf: int
    neginf: int
    out_of_bounds: int
    minimum: float
    maximum: float
    mean: float
    std: float
    rms: float
    spike_z: float

    @property
    def finite(self) -> bool:
        return self.nan == 0 and self.posinf == 0 and self.neginf == 0

    @property
    def value_range(self) -> float:
        return self.maximum - self.minimum


def median_sorted(values: Sequence[float]) -> float:
    """Median of an already sorted, non-empty sequence (even length: mean of the two middles)."""
    n = len(values)
    mid = n // 2
    if n % 2:
        return values[mid]
    return (values[mid - 1] + values[mid]) / 2.0


def median_mad(values: Sequence[float]) -> tuple[float, float]:
    """(median, median absolute deviation) of a non-empty sequence."""
    ordered = sorted(values)
    med = median_sorted(ordered)
    return med, median_sorted(sorted(abs(x - med) for x in values))


def summarize_python(values: Sequence[float], value_min: float, value_max: float,
                     mad_floor: float) -> BlockSummary:
    """Pure-Python reference implementation (docs/SPEC.md section 4)."""
    n = len(values)
    nan = posinf = neginf = oob = 0
    for x in values:
        if x != x:
            nan += 1
        elif x == _INF:
            posinf += 1
        elif x == -_INF:
            neginf += 1
        elif x < value_min or x > value_max:
            oob += 1
    if n == 0 or nan or posinf or neginf:
        return BlockSummary(n, nan, posinf, neginf, oob, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0)
    lo = hi = values[0]
    total = 0.0
    for x in values:
        if x < lo:
            lo = x
        if x > hi:
            hi = x
        total += x
    mean = total / n
    acc = 0.0
    sq = 0.0
    for x in values:
        d = x - mean
        acc += d * d
        sq += x * x
    std = math.sqrt(acc / n)
    rms = math.sqrt(sq / n)
    ordered = sorted(values)
    med = median_sorted(ordered)
    devs = sorted(abs(x - med) for x in values)
    mad = median_sorted(devs)
    spike = MAD_SCALE * devs[-1] / max(mad, mad_floor)
    return BlockSummary(n, nan, posinf, neginf, oob, lo, hi, mean, std, rms, spike)


_backend = "auto"


def set_backend(name: str) -> None:
    """'auto' (native when the Rust library loads), 'python' or 'native'."""
    global _backend
    if name not in ("auto", "python", "native"):
        raise ValueError("backend must be 'auto', 'python' or 'native'")
    if name == "native" and not native.available():
        raise RuntimeError(f"native backend unavailable: {native.load_error()}")
    _backend = name


def backend() -> str:
    """The backend summarize() will use right now: 'python' or 'native'."""
    if _backend == "python":
        return "python"
    if _backend == "native" or native.available():
        return "native"
    return "python"


def summarize(values: array[float] | Sequence[float], value_min: float, value_max: float,
              mad_floor: float) -> BlockSummary:
    if backend() == "native":
        counts, floats = native.summarize(values, value_min, value_max, mad_floor)
        return BlockSummary(*counts, *floats)
    return summarize_python(values, value_min, value_max, mad_floor)


def scale_tenths(z: float) -> int:
    """|z| in tenths, floored, capped at 255 (non-finite -> 255)."""
    v = abs(z) * 10.0
    return 255 if not v < 255.0 else int(v)


def percent(part: float, whole: float) -> int:
    """floor(100 * part / whole), capped at 255; whole == 0 gives 100 (part 0) or 255."""
    if whole > 0.0:
        v = 100.0 * part / whole
        return 255 if not v < 255.0 else int(v)
    return 100 if part == 0.0 else 255


def robust_z(x: float, med: float, mad: float, mad_floor: float) -> float:
    return MAD_SCALE * (x - med) / max(mad, mad_floor)
