# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab
# KEYSTONE13 · contributor: Korg (AI assistant)
"""The three verification layers and the KAGAMI editorial verdict for one block at a time.

`Analyzer` holds the running state that Layer 2 needs (the calibration baseline, per-generation
variance history) and the quarantine strike counter. `assess` is pure; `commit` advances the
state. Only blocks that pass Layer 1 and Layer 3 ever feed the baseline or the trend, so a tampered
block cannot poison the statistics used to judge the blocks after it.
"""

from __future__ import annotations

from array import array
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from . import decisions as d
from .policy import VerificationPolicy
from .stats import BlockSummary, median_mad, percent, robust_z, scale_tenths, summarize

FEATURES = ("mean", "std", "range", "rms")
FEATURE_LABELS = {"mean": "centroid shift", "std": "spread change", "range": "range anomaly",
                  "rms": "energy shift"}

EXPLAIN = {
    d.VERIFIED: "All three layers agree: the numbers are well-formed, statistically consistent with "
                "the calibrated baseline, and the block is an authentic link in the signed chain.",
    d.CORRUPTED_NUMERIC: "Layer 1 rejected the block ({faults}). The numbers themselves are unusable, so "
                         "Layer 2 statistics were not computed.",
    d.TAMPERED_CRYPTO: "Layer 3 disagrees with Layers 1 and 2: the data looks numerically and statistically "
                       "normal, but provenance fails ({faults}). The stored bytes are not what the key holder "
                       "signed: an edit, bit flip, reorder, drop, rebuilt chain or swapped policy.",
    d.DRIFT_OR_POISONED: "Key disagreement: Layers 1 and 3 agree the block is well-formed and authentically "
                         "signed, but Layer 2 flags {faults}. Signed but abnormal data points to drift, "
                         "poisoning or model collapse at the source, not to storage corruption or tampering.",
    d.COLLAPSE_WARNING: "No single block crosses a limit, but mean block variance has fallen steadily across the last {faults} "
                        "generations, the signature of progressive (recursive) model collapse.",
    d.CRITICAL_MULTI_LAYER: "Multiple layers fail at once ({faults}). Treat the block as both corrupted and "
                            "untrusted.",
}
RECOMMEND = {
    d.VERIFIED: "Use the block.",
    d.CORRUPTED_NUMERIC: "Reject the block and fix the producer (NaN/Inf/out-of-range values or wrong shape).",
    d.TAMPERED_CRYPTO: "Stop trusting this copy: restore from a known-good replica and investigate access to "
                       "the storage or transport path.",
    d.DRIFT_OR_POISONED: "Quarantine the block, keep it out of training/RAG ingestion, and audit the upstream "
                         "source or model that produced it.",
    d.COLLAPSE_WARNING: "Keep ingesting under monitoring; mix in fresh human or ground-truth data before the "
                        "next generation and check the generator for self-training loops.",
    d.CRITICAL_MULTI_LAYER: "Halt ingestion, isolate this data, and treat it as a security incident.",
}
CALIBRATING_NOTE = " Layer 2 is still calibrating its baseline from the first {n} trusted blocks."


def _tenths(value: int) -> str:
    return ">=25.5" if value >= 255 else f"{value // 10}.{value % 10}"


@dataclass
class Baseline:
    med: dict[str, float]
    mad: dict[str, float]

    def to_dict(self) -> dict[str, Any]:
        return {"median": dict(self.med), "mad": dict(self.mad)}


@dataclass
class Assessment:
    """Everything KAGAMI concluded about one block."""

    position: int
    block_id: str
    generation: int
    summary: BlockSummary
    numeric_faults: list[str]
    sequence_faults: list[str]
    crypto_faults: list[str]
    l2_status: str  # pass | fail | calibrating | skipped
    z: dict[str, float] | None
    zt: dict[str, int] | None
    zt_max: int
    spike_t: int
    std_pct: int
    l2_mask: int
    l2_reasons: list[str]
    trend: int
    verdict: int
    action: int
    strikes: int
    tier: int
    explanation: str
    recommended_action: str
    trusted: bool = field(default=False)

    @property
    def verdict_name(self) -> str:
        return d.VERDICT_NAMES[self.verdict]

    @property
    def action_name(self) -> str:
        return d.ACTION_NAMES[self.action]

    @property
    def layer_status(self) -> dict[str, str]:
        l1 = "fail" if (self.numeric_faults or self.sequence_faults) else "pass"
        l3 = "fail" if self.crypto_faults else "pass"
        return {"layer1": l1, "layer2": self.l2_status, "layer3": l3}

    @property
    def disagreement(self) -> bool:
        evaluated = [s for s in self.layer_status.values() if s in ("pass", "fail")]
        return "pass" in evaluated and "fail" in evaluated

    def to_dict(self) -> dict[str, Any]:
        s = self.summary
        return {
            "index": self.position,
            "block_id": self.block_id,
            "generation": self.generation,
            "summary": {"n": s.n, "mean": s.mean, "std": s.std, "min": s.minimum, "max": s.maximum,
                        "rms": s.rms},
            "layer1": {"pass": not (self.numeric_faults or self.sequence_faults),
                       "faults": list(self.numeric_faults), "sequence_faults": list(self.sequence_faults),
                       "nan": s.nan, "posinf": s.posinf, "neginf": s.neginf, "out_of_bounds": s.out_of_bounds},
            "layer2": {"status": self.l2_status, "z": None if self.z is None else dict(self.z),
                       "zt": None if self.zt is None else dict(self.zt), "zt_max": self.zt_max,
                       "spike_z": s.spike_z, "spike_t": self.spike_t, "std_pct": self.std_pct,
                       "mask": self.l2_mask, "reasons": list(self.l2_reasons)},
            "layer3": {"pass": not self.crypto_faults, "faults": list(self.crypto_faults)},
            "trend": bool(self.trend),
            "verdict": self.verdict_name,
            "verdict_code": self.verdict,
            "disagreement": self.disagreement,
            "explanation": self.explanation,
            "recommended_action": self.recommended_action,
            "route": {"action": self.action_name, "strikes": self.strikes, "tier": d.TIER_NAMES[self.tier]},
        }


class Analyzer:
    """Running Layer 2 / router state over a sequence of blocks."""

    def __init__(self, policy: VerificationPolicy) -> None:
        self.policy = policy
        self.calibration: list[BlockSummary] = []
        self.baseline: Baseline | None = None
        self.generations: list[list[float]] = []  # [generation, std sum, count]
        self.strikes = 0

    # -- Layer 2 helpers -------------------------------------------------------------------
    def _feature(self, s: BlockSummary, name: str) -> float:
        if name == "range":
            return s.maximum - s.minimum
        return float(getattr(s, name))

    def _build_baseline(self) -> Baseline:
        med: dict[str, float] = {}
        mad: dict[str, float] = {}
        for name in FEATURES:
            m, a = median_mad([self._feature(s, name) for s in self.calibration])
            med[name], mad[name] = m, a
        return Baseline(med, mad)

    def _trend(self, generation: int, std: float, include: bool) -> int:
        p = self.policy
        gens = [g[1] / g[2] for g in self.generations]
        if include:
            if self.generations and self.generations[-1][0] == generation:
                last = self.generations[-1]
                gens[-1] = (last[1] + std) / (last[2] + 1)
            else:
                gens.append(std)
        w = p.drift_window
        if len(gens) < w + 1:
            return 0
        window = gens[-(w + 1):]
        falling = 0
        for k in range(1, w + 1):
            if percent(window[k], window[k - 1]) < p.drift_step_pct:
                falling += 1
        if falling < max(1, w - 1):
            return 0
        return 1 if percent(window[-1], window[0]) < p.drift_total_pct else 0

    # -- public ----------------------------------------------------------------------------
    def assess(self, position: int, block_id: str, generation: int, values: array[float] | Sequence[float],
               sequence_faults: list[str], crypto_faults: list[str]) -> Assessment:
        p = self.policy
        s = summarize(values, p.value_min, p.value_max, p.mad_floor)
        numeric: list[str] = []
        if s.n == 0:
            numeric.append("EMPTY")
        elif s.n != p.dim:
            numeric.append("DIMENSION")
        if s.nan:
            numeric.append("NAN")
        if s.posinf:
            numeric.append("POS_INF")
        if s.neginf:
            numeric.append("NEG_INF")
        if s.out_of_bounds:
            numeric.append("BOUNDS")
        if p.reject_constant and s.n >= 2 and s.finite and s.minimum == s.maximum:
            numeric.append("CONSTANT")

        z: dict[str, float] | None = None
        zt: dict[str, int] | None = None
        zt_max = spike_t = std_pct = mask = stat = 0
        reasons: list[str] = []
        if numeric:
            l2 = "skipped"
        elif self.baseline is None:
            l2 = "calibrating"
        else:
            b = self.baseline
            z = {name: robust_z(self._feature(s, name), b.med[name], b.mad[name], p.mad_floor) for name in FEATURES}
            zt = {name: scale_tenths(v) for name, v in z.items()}
            zt_max = max(zt.values())
            spike_t = scale_tenths(s.spike_z)
            std_pct = percent(s.std, b.med["std"])
            stat, mask = d.l2_gate(zt_max, p.z_limit_t, spike_t, p.spike_limit_t, std_pct, p.collapse_pct)
            for name in FEATURES:
                if zt[name] > p.z_limit_t:
                    direction = "up" if z[name] > 0 else "down"
                    reasons.append(f"{FEATURE_LABELS[name]} {direction} z={_tenths(zt[name])} "
                                   f"(limit {_tenths(p.z_limit_t)})")
            if mask & d.L2_MASK_SPIKE:
                reasons.append(f"outlier spike z={_tenths(spike_t)} (limit {_tenths(p.spike_limit_t)})")
            if mask & d.L2_MASK_COLLAPSE:
                reasons.append(f"variance collapse (std {std_pct}% of baseline, floor {p.collapse_pct}%)")
            l2 = "fail" if stat else "pass"

        trusted = not numeric and not crypto_faults
        trend = 0 if numeric else self._trend(generation, s.std, trusted)
        verdict = d.kagami_verdict(1 if numeric else 0, 1 if sequence_faults else 0, 1 if crypto_faults else 0,
                                   stat, trend)
        action, strikes, tier = d.quarantine_route(verdict, self.strikes, p.quarantine_strikes)

        if verdict == d.CORRUPTED_NUMERIC:
            detail = ", ".join(numeric + sequence_faults)
        elif verdict == d.TAMPERED_CRYPTO:
            detail = ", ".join(crypto_faults + sequence_faults)
        elif verdict == d.DRIFT_OR_POISONED:
            detail = "; ".join(reasons)
        elif verdict == d.COLLAPSE_WARNING:
            detail = str(p.drift_window)
        elif verdict == d.CRITICAL_MULTI_LAYER:
            parts = []
            layer1_faults = numeric + ([] if crypto_faults else sequence_faults)
            if layer1_faults:
                parts.append("Layer 1: " + ", ".join(layer1_faults))
            if stat:
                parts.append("Layer 2: " + "; ".join(reasons))
            if crypto_faults:
                parts.append("Layer 3: " + ", ".join(crypto_faults + sequence_faults))
            detail = " | ".join(parts)
        else:
            detail = ""
        explanation = EXPLAIN[verdict].format(faults=detail)
        if l2 == "calibrating":
            explanation += CALIBRATING_NOTE.format(n=p.baseline_blocks)
        return Assessment(position, block_id, generation, s, numeric, list(sequence_faults), list(crypto_faults),
                          l2, z, zt, zt_max, spike_t, std_pct, mask, reasons, trend, verdict, action, strikes,
                          tier, explanation, RECOMMEND[verdict], trusted)

    def commit(self, a: Assessment, *, feed_statistics: bool = True) -> None:
        """Advance the strike counter; feed trusted blocks into the baseline and trend history."""
        self.strikes = a.strikes
        if not (feed_statistics and a.trusted):
            return
        if self.baseline is None:
            self.calibration.append(a.summary)
            if len(self.calibration) >= self.policy.baseline_blocks:
                self.baseline = self._build_baseline()
        if self.generations and self.generations[-1][0] == a.generation:
            self.generations[-1][1] += a.summary.std
            self.generations[-1][2] += 1
        else:
            self.generations.append([a.generation, a.summary.std, 1])
