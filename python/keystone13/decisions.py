# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab
# KEYSTONE13 · contributor: Korg (AI assistant)
"""The three fixed decision tables of KEYSTONE13.

Each table is written three times: here, in Rust (`rust/src/decisions.rs`) and in SCRAWL v1.4.0
(`scrawl/*.scrawl`). The engine calls these functions directly, so the SCRAWL programs describe the
code that actually runs. `scrawl/check_scrawl.py` runs every input on the rosetta VM and compares.

All inputs and outputs are small non-negative integers, so the three implementations can agree
exactly.
"""

from __future__ import annotations

VERIFIED = 0
CORRUPTED_NUMERIC = 1
TAMPERED_CRYPTO = 2
DRIFT_OR_POISONED = 3
COLLAPSE_WARNING = 4
CRITICAL_MULTI_LAYER = 5
VERDICT_NAMES = ("VERIFIED", "CORRUPTED_NUMERIC", "TAMPERED_CRYPTO", "DRIFT_OR_POISONED",
                 "COLLAPSE_WARNING", "CRITICAL_MULTI_LAYER")

ACCEPT = 0
ACCEPT_MONITOR = 1
QUARANTINE = 2
REJECT = 3
HALT = 4
ACTION_NAMES = ("ACCEPT", "ACCEPT_MONITOR", "QUARANTINE", "REJECT", "HALT")
TIER_NAMES = ("NORMAL", "ELEVATED", "LOCKDOWN")

MAX_STRIKES = 3
GATE_CAP = 255

L2_MASK_ZSCORE = 1
L2_MASK_SPIKE = 2
L2_MASK_COLLAPSE = 4


def _bit(value: int) -> int:
    return 1 if value else 0


def kagami_verdict(numeric: int, sequence: int, crypto: int, statistical: int, trend: int) -> int:
    """KAGAMI editorial verdict from the five layer status bits (1 = that check failed).

    numeric     Layer 1 numeric / schema fault (NaN, Inf, bounds, dimension, empty, constant)
    sequence    Layer 1 ordering fault (index, generation or timestamp out of order)
    crypto      Layer 3 fault (hash, chain link, HMAC, policy lock, signed head)
    statistical Layer 2 anomaly (MAD z-score, outlier spike, variance collapse)
    trend       multi-generation variance-decay trend

    An ordering fault together with a crypto fault is provenance tampering (blocks dropped or
    moved by someone without the key). An ordering fault in a correctly signed chain means the
    signer itself wrote bad structure, so it counts as a Layer 1 fault.
    """
    n, q, c, s, t = _bit(numeric), _bit(sequence), _bit(crypto), _bit(statistical), _bit(trend)
    layer1 = 1 if (n or (q and not c)) else 0
    failed = layer1 + c + s
    if failed >= 2:
        return CRITICAL_MULTI_LAYER
    if layer1:
        return CORRUPTED_NUMERIC
    if c:
        return TAMPERED_CRYPTO
    if s:
        return DRIFT_OR_POISONED
    if t:
        return COLLAPSE_WARNING
    return VERIFIED


def quarantine_route(verdict: int, strikes: int, limit: int) -> tuple[int, int, int]:
    """(verdict 0-5, consecutive strikes 0-3, policy strike limit 1-3) -> (action, new strikes, tier).

    VERIFIED resets the strike count. COLLAPSE_WARNING is accepted under monitoring and does not
    add a strike. Tampering and multi-layer failures halt at once. Drift is quarantined and
    corrupt blocks are rejected, each adding a strike; reaching the limit halts ingestion.
    """
    if not 0 <= verdict <= 5 or not 0 <= strikes <= MAX_STRIKES or not 1 <= limit <= MAX_STRIKES:
        raise ValueError(f"route input out of range: verdict={verdict} strikes={strikes} limit={limit}")
    if verdict == VERIFIED:
        return ACCEPT, 0, 0
    if verdict == COLLAPSE_WARNING:
        return ACCEPT_MONITOR, strikes, (0 if strikes == 0 else 1)
    new = min(strikes + 1, MAX_STRIKES)
    if verdict in (TAMPERED_CRYPTO, CRITICAL_MULTI_LAYER) or new >= limit:
        return HALT, new, 2
    return (QUARANTINE if verdict == DRIFT_OR_POISONED else REJECT), new, 1


def l2_gate(zt_max: int, z_limit_t: int, spike_t: int, spike_limit_t: int,
            std_pct: int, collapse_pct: int) -> tuple[int, int]:
    """Layer 2 decision on scaled integer metrics (each 0-255) -> (anomaly bit, reason mask).

    zt_max   largest |robust z| of the four block features, in tenths (47 = 4.7), capped at 255
    spike_t  largest in-block outlier |robust z|, in tenths, capped at 255
    std_pct  block standard deviation as a percent of the baseline median, capped at 255
    mask bit 1 = z-score over the limit, 2 = outlier spike, 4 = variance collapse (std_pct < floor)
    """
    for name, value in (("zt_max", zt_max), ("z_limit_t", z_limit_t), ("spike_t", spike_t),
                        ("spike_limit_t", spike_limit_t), ("std_pct", std_pct), ("collapse_pct", collapse_pct)):
        if not 0 <= value <= GATE_CAP:
            raise ValueError(f"{name}={value} is outside 0-{GATE_CAP}")
    mask = 0
    if zt_max > z_limit_t:
        mask |= L2_MASK_ZSCORE
    if spike_t > spike_limit_t:
        mask |= L2_MASK_SPIKE
    if std_pct < collapse_pct:
        mask |= L2_MASK_COLLAPSE
    return (1 if mask else 0), mask
