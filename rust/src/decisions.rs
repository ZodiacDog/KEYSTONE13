// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab
// KEYSTONE13 · contributor: Korg (AI assistant)
//! The three fixed decision tables (mirrors python/keystone13/decisions.py and scrawl/*.scrawl).

pub const VERIFIED: u8 = 0;
pub const CORRUPTED_NUMERIC: u8 = 1;
pub const TAMPERED_CRYPTO: u8 = 2;
pub const DRIFT_OR_POISONED: u8 = 3;
pub const COLLAPSE_WARNING: u8 = 4;
pub const CRITICAL_MULTI_LAYER: u8 = 5;
pub const VERDICT_NAMES: [&str; 6] = [
    "VERIFIED",
    "CORRUPTED_NUMERIC",
    "TAMPERED_CRYPTO",
    "DRIFT_OR_POISONED",
    "COLLAPSE_WARNING",
    "CRITICAL_MULTI_LAYER",
];

pub const ACCEPT: u8 = 0;
pub const ACCEPT_MONITOR: u8 = 1;
pub const QUARANTINE: u8 = 2;
pub const REJECT: u8 = 3;
pub const HALT: u8 = 4;
pub const ACTION_NAMES: [&str; 5] = ["ACCEPT", "ACCEPT_MONITOR", "QUARANTINE", "REJECT", "HALT"];
pub const TIER_NAMES: [&str; 3] = ["NORMAL", "ELEVATED", "LOCKDOWN"];

pub const MAX_STRIKES: u8 = 3;
pub const GATE_CAP: u32 = 255;
pub const L2_MASK_ZSCORE: u8 = 1;
pub const L2_MASK_SPIKE: u8 = 2;
pub const L2_MASK_COLLAPSE: u8 = 4;

/// KAGAMI editorial verdict from five status bits (1 = that check failed).
pub fn kagami_verdict(numeric: bool, sequence: bool, crypto: bool, statistical: bool, trend: bool) -> u8 {
    let layer1 = numeric || (sequence && !crypto);
    let failed = u8::from(layer1) + u8::from(crypto) + u8::from(statistical);
    if failed >= 2 {
        CRITICAL_MULTI_LAYER
    } else if layer1 {
        CORRUPTED_NUMERIC
    } else if crypto {
        TAMPERED_CRYPTO
    } else if statistical {
        DRIFT_OR_POISONED
    } else if trend {
        COLLAPSE_WARNING
    } else {
        VERIFIED
    }
}

/// (verdict 0-5, strikes 0-3, limit 1-3) -> (action, new strikes, tier). None if out of range.
pub fn quarantine_route(verdict: u8, strikes: u8, limit: u8) -> Option<(u8, u8, u8)> {
    if verdict > 5 || strikes > MAX_STRIKES || !(1..=MAX_STRIKES).contains(&limit) {
        return None;
    }
    if verdict == VERIFIED {
        return Some((ACCEPT, 0, 0));
    }
    if verdict == COLLAPSE_WARNING {
        return Some((ACCEPT_MONITOR, strikes, u8::from(strikes != 0)));
    }
    let new = (strikes + 1).min(MAX_STRIKES);
    if verdict == TAMPERED_CRYPTO || verdict == CRITICAL_MULTI_LAYER || new >= limit {
        return Some((HALT, new, 2));
    }
    let action = if verdict == DRIFT_OR_POISONED { QUARANTINE } else { REJECT };
    Some((action, new, 1))
}

/// Layer 2 gate on scaled integer metrics (each 0-255) -> (anomaly, reason mask). None if out of range.
pub fn l2_gate(zt_max: u32, z_limit_t: u32, spike_t: u32, spike_limit_t: u32, std_pct: u32, collapse_pct: u32) -> Option<(u8, u8)> {
    if [zt_max, z_limit_t, spike_t, spike_limit_t, std_pct, collapse_pct].iter().any(|&v| v > GATE_CAP) {
        return None;
    }
    let mut mask = 0u8;
    if zt_max > z_limit_t {
        mask |= L2_MASK_ZSCORE;
    }
    if spike_t > spike_limit_t {
        mask |= L2_MASK_SPIKE;
    }
    if std_pct < collapse_pct {
        mask |= L2_MASK_COLLAPSE;
    }
    Some((u8::from(mask != 0), mask))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verdict_matrix_examples() {
        assert_eq!(kagami_verdict(false, false, false, false, false), VERIFIED);
        assert_eq!(kagami_verdict(true, false, false, false, false), CORRUPTED_NUMERIC);
        assert_eq!(kagami_verdict(false, true, false, false, false), CORRUPTED_NUMERIC);
        assert_eq!(kagami_verdict(false, true, true, false, false), TAMPERED_CRYPTO);
        assert_eq!(kagami_verdict(false, false, false, true, false), DRIFT_OR_POISONED);
        assert_eq!(kagami_verdict(false, false, false, false, true), COLLAPSE_WARNING);
        assert_eq!(kagami_verdict(true, false, true, false, false), CRITICAL_MULTI_LAYER);
        assert_eq!(kagami_verdict(false, false, true, true, true), CRITICAL_MULTI_LAYER);
    }

    #[test]
    fn router_examples() {
        assert_eq!(quarantine_route(VERIFIED, 2, 3), Some((ACCEPT, 0, 0)));
        assert_eq!(quarantine_route(DRIFT_OR_POISONED, 0, 3), Some((QUARANTINE, 1, 1)));
        assert_eq!(quarantine_route(DRIFT_OR_POISONED, 2, 3), Some((HALT, 3, 2)));
        assert_eq!(quarantine_route(TAMPERED_CRYPTO, 0, 3), Some((HALT, 1, 2)));
        assert_eq!(quarantine_route(COLLAPSE_WARNING, 1, 3), Some((ACCEPT_MONITOR, 1, 1)));
        assert_eq!(quarantine_route(6, 0, 3), None);
        assert_eq!(quarantine_route(0, 0, 0), None);
    }

    #[test]
    fn gate_examples() {
        assert_eq!(l2_gate(50, 50, 0, 120, 100, 25), Some((0, 0)));
        assert_eq!(l2_gate(51, 50, 121, 120, 24, 25), Some((1, 7)));
        assert_eq!(l2_gate(256, 50, 0, 120, 100, 25), None);
    }
}
