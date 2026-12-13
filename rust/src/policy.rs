// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab
// KEYSTONE13 · contributor: Korg (AI assistant)
//! VerificationPolicy and its canonical bytes (docs/SPEC.md section 2).

use crate::hmac::sha256;

pub const POLICY_MAGIC: &[u8; 10] = b"K13POLICY\x01";
pub const POLICY_SIZE: usize = 10 + 4 + 8 + 8 + 4 * 4 + 8 + 4 * 5;

#[derive(Clone, Debug, PartialEq)]
pub struct VerificationPolicy {
    pub dim: u32,
    pub value_min: f64,
    pub value_max: f64,
    pub baseline_blocks: u32,
    pub z_limit_t: u32,
    pub spike_limit_t: u32,
    pub collapse_pct: u32,
    pub mad_floor: f64,
    pub drift_window: u32,
    pub drift_step_pct: u32,
    pub drift_total_pct: u32,
    pub quarantine_strikes: u32,
    pub reject_constant: u32,
}

impl VerificationPolicy {
    /// Defaults for everything except the dimension (same as the Python dataclass).
    pub fn new(dim: u32) -> Result<Self, String> {
        let p = VerificationPolicy {
            dim,
            value_min: -1.0e6,
            value_max: 1.0e6,
            baseline_blocks: 32,
            z_limit_t: 50,
            spike_limit_t: 120,
            collapse_pct: 25,
            mad_floor: 1.0e-12,
            drift_window: 4,
            drift_step_pct: 100,
            drift_total_pct: 85,
            quarantine_strikes: 3,
            reject_constant: 1,
        };
        p.validate()?;
        Ok(p)
    }

    pub fn validate(&self) -> Result<(), String> {
        let ints: [(&str, u32, u32, u32); 10] = [
            ("dim", self.dim, 1, 1 << 24),
            ("baseline_blocks", self.baseline_blocks, 3, 65535),
            ("z_limit_t", self.z_limit_t, 1, 254),
            ("spike_limit_t", self.spike_limit_t, 1, 254),
            ("collapse_pct", self.collapse_pct, 1, 100),
            ("drift_window", self.drift_window, 1, 64),
            ("drift_step_pct", self.drift_step_pct, 1, 100),
            ("drift_total_pct", self.drift_total_pct, 1, 100),
            ("quarantine_strikes", self.quarantine_strikes, 1, 3),
            ("reject_constant", self.reject_constant, 0, 1),
        ];
        for (name, value, lo, hi) in ints {
            if value < lo || value > hi {
                return Err(format!("{name}={value} is outside {lo}..{hi}"));
            }
        }
        for (name, value) in [("value_min", self.value_min), ("value_max", self.value_max), ("mad_floor", self.mad_floor)] {
            if !value.is_finite() {
                return Err(format!("{name} must be finite"));
            }
        }
        if self.value_min >= self.value_max {
            return Err("value_min must be below value_max".into());
        }
        if self.mad_floor <= 0.0 {
            return Err("mad_floor must be positive".into());
        }
        Ok(())
    }

    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(POLICY_SIZE);
        out.extend_from_slice(POLICY_MAGIC);
        out.extend_from_slice(&self.dim.to_le_bytes());
        out.extend_from_slice(&self.value_min.to_le_bytes());
        out.extend_from_slice(&self.value_max.to_le_bytes());
        for v in [self.baseline_blocks, self.z_limit_t, self.spike_limit_t, self.collapse_pct] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out.extend_from_slice(&self.mad_floor.to_le_bytes());
        for v in [self.drift_window, self.drift_step_pct, self.drift_total_pct, self.quarantine_strikes, self.reject_constant] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out
    }

    pub fn digest(&self) -> [u8; 32] {
        sha256(&self.canonical_bytes())
    }

    pub fn from_canonical(data: &[u8]) -> Result<Self, String> {
        if data.len() != POLICY_SIZE || &data[..10] != POLICY_MAGIC {
            return Err("not a KEYSTONE13 v1 canonical policy".into());
        }
        let mut i = 10;
        let mut u32_at = || {
            let v = u32::from_le_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]);
            i += 4;
            v
        };
        let dim = u32_at();
        let f = |at: usize| {
            let mut b = [0u8; 8];
            b.copy_from_slice(&data[at..at + 8]);
            f64::from_le_bytes(b)
        };
        let value_min = f(14);
        let value_max = f(22);
        let mut j = 30;
        let mut next = || {
            let v = u32::from_le_bytes([data[j], data[j + 1], data[j + 2], data[j + 3]]);
            j += 4;
            v
        };
        let baseline_blocks = next();
        let z_limit_t = next();
        let spike_limit_t = next();
        let collapse_pct = next();
        let mad_floor = f(46);
        let mut k = 54;
        let mut rest = || {
            let v = u32::from_le_bytes([data[k], data[k + 1], data[k + 2], data[k + 3]]);
            k += 4;
            v
        };
        let p = VerificationPolicy {
            dim,
            value_min,
            value_max,
            baseline_blocks,
            z_limit_t,
            spike_limit_t,
            collapse_pct,
            mad_floor,
            drift_window: rest(),
            drift_step_pct: rest(),
            drift_total_pct: rest(),
            quarantine_strikes: rest(),
            reject_constant: rest(),
        };
        p.validate()?;
        if p.canonical_bytes() != data {
            return Err("policy bytes are not canonical".into());
        }
        Ok(p)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_round_trip() {
        let p = VerificationPolicy::new(64).unwrap();
        let bytes = p.canonical_bytes();
        assert_eq!(bytes.len(), POLICY_SIZE);
        assert_eq!(VerificationPolicy::from_canonical(&bytes).unwrap(), p);
        let mut bad = bytes.clone();
        bad[0] = b'X';
        assert!(VerificationPolicy::from_canonical(&bad).is_err());
    }

    #[test]
    fn rejects_out_of_range() {
        let mut p = VerificationPolicy::new(8).unwrap();
        p.z_limit_t = 255;
        assert!(p.validate().is_err());
        assert!(VerificationPolicy::new(0).is_err());
    }
}
