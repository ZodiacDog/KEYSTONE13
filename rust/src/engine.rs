// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab
// KEYSTONE13 · contributor: Korg (AI assistant)
//! Layers 1-3 per block and the KAGAMI editorial verdict (mirrors python/keystone13/engine.py).

use crate::decisions as d;
use crate::policy::VerificationPolicy;
use crate::stats::{median_mad, percent, robust_z, scale_tenths, summarize, BlockSummary};

pub const FEATURES: [&str; 4] = ["mean", "std", "range", "rms"];
const FEATURE_LABELS: [&str; 4] = ["centroid shift", "spread change", "range anomaly", "energy shift"];

const EXPLAIN: [&str; 6] = [
    "All three layers agree: the numbers are well-formed, statistically consistent with the calibrated baseline, and the block is an authentic link in the signed chain.",
    "Layer 1 rejected the block ({faults}). The numbers themselves are unusable, so Layer 2 statistics were not computed.",
    "Layer 3 disagrees with Layers 1 and 2: the data looks numerically and statistically normal, but provenance fails ({faults}). The stored bytes are not what the key holder signed: an edit, bit flip, reorder, drop, rebuilt chain or swapped policy.",
    "Key disagreement: Layers 1 and 3 agree the block is well-formed and authentically signed, but Layer 2 flags {faults}. Signed but abnormal data points to drift, poisoning or model collapse at the source, not to storage corruption or tampering.",
    "No single block crosses a limit, but mean block variance has fallen steadily across the last {faults} generations, the signature of progressive (recursive) model collapse.",
    "Multiple layers fail at once ({faults}). Treat the block as both corrupted and untrusted.",
];
const RECOMMEND: [&str; 6] = [
    "Use the block.",
    "Reject the block and fix the producer (NaN/Inf/out-of-range values or wrong shape).",
    "Stop trusting this copy: restore from a known-good replica and investigate access to the storage or transport path.",
    "Quarantine the block, keep it out of training/RAG ingestion, and audit the upstream source or model that produced it.",
    "Keep ingesting under monitoring; mix in fresh human or ground-truth data before the next generation and check the generator for self-training loops.",
    "Halt ingestion, isolate this data, and treat it as a security incident.",
];

fn tenths(v: u32) -> String {
    if v >= 255 {
        ">=25.5".to_string()
    } else {
        format!("{}.{}", v / 10, v % 10)
    }
}

fn feature(s: &BlockSummary, k: usize) -> f64 {
    match k {
        0 => s.mean,
        1 => s.std,
        2 => s.maximum - s.minimum,
        _ => s.rms,
    }
}

#[derive(Clone, Debug)]
pub struct Baseline {
    pub med: [f64; 4],
    pub mad: [f64; 4],
}

#[derive(Clone, Debug)]
pub struct Assessment {
    pub position: u64,
    pub block_id: String,
    pub generation: u32,
    pub summary: BlockSummary,
    pub numeric_faults: Vec<&'static str>,
    pub sequence_faults: Vec<&'static str>,
    pub crypto_faults: Vec<&'static str>,
    /// pass | fail | calibrating | skipped
    pub l2_status: &'static str,
    pub z: Option<[f64; 4]>,
    pub zt: Option<[u32; 4]>,
    pub zt_max: u32,
    pub spike_t: u32,
    pub std_pct: u32,
    pub l2_mask: u8,
    pub l2_reasons: Vec<String>,
    pub trend: bool,
    pub verdict: u8,
    pub action: u8,
    pub strikes: u8,
    pub tier: u8,
    pub explanation: String,
    pub recommended_action: &'static str,
    pub trusted: bool,
}

impl Assessment {
    pub fn layer1_pass(&self) -> bool {
        self.numeric_faults.is_empty() && self.sequence_faults.is_empty()
    }

    pub fn disagreement(&self) -> bool {
        let mut statuses = vec![self.layer1_pass(), self.crypto_faults.is_empty()];
        match self.l2_status {
            "pass" => statuses.push(true),
            "fail" => statuses.push(false),
            _ => {}
        }
        statuses.iter().any(|&s| s) && statuses.iter().any(|&s| !s)
    }
}

pub struct Analyzer {
    pub policy: VerificationPolicy,
    calibration: Vec<BlockSummary>,
    pub baseline: Option<Baseline>,
    generations: Vec<(u32, f64, u64)>,
    pub strikes: u8,
}

impl Analyzer {
    pub fn new(policy: VerificationPolicy) -> Self {
        Analyzer { policy, calibration: Vec::new(), baseline: None, generations: Vec::new(), strikes: 0 }
    }

    fn build_baseline(&self) -> Baseline {
        let mut med = [0.0; 4];
        let mut mad = [0.0; 4];
        for k in 0..4 {
            let vals: Vec<f64> = self.calibration.iter().map(|s| feature(s, k)).collect();
            let (m, a) = median_mad(&vals);
            med[k] = m;
            mad[k] = a;
        }
        Baseline { med, mad }
    }

    fn trend(&self, generation: u32, std: f64, include: bool) -> bool {
        let p = &self.policy;
        let mut gens: Vec<f64> = self.generations.iter().map(|g| g.1 / g.2 as f64).collect();
        if include {
            match self.generations.last() {
                Some(last) if last.0 == generation => {
                    let n = gens.len();
                    gens[n - 1] = (last.1 + std) / (last.2 + 1) as f64;
                }
                _ => gens.push(std),
            }
        }
        let w = p.drift_window as usize;
        if gens.len() < w + 1 {
            return false;
        }
        let window = &gens[gens.len() - (w + 1)..];
        let falling = (1..=w).filter(|&k| percent(window[k], window[k - 1]) < p.drift_step_pct).count();
        if falling < (w.saturating_sub(1)).max(1) {
            return false;
        }
        percent(window[w], window[0]) < p.drift_total_pct
    }

    pub fn assess(
        &self,
        position: u64,
        block_id: &str,
        generation: u32,
        values: &[f64],
        sequence_faults: Vec<&'static str>,
        crypto_faults: Vec<&'static str>,
    ) -> Assessment {
        let p = &self.policy;
        let s = summarize(values, p.value_min, p.value_max, p.mad_floor);
        let mut numeric: Vec<&'static str> = Vec::new();
        if s.n == 0 {
            numeric.push("EMPTY");
        } else if s.n != u64::from(p.dim) {
            numeric.push("DIMENSION");
        }
        if s.nan > 0 {
            numeric.push("NAN");
        }
        if s.posinf > 0 {
            numeric.push("POS_INF");
        }
        if s.neginf > 0 {
            numeric.push("NEG_INF");
        }
        if s.out_of_bounds > 0 {
            numeric.push("BOUNDS");
        }
        if p.reject_constant == 1 && s.n >= 2 && s.finite() && s.minimum == s.maximum {
            numeric.push("CONSTANT");
        }

        let mut z = None;
        let mut zt = None;
        let (mut zt_max, mut spike_t, mut std_pct, mut mask, mut stat) = (0u32, 0u32, 0u32, 0u8, 0u8);
        let mut reasons: Vec<String> = Vec::new();
        let l2: &'static str;
        if !numeric.is_empty() {
            l2 = "skipped";
        } else if let Some(b) = &self.baseline {
            let mut zv = [0.0f64; 4];
            let mut ztv = [0u32; 4];
            for k in 0..4 {
                zv[k] = robust_z(feature(&s, k), b.med[k], b.mad[k], p.mad_floor);
                ztv[k] = scale_tenths(zv[k]);
            }
            zt_max = ztv.iter().copied().max().unwrap_or(0);
            spike_t = scale_tenths(s.spike_z);
            std_pct = percent(s.std, b.med[1]);
            let (st, m) = d::l2_gate(zt_max, p.z_limit_t, spike_t, p.spike_limit_t, std_pct, p.collapse_pct)
                .unwrap_or((0, 0));
            stat = st;
            mask = m;
            for k in 0..4 {
                if ztv[k] > p.z_limit_t {
                    let dir = if zv[k] > 0.0 { "up" } else { "down" };
                    reasons.push(format!("{} {} z={} (limit {})", FEATURE_LABELS[k], dir, tenths(ztv[k]), tenths(p.z_limit_t)));
                }
            }
            if mask & d::L2_MASK_SPIKE != 0 {
                reasons.push(format!("outlier spike z={} (limit {})", tenths(spike_t), tenths(p.spike_limit_t)));
            }
            if mask & d::L2_MASK_COLLAPSE != 0 {
                reasons.push(format!("variance collapse (std {}% of baseline, floor {}%)", std_pct, p.collapse_pct));
            }
            l2 = if stat == 1 { "fail" } else { "pass" };
            z = Some(zv);
            zt = Some(ztv);
        } else {
            l2 = "calibrating";
        }

        let trusted = numeric.is_empty() && crypto_faults.is_empty();
        let trend = numeric.is_empty() && self.trend(generation, s.std, trusted);
        let verdict = d::kagami_verdict(!numeric.is_empty(), !sequence_faults.is_empty(), !crypto_faults.is_empty(), stat == 1, trend);
        let limit = p.quarantine_strikes as u8;
        let (action, strikes, tier) = d::quarantine_route(verdict, self.strikes, limit).unwrap_or((d::HALT, d::MAX_STRIKES, 2));

        let join = |parts: &[&str], sep: &str| parts.join(sep);
        let detail = match verdict {
            d::CORRUPTED_NUMERIC => join(&[numeric.clone(), sequence_faults.clone()].concat(), ", "),
            d::TAMPERED_CRYPTO => join(&[crypto_faults.clone(), sequence_faults.clone()].concat(), ", "),
            d::DRIFT_OR_POISONED => reasons.join("; "),
            d::COLLAPSE_WARNING => p.drift_window.to_string(),
            d::CRITICAL_MULTI_LAYER => {
                let mut parts: Vec<String> = Vec::new();
                let mut layer1 = numeric.clone();
                if crypto_faults.is_empty() {
                    layer1.extend(sequence_faults.iter().copied());
                }
                if !layer1.is_empty() {
                    parts.push(format!("Layer 1: {}", layer1.join(", ")));
                }
                if stat == 1 {
                    parts.push(format!("Layer 2: {}", reasons.join("; ")));
                }
                if !crypto_faults.is_empty() {
                    parts.push(format!("Layer 3: {}", [crypto_faults.clone(), sequence_faults.clone()].concat().join(", ")));
                }
                parts.join(" | ")
            }
            _ => String::new(),
        };
        let mut explanation = EXPLAIN[verdict as usize].replace("{faults}", &detail);
        if l2 == "calibrating" {
            explanation.push_str(&format!(" Layer 2 is still calibrating its baseline from the first {} trusted blocks.", p.baseline_blocks));
        }
        Assessment {
            position,
            block_id: block_id.to_string(),
            generation,
            summary: s,
            numeric_faults: numeric,
            sequence_faults,
            crypto_faults,
            l2_status: l2,
            z,
            zt,
            zt_max,
            spike_t,
            std_pct,
            l2_mask: mask,
            l2_reasons: reasons,
            trend,
            verdict,
            action,
            strikes,
            tier,
            explanation,
            recommended_action: RECOMMEND[verdict as usize],
            trusted,
        }
    }

    pub fn commit(&mut self, a: &Assessment, feed_statistics: bool) {
        self.strikes = a.strikes;
        if !(feed_statistics && a.trusted) {
            return;
        }
        if self.baseline.is_none() {
            self.calibration.push(a.summary);
            if self.calibration.len() >= self.policy.baseline_blocks as usize {
                self.baseline = Some(self.build_baseline());
            }
        }
        match self.generations.last_mut() {
            Some(last) if last.0 == a.generation => {
                last.1 += a.summary.std;
                last.2 += 1;
            }
            _ => self.generations.push((a.generation, a.summary.std, 1)),
        }
    }
}
