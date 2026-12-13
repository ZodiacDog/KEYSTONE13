// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab
// KEYSTONE13 · contributor: Korg (AI assistant)
//! Per-block summaries and robust statistics (bit-identical to python/keystone13/stats.py).

pub const MAD_SCALE: f64 = 0.6745;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct BlockSummary {
    pub n: u64,
    pub nan: u64,
    pub posinf: u64,
    pub neginf: u64,
    pub out_of_bounds: u64,
    pub minimum: f64,
    pub maximum: f64,
    pub mean: f64,
    pub std: f64,
    pub rms: f64,
    pub spike_z: f64,
}

impl BlockSummary {
    pub fn finite(&self) -> bool {
        self.nan == 0 && self.posinf == 0 && self.neginf == 0
    }
}

/// Median of a sorted, non-empty slice.
pub fn median_sorted(v: &[f64]) -> f64 {
    let n = v.len();
    let mid = n / 2;
    if n % 2 == 1 {
        v[mid]
    } else {
        (v[mid - 1] + v[mid]) / 2.0
    }
}

fn sort(v: &mut [f64]) {
    v.sort_by(|a, b| a.total_cmp(b));
}

/// (median, MAD) of a non-empty slice of finite values.
pub fn median_mad(values: &[f64]) -> (f64, f64) {
    let mut ordered = values.to_vec();
    sort(&mut ordered);
    let med = median_sorted(&ordered);
    let mut devs: Vec<f64> = values.iter().map(|x| (x - med).abs()).collect();
    sort(&mut devs);
    (med, median_sorted(&devs))
}

pub fn summarize(values: &[f64], value_min: f64, value_max: f64, mad_floor: f64) -> BlockSummary {
    let n = values.len() as u64;
    let (mut nan, mut posinf, mut neginf, mut oob) = (0u64, 0u64, 0u64, 0u64);
    for &x in values {
        if x.is_nan() {
            nan += 1;
        } else if x == f64::INFINITY {
            posinf += 1;
        } else if x == f64::NEG_INFINITY {
            neginf += 1;
        } else if x < value_min || x > value_max {
            oob += 1;
        }
    }
    let empty = BlockSummary {
        n,
        nan,
        posinf,
        neginf,
        out_of_bounds: oob,
        minimum: 0.0,
        maximum: 0.0,
        mean: 0.0,
        std: 0.0,
        rms: 0.0,
        spike_z: 0.0,
    };
    if n == 0 || nan > 0 || posinf > 0 || neginf > 0 {
        return empty;
    }
    let (mut lo, mut hi, mut total) = (values[0], values[0], 0.0f64);
    for &x in values {
        if x < lo {
            lo = x;
        }
        if x > hi {
            hi = x;
        }
        total += x;
    }
    let nf = n as f64;
    let mean = total / nf;
    let (mut acc, mut sq) = (0.0f64, 0.0f64);
    for &x in values {
        let d = x - mean;
        acc += d * d;
        sq += x * x;
    }
    let std = (acc / nf).sqrt();
    let rms = (sq / nf).sqrt();
    let mut ordered = values.to_vec();
    sort(&mut ordered);
    let med = median_sorted(&ordered);
    let mut devs: Vec<f64> = values.iter().map(|x| (x - med).abs()).collect();
    sort(&mut devs);
    let mad = median_sorted(&devs);
    let spike_z = MAD_SCALE * devs[devs.len() - 1] / mad.max(mad_floor);
    BlockSummary { minimum: lo, maximum: hi, mean, std, rms, spike_z, ..empty }
}

/// |z| in tenths, floored, capped at 255 (non-finite -> 255).
pub fn scale_tenths(z: f64) -> u32 {
    let v = z.abs() * 10.0;
    if v < 255.0 {
        v as u32
    } else {
        255
    }
}

/// floor(100 * part / whole) capped at 255; whole == 0 gives 100 (part 0) or 255.
pub fn percent(part: f64, whole: f64) -> u32 {
    if whole > 0.0 {
        let v = 100.0 * part / whole;
        if v < 255.0 {
            v as u32
        } else {
            255
        }
    } else if part == 0.0 {
        100
    } else {
        255
    }
}

pub fn robust_z(x: f64, med: f64, mad: f64, mad_floor: f64) -> f64 {
    MAD_SCALE * (x - med) / mad.max(mad_floor)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summary_basics() {
        let s = summarize(&[1.0, 2.0, 3.0, 4.0], -10.0, 10.0, 1e-12);
        assert_eq!(s.mean, 2.5);
        assert_eq!(s.minimum, 1.0);
        assert_eq!(s.maximum, 4.0);
        assert!((s.std - 1.118_033_988_749_895).abs() < 1e-15);
        let bad = summarize(&[1.0, f64::NAN, f64::INFINITY, f64::NEG_INFINITY, 50.0], -10.0, 10.0, 1e-12);
        assert_eq!((bad.nan, bad.posinf, bad.neginf, bad.out_of_bounds), (1, 1, 1, 1));
        assert_eq!(bad.mean, 0.0);
    }

    #[test]
    fn scaling() {
        assert_eq!(scale_tenths(3.59), 35);
        assert_eq!(scale_tenths(-4.0), 40);
        assert_eq!(scale_tenths(f64::INFINITY), 255);
        assert_eq!(percent(0.5, 1.0), 50);
        assert_eq!(percent(0.0, 0.0), 100);
        assert_eq!(percent(1.0, 0.0), 255);
    }
}
