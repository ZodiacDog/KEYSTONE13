// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab
// KEYSTONE13 · contributor: Korg (AI assistant)
//! Deterministic test data (bit-identical to python/keystone13/vectors.py).

pub const SQRT3: f64 = 1.732_050_807_568_877_2;
const TWO_NEG_53: f64 = 1.0 / 9_007_199_254_740_992.0;

pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    pub fn new(seed: u64) -> Self {
        SplitMix64 { state: seed }
    }

    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub fn uniform(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 * TWO_NEG_53
    }

    pub fn normal(&mut self) -> f64 {
        let u = self.uniform() + self.uniform() + self.uniform() + self.uniform();
        (u - 2.0) * SQRT3
    }

    pub fn vector(&mut self, dim: usize, center: f64, scale: f64) -> Vec<f64> {
        (0..dim).map(|_| center + scale * self.normal()).collect()
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Step {
    pub generation: u32,
    pub center: f64,
    pub scale: f64,
    pub spike: Option<f64>,
}

fn step(generation: u32, center: f64, scale: f64) -> Step {
    Step { generation, center, scale, spike: None }
}

pub const SCENARIOS: [&str; 3] = ["clean", "mixed", "collapse"];

pub fn scenario(name: &str) -> Option<Vec<Step>> {
    match name {
        "clean" => Some(vec![step(0, 0.0, 1.0); 48]),
        "mixed" => {
            let mut steps = vec![step(0, 0.0, 1.0); 32];
            steps.push(step(0, 2.5, 1.0));
            steps.push(Step { spike: Some(30.0), ..step(0, 0.0, 1.0) });
            steps.extend([step(0, 0.0, 1.0); 2]);
            let mut scale = 1.0f64;
            for g in 1..9 {
                scale *= 0.95;
                steps.extend([step(g, 0.0, scale); 3]);
            }
            Some(steps)
        }
        "collapse" => {
            let mut steps = vec![step(0, 0.0, 1.0); 32];
            let mut scale = 1.0f64;
            for g in 1..13 {
                scale *= 0.95;
                steps.extend([step(g, 0.0, scale); 4]);
            }
            Some(steps)
        }
        _ => None,
    }
}

pub fn scenario_vectors(name: &str, dim: usize, seed: u64) -> Option<Vec<(Step, Vec<f64>)>> {
    let mut rng = SplitMix64::new(seed);
    let steps = scenario(name)?;
    Some(
        steps
            .into_iter()
            .map(|s| {
                let mut v = rng.vector(dim, s.center, s.scale);
                if let Some(x) = s.spike {
                    v[dim / 2] = x;
                }
                (s, v)
            })
            .collect(),
    )
}
