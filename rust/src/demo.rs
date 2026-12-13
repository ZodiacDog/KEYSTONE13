// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab
// KEYSTONE13 · contributor: Korg (AI assistant)
//! Demo scenario chains (identical bytes to python/keystone13/demo.py).

use crate::chain::KeystoneChain;
use crate::engine::Assessment;
use crate::policy::VerificationPolicy;
use crate::vectors::scenario_vectors;

pub const BASE_TIMESTAMP: u64 = 1_765_584_000_000_000_000;
pub const TIMESTAMP_STEP: u64 = 1_000_000;

/// The fixed, public demo key. Never use it for real data.
pub fn demo_key(seed: u64) -> [u8; 32] {
    let mut k = [0u8; 32];
    for (i, b) in k.iter_mut().enumerate() {
        *b = ((seed + i as u64 * 13) & 0xFF) as u8;
    }
    k
}

pub fn build_scenario(name: &str, dim: u32, seed: u64, key: [u8; 32]) -> Result<(KeystoneChain, Vec<Assessment>), String> {
    let policy = VerificationPolicy::new(dim)?;
    let mut chain = KeystoneChain::create(policy, key, &format!("demo-{name}"))?;
    let steps = scenario_vectors(name, dim as usize, seed).ok_or_else(|| format!("unknown scenario {name:?}"))?;
    let mut log = Vec::with_capacity(steps.len());
    for (i, (step, vec)) in steps.iter().enumerate() {
        let meta = vec![("scenario".to_string(), name.to_string()), ("step".to_string(), i.to_string())];
        let out = chain.ingest(
            vec,
            Some(step.generation),
            meta,
            Some(format!("{name}-{i:04}")),
            BASE_TIMESTAMP + i as u64 * TIMESTAMP_STEP,
        )?;
        log.push(out.assessment);
        if chain.halted {
            chain.resume();
        }
    }
    Ok((chain, log))
}
