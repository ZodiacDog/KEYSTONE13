// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab
// KEYSTONE13 · contributor: Korg (AI assistant)
//! DataBlock and its canonical header (docs/SPEC.md section 3).

use crate::hmac::sha256;

pub const HEADER_MAGIC: &[u8; 5] = b"K13B\x01";
pub const MAX_ID_BYTES: usize = 255;
pub const MAX_META_ENTRIES: usize = 64;
pub const MAX_META_VALUE: usize = 65535;
pub const I64_MAX: u64 = i64::MAX as u64;

#[derive(Clone, Debug, PartialEq)]
pub struct DataBlock {
    pub index: u64,
    pub block_id: String,
    pub generation: u32,
    pub timestamp_ns: u64,
    /// Sorted by the UTF-8 bytes of the key.
    pub metadata: Vec<(String, String)>,
    /// float64 values as IEEE-754 little-endian bytes.
    pub payload: Vec<u8>,
    pub prev_hash: [u8; 32],
    pub block_hash: [u8; 32],
    pub hmac_tag: [u8; 32],
}

pub fn payload_bytes(values: &[f64]) -> Vec<u8> {
    let mut out = Vec::with_capacity(values.len() * 8);
    for v in values {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out
}

pub fn payload_values(payload: &[u8]) -> Vec<f64> {
    payload
        .chunks_exact(8)
        .map(|c| f64::from_le_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]))
        .collect()
}

/// Validate and sort metadata (same rules as the Python package).
pub fn canonical_metadata(mut items: Vec<(String, String)>) -> Result<Vec<(String, String)>, String> {
    if items.len() > MAX_META_ENTRIES {
        return Err(format!("at most {MAX_META_ENTRIES} metadata entries"));
    }
    for (k, v) in &items {
        if k.is_empty() || k.len() > MAX_ID_BYTES {
            return Err(format!("metadata keys must be 1-{MAX_ID_BYTES} UTF-8 bytes"));
        }
        if v.len() > MAX_META_VALUE {
            return Err(format!("metadata values must be at most {MAX_META_VALUE} UTF-8 bytes"));
        }
    }
    items.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    if items.windows(2).any(|w| w[0].0 == w[1].0) {
        return Err("duplicate metadata key".into());
    }
    Ok(items)
}

pub fn check_fields(index: u64, block_id: &str, timestamp_ns: u64) -> Result<(), String> {
    if index > I64_MAX {
        return Err("index must fit a signed 64-bit integer".into());
    }
    if timestamp_ns > I64_MAX {
        return Err("timestamp_ns must be in 0..2^63-1".into());
    }
    if block_id.is_empty() || block_id.len() > MAX_ID_BYTES {
        return Err(format!("block_id must be 1-{MAX_ID_BYTES} UTF-8 bytes"));
    }
    Ok(())
}

pub fn header_bytes(index: u64, block_id: &str, generation: u32, timestamp_ns: u64, dim: u32, metadata: &[(String, String)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 + block_id.len());
    out.extend_from_slice(HEADER_MAGIC);
    out.extend_from_slice(&index.to_le_bytes());
    out.extend_from_slice(&generation.to_le_bytes());
    out.extend_from_slice(&timestamp_ns.to_le_bytes());
    out.extend_from_slice(&dim.to_le_bytes());
    out.extend_from_slice(&(block_id.len() as u16).to_le_bytes());
    out.extend_from_slice(block_id.as_bytes());
    out.extend_from_slice(&(metadata.len() as u16).to_le_bytes());
    for (k, v) in metadata {
        out.extend_from_slice(&(k.len() as u16).to_le_bytes());
        out.extend_from_slice(k.as_bytes());
        out.extend_from_slice(&(v.len() as u32).to_le_bytes());
        out.extend_from_slice(v.as_bytes());
    }
    out
}

impl DataBlock {
    pub fn dim(&self) -> u32 {
        (self.payload.len() / 8) as u32
    }

    pub fn values(&self) -> Vec<f64> {
        payload_values(&self.payload)
    }

    pub fn header(&self) -> Vec<u8> {
        header_bytes(self.index, &self.block_id, self.generation, self.timestamp_ns, self.dim(), &self.metadata)
    }

    pub fn compute_hash(&self) -> [u8; 32] {
        let mut data = self.header();
        data.extend_from_slice(&self.payload);
        sha256(&data)
    }
}
