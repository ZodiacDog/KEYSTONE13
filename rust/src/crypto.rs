// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab
// KEYSTONE13 · contributor: Korg (AI assistant)
//! Layer 3 primitives: HMAC-SHA256 tags and the RFC 6962 Merkle tree.

use crate::hmac::{constant_time_eq, hmac_sha256_parts, sha256};

pub const KEY_SIZE: usize = 32;
pub const GENESIS_DOMAIN: &[u8] = b"K13-GENESIS-v1";
pub const BLOCK_DOMAIN: &[u8] = b"K13-BLOCK-v1";
pub const HEAD_DOMAIN: &[u8] = b"K13-HEAD-v1";

pub fn equal(a: &[u8], b: &[u8]) -> bool {
    constant_time_eq(a, b)
}

pub fn genesis_tag(key: &[u8; 32], policy_digest: &[u8; 32], chain_id: &str) -> [u8; 32] {
    let raw = chain_id.as_bytes();
    let len = (raw.len() as u16).to_le_bytes();
    hmac_sha256_parts(key, &[GENESIS_DOMAIN, policy_digest, &len, raw])
}

pub fn block_tag(key: &[u8; 32], policy_digest: &[u8; 32], prev: &[u8], block_hash: &[u8]) -> [u8; 32] {
    hmac_sha256_parts(key, &[BLOCK_DOMAIN, policy_digest, prev, block_hash])
}

pub fn head_tag(key: &[u8; 32], policy_digest: &[u8; 32], genesis: &[u8], count: u64, root: &[u8]) -> [u8; 32] {
    hmac_sha256_parts(key, &[HEAD_DOMAIN, policy_digest, genesis, &count.to_le_bytes(), root])
}

pub fn merkle_leaf(index: u64, block_hash: &[u8], tag: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(1 + 8 + block_hash.len() + tag.len());
    buf.push(0u8);
    buf.extend_from_slice(&index.to_le_bytes());
    buf.extend_from_slice(block_hash);
    buf.extend_from_slice(tag);
    sha256(&buf)
}

/// RFC 6962 Merkle Tree Hash over already-hashed leaves; empty tree = SHA-256("").
pub fn merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return sha256(b"");
    }
    mth(leaves)
}

fn mth(leaves: &[[u8; 32]]) -> [u8; 32] {
    let n = leaves.len();
    if n == 1 {
        return leaves[0];
    }
    let mut k = 1usize;
    while k * 2 < n {
        k *= 2;
    }
    let left = mth(&leaves[..k]);
    let right = mth(&leaves[k..]);
    let mut buf = [0u8; 65];
    buf[0] = 1;
    buf[1..33].copy_from_slice(&left);
    buf[33..].copy_from_slice(&right);
    sha256(&buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc4231_case_2_and_empty_tree() {
        let tag = hmac_sha256_parts(b"Jefe", &[b"what do ya ", b"want for nothing?"]);
        assert_eq!(crate::hex::encode(&tag), "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
        assert_eq!(crate::hex::encode(&merkle_root(&[])), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    }

    #[test]
    fn merkle_structure() {
        let leaves: Vec<[u8; 32]> = (0..5u64).map(|i| merkle_leaf(i, &[1; 32], &[2; 32])).collect();
        let root5 = merkle_root(&leaves);
        let mut swapped = leaves.clone();
        swapped.swap(1, 2);
        assert_ne!(root5, merkle_root(&swapped));
        assert_eq!(merkle_root(&leaves[..1]), leaves[0]);
    }
}
