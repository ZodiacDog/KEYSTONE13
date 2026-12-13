// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab
// KEYSTONE13 · contributor: Korg (AI assistant)
//! Adversarial suite for the Rust engine (mirrors tests/test_adversarial.py).

use keystone13::block::header_bytes;
use keystone13::chain::{ChainReport, KeystoneChain};
use keystone13::decisions as d;
use keystone13::demo::{build_scenario, demo_key};
use keystone13::{bundle, crypto, flux};

const ATTACKER: [u8; 32] = [0x5a; 32];

fn fresh() -> (Vec<u8>, [u8; 32]) {
    let key = demo_key(13);
    let (chain, _) = build_scenario("clean", 32, 13, key).unwrap();
    (bundle::dump_chain(&chain, "raw", None).unwrap(), key)
}

fn load(bytes: &[u8], key: [u8; 32]) -> KeystoneChain {
    bundle::load_chain(bytes, key, None).unwrap()
}

fn all_faults(r: &ChainReport) -> Vec<&'static str> {
    let mut out: Vec<&'static str> = r.chain_faults.clone();
    out.extend(r.head_faults.iter());
    for a in &r.assessments {
        out.extend(a.numeric_faults.iter().chain(a.sequence_faults.iter()).chain(a.crypto_faults.iter()));
    }
    out
}

fn rebuild(chain: &mut KeystoneChain, key: &[u8; 32]) {
    let digest = chain.policy.digest();
    chain.genesis_tag = crypto::genesis_tag(key, &digest, &chain.chain_id);
    let mut prev = chain.genesis_tag;
    for (i, b) in chain.blocks.iter_mut().enumerate() {
        b.index = i as u64;
        let header = header_bytes(b.index, &b.block_id, b.generation, b.timestamp_ns, (b.payload.len() / 8) as u32, &b.metadata);
        let mut all = header;
        all.extend_from_slice(&b.payload);
        b.prev_hash = prev;
        b.block_hash = keystone13::hmac::sha256(&all);
        b.hmac_tag = crypto::block_tag(key, &digest, &prev, &b.block_hash);
        prev = b.hmac_tag;
    }
}

#[test]
fn clean_chain_verifies() {
    let (bytes, key) = fresh();
    let r = load(&bytes, key).verify(None);
    assert_eq!(r.verdict, d::VERIFIED);
    assert!(all_faults(&r).is_empty());
}

#[test]
fn bit_flip_is_tampered() {
    let (bytes, key) = fresh();
    let mut c = load(&bytes, key);
    c.blocks[5].payload[0] ^= 1;
    let r = c.verify(None);
    assert_eq!(r.verdict, d::TAMPERED_CRYPTO);
    assert_eq!(r.assessments[5].crypto_faults, vec!["HASH", "HMAC"]);
}

#[test]
fn injected_nan_is_critical() {
    let (bytes, key) = fresh();
    let mut c = load(&bytes, key);
    c.blocks[7].payload[8..16].copy_from_slice(&f64::NAN.to_le_bytes());
    let r = c.verify(None);
    assert_eq!(r.assessments[7].verdict, d::CRITICAL_MULTI_LAYER);
    assert_eq!(r.verdict, d::CRITICAL_MULTI_LAYER);
}

#[test]
fn reorder_drop_truncate() {
    let (bytes, key) = fresh();
    let mut c = load(&bytes, key);
    c.blocks.swap(3, 4);
    let r = c.verify(None);
    assert_eq!(r.verdict, d::TAMPERED_CRYPTO);
    assert!(all_faults(&r).contains(&"INDEX") && all_faults(&r).contains(&"LINK"));

    let mut c = load(&bytes, key);
    c.blocks.remove(10);
    let r = c.verify(None);
    assert!(all_faults(&r).contains(&"LINK") && r.head_faults.contains(&"HEAD_COUNT"));

    let mut c = load(&bytes, key);
    c.blocks.truncate(20);
    assert!(c.verify(None).head_faults.contains(&"HEAD_COUNT"));
    let root = c.merkle_root();
    if let Some(h) = c.stored_head.as_mut() {
        h.count = 20;
        h.merkle_root = root;
    }
    let r = c.verify(None);
    assert_eq!(r.head_faults, vec!["HEAD_TAG"]);
    assert_eq!(r.verdict, d::TAMPERED_CRYPTO);
}

#[test]
fn genesis_forgery() {
    let (bytes, key) = fresh();
    let mut c = load(&bytes, key);
    c.genesis_tag = crypto::genesis_tag(&ATTACKER, &c.policy.digest(), &c.chain_id);
    let r = c.verify(None);
    assert!(!r.genesis_ok && r.chain_faults.contains(&"POLICY_LOCK"));
    assert_eq!(r.verdict, d::TAMPERED_CRYPTO);
}

#[test]
fn atk12_full_rebuild_needs_the_key() {
    let (bytes, key) = fresh();
    let mut forged = load(&bytes, ATTACKER);
    forged.blocks[12].payload[0..8].copy_from_slice(&0.123f64.to_le_bytes());
    rebuild(&mut forged, &ATTACKER);
    let data = bundle::dump_chain(&forged, "raw", None).unwrap();
    let r = load(&data, key).verify(None);
    assert_eq!(r.verdict, d::TAMPERED_CRYPTO);
    assert!(r.assessments.iter().all(|a| a.crypto_faults.contains(&"HMAC")));
    assert!(r.head_faults.contains(&"HEAD_TAG"));
    // Honest limit: whoever holds the key can sign anything.
    assert_eq!(load(&data, ATTACKER).verify(None).verdict, d::VERIFIED);
}

#[test]
fn atk14_threshold_manipulation() {
    let (bytes, key) = fresh();
    let mut c = load(&bytes, key);
    let pinned = c.policy.digest();
    c.policy.z_limit_t = 254;
    let r = c.verify(None);
    assert!(r.chain_faults.contains(&"POLICY_LOCK"));
    assert!(r.assessments.iter().all(|a| a.crypto_faults.contains(&"HMAC")));
    assert_eq!(r.verdict, d::TAMPERED_CRYPTO);
    assert!(c.ingest(&[0.1; 32], None, vec![], None, u64::MAX / 2).is_err());

    // attacker loosens the policy AND re-signs with their own key: the pinned digest still catches it
    let mut forged = load(&bytes, ATTACKER);
    forged.policy.z_limit_t = 254;
    rebuild(&mut forged, &ATTACKER);
    let r = forged.verify(Some(&pinned));
    assert!(r.chain_faults.contains(&"POLICY_PIN"));
    assert_eq!(r.verdict, d::TAMPERED_CRYPTO);
}

#[test]
fn poisoning_and_collapse() {
    let key = demo_key(13);
    let (chain, log) = build_scenario("mixed", 32, 13, key).unwrap();
    assert_eq!(log[32].verdict, d::DRIFT_OR_POISONED);
    assert_eq!(log[33].verdict, d::DRIFT_OR_POISONED);
    assert_eq!(chain.verify(None).verdict, d::DRIFT_OR_POISONED);
    let (_, log) = build_scenario("collapse", 32, 13, key).unwrap();
    assert!(log.iter().any(|a| a.verdict == d::COLLAPSE_WARNING));
}

#[test]
fn flux_envelope_tampering() {
    let key = demo_key(13);
    let (chain, _) = build_scenario("clean", 32, 13, key).unwrap();
    let fk = b"envelope-key";
    let mut signed = bundle::dump_chain(&chain, "k13-srle1", Some(fk)).unwrap();
    let mid = signed.len() / 2;
    signed[mid] ^= 1;
    assert_eq!(flux::decode(&signed, Some(fk), None).unwrap_err(), flux::AUTH_FAILED);
    let mut plain = bundle::dump_chain(&chain, "raw", None).unwrap();
    let mid = plain.len() / 2;
    plain[mid] ^= 1;
    assert_eq!(flux::decode(&plain, None, None).unwrap_err(), flux::CRC_MISMATCH);
    let plain = bundle::dump_chain(&chain, "raw", None).unwrap();
    assert_eq!(flux::decode(&plain, Some(fk), None).unwrap_err(), flux::AUTH_REQUIRED);
    assert_eq!(flux::decode(&plain[..plain.len() - 3], None, None).unwrap_err(), flux::TRUNCATED);
}
