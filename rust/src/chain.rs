// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab
// KEYSTONE13 · contributor: Korg (AI assistant)
//! KeystoneChain: append-only, HMAC-chained, Merkle-anchored blocks; ingest and full verification.

use crate::block::{canonical_metadata, check_fields, header_bytes, payload_bytes, DataBlock};
use crate::crypto;
use crate::decisions as d;
use crate::engine::{Analyzer, Assessment};
use crate::hmac::sha256;
use crate::policy::VerificationPolicy;

#[derive(Clone, Debug, PartialEq)]
pub struct Head {
    pub count: u64,
    pub merkle_root: [u8; 32],
    pub tag: [u8; 32],
}

pub struct KeystoneChain {
    pub policy: VerificationPolicy,
    key: [u8; 32],
    pub chain_id: String,
    pub genesis_tag: [u8; 32],
    pub blocks: Vec<DataBlock>,
    pub stored_head: Option<Head>,
    analyzer: Option<Analyzer>,
    pub halted: bool,
}

pub struct IngestOutcome {
    pub appended: bool,
    pub assessment: Assessment,
}

pub struct ChainReport {
    pub chain_id: String,
    pub policy: VerificationPolicy,
    pub policy_digest: [u8; 32],
    pub genesis_ok: bool,
    pub policy_pin_ok: Option<bool>,
    pub head_present: bool,
    pub head_faults: Vec<&'static str>,
    pub merkle_root: [u8; 32],
    pub stored_root: Option<[u8; 32]>,
    pub assessments: Vec<Assessment>,
    pub chain_faults: Vec<&'static str>,
    pub verdict: u8,
    pub first_halt: Option<u64>,
    pub analyzer: Analyzer,
}

impl ChainReport {
    pub fn counts(&self) -> [u64; 6] {
        let mut out = [0u64; 6];
        for a in &self.assessments {
            out[a.verdict as usize] += 1;
        }
        out
    }

    pub fn disagreements(&self) -> u64 {
        self.assessments.iter().filter(|a| a.disagreement()).count() as u64
    }
}

impl KeystoneChain {
    pub fn create(policy: VerificationPolicy, key: [u8; 32], chain_id: &str) -> Result<Self, String> {
        policy.validate()?;
        if chain_id.is_empty() || chain_id.len() > 255 {
            return Err("chain_id must be 1-255 UTF-8 bytes".into());
        }
        let genesis = crypto::genesis_tag(&key, &policy.digest(), chain_id);
        Ok(Self::from_parts(policy, key, chain_id.to_string(), genesis, Vec::new(), None))
    }

    pub fn from_parts(
        policy: VerificationPolicy,
        key: [u8; 32],
        chain_id: String,
        genesis_tag: [u8; 32],
        blocks: Vec<DataBlock>,
        stored_head: Option<Head>,
    ) -> Self {
        KeystoneChain { policy, key, chain_id, genesis_tag, blocks, stored_head, analyzer: None, halted: false }
    }

    pub fn merkle_root(&self) -> [u8; 32] {
        let leaves: Vec<[u8; 32]> =
            self.blocks.iter().enumerate().map(|(i, b)| crypto::merkle_leaf(i as u64, &b.block_hash, &b.hmac_tag)).collect();
        crypto::merkle_root(&leaves)
    }

    pub fn head(&self) -> Head {
        let root = self.merkle_root();
        let count = self.blocks.len() as u64;
        let tag = crypto::head_tag(&self.key, &self.policy.digest(), &self.genesis_tag, count, &root);
        Head { count, merkle_root: root, tag }
    }

    pub fn resume(&mut self) {
        self.halted = false;
        if let Some(a) = self.analyzer.as_mut() {
            a.strikes = 0;
        }
    }

    fn ensure_analyzer(&mut self) -> Result<(), String> {
        if self.analyzer.is_none() {
            let report = self.verify(None);
            if ![d::VERIFIED, d::COLLAPSE_WARNING, d::DRIFT_OR_POISONED].contains(&report.verdict) {
                return Err(format!("refusing to extend a chain that verifies as {}", d::VERDICT_NAMES[report.verdict as usize]));
            }
            self.analyzer = Some(report.analyzer);
        }
        Ok(())
    }

    pub fn ingest(
        &mut self,
        values: &[f64],
        generation: Option<u32>,
        metadata: Vec<(String, String)>,
        block_id: Option<String>,
        timestamp_ns: u64,
    ) -> Result<IngestOutcome, String> {
        if self.halted {
            return Err("ingestion is halted; review the last verdict and resume".into());
        }
        let digest = self.policy.digest();
        if !crypto::equal(&crypto::genesis_tag(&self.key, &digest, &self.chain_id), &self.genesis_tag) {
            return Err("policy lock violated: the policy no longer matches the signed genesis".into());
        }
        self.ensure_analyzer()?;
        let index = self.blocks.len() as u64;
        let last = self.blocks.last();
        let generation = generation.unwrap_or_else(|| last.map_or(0, |b| b.generation));
        let block_id = block_id.unwrap_or_else(|| format!("blk-{index:08}"));
        check_fields(index, &block_id, timestamp_ns)?;
        let meta = canonical_metadata(metadata)?;
        let mut seq: Vec<&'static str> = Vec::new();
        if let Some(b) = last {
            if generation < b.generation {
                seq.push("GENERATION");
            }
            if timestamp_ns < b.timestamp_ns {
                seq.push("TIMESTAMP");
            }
        }
        let prev = last.map_or(self.genesis_tag, |b| b.hmac_tag);
        let analyzer = self.analyzer.as_mut().ok_or("analyzer missing")?;
        let a = analyzer.assess(index, &block_id, generation, values, seq, Vec::new());
        let appended = matches!(a.action, d::ACCEPT | d::ACCEPT_MONITOR | d::QUARANTINE);
        analyzer.commit(&a, appended);
        if a.action == d::HALT {
            self.halted = true;
        }
        if appended {
            let payload = payload_bytes(values);
            let mut data = header_bytes(index, &block_id, generation, timestamp_ns, values.len() as u32, &meta);
            data.extend_from_slice(&payload);
            let bhash = sha256(&data);
            let tag = crypto::block_tag(&self.key, &digest, &prev, &bhash);
            self.blocks.push(DataBlock {
                index,
                block_id,
                generation,
                timestamp_ns,
                metadata: meta,
                payload,
                prev_hash: prev,
                block_hash: bhash,
                hmac_tag: tag,
            });
            self.stored_head = None;
        }
        Ok(IngestOutcome { appended, assessment: a })
    }

    pub fn verify(&self, expected_policy_digest: Option<&[u8]>) -> ChainReport {
        let key = &self.key;
        let digest = self.policy.digest();
        let mut chain_faults: Vec<&'static str> = Vec::new();
        let genesis_ok = crypto::equal(&crypto::genesis_tag(key, &digest, &self.chain_id), &self.genesis_tag);
        if !genesis_ok {
            chain_faults.push("POLICY_LOCK");
        }
        let pin_ok = expected_policy_digest.map(|pin| crypto::equal(&digest, pin));
        if pin_ok == Some(false) {
            chain_faults.push("POLICY_PIN");
        }
        let policy_broken = !chain_faults.is_empty();
        let mut analyzer = Analyzer::new(self.policy.clone());
        let mut assessments = Vec::with_capacity(self.blocks.len());
        let mut first_halt = None;
        for (i, b) in self.blocks.iter().enumerate() {
            let mut seq: Vec<&'static str> = Vec::new();
            if b.index != i as u64 {
                seq.push("INDEX");
            }
            if i > 0 && b.generation < self.blocks[i - 1].generation {
                seq.push("GENERATION");
            }
            if i > 0 && b.timestamp_ns < self.blocks[i - 1].timestamp_ns {
                seq.push("TIMESTAMP");
            }
            let mut crypt: Vec<&'static str> = Vec::new();
            if policy_broken {
                crypt.push("POLICY");
            }
            let computed = b.compute_hash();
            if !crypto::equal(&computed, &b.block_hash) {
                crypt.push("HASH");
            }
            let expected_prev = if i == 0 { self.genesis_tag } else { self.blocks[i - 1].hmac_tag };
            if !crypto::equal(&b.prev_hash, &expected_prev) {
                crypt.push("LINK");
            }
            if !crypto::equal(&crypto::block_tag(key, &digest, &b.prev_hash, &computed), &b.hmac_tag) {
                crypt.push("HMAC");
            }
            let a = analyzer.assess(i as u64, &b.block_id, b.generation, &b.values(), seq, crypt);
            analyzer.commit(&a, true);
            if a.action == d::HALT && first_halt.is_none() {
                first_halt = Some(i as u64);
            }
            assessments.push(a);
        }
        let root = self.merkle_root();
        let mut head_faults: Vec<&'static str> = Vec::new();
        if let Some(h) = &self.stored_head {
            if h.count != self.blocks.len() as u64 {
                head_faults.push("HEAD_COUNT");
            }
            if !crypto::equal(&h.merkle_root, &root) {
                head_faults.push("HEAD_ROOT");
            }
            if !crypto::equal(&crypto::head_tag(key, &digest, &self.genesis_tag, h.count, &h.merkle_root), &h.tag) {
                head_faults.push("HEAD_TAG");
            }
        }
        chain_faults.extend(head_faults.iter().copied());
        let n = assessments.iter().any(|a| !a.numeric_faults.is_empty());
        let q = assessments.iter().any(|a| !a.sequence_faults.is_empty());
        let c = !chain_faults.is_empty() || assessments.iter().any(|a| !a.crypto_faults.is_empty());
        let s = assessments.iter().any(|a| a.l2_status == "fail");
        let t = assessments.iter().any(|a| a.trend);
        ChainReport {
            chain_id: self.chain_id.clone(),
            policy: self.policy.clone(),
            policy_digest: digest,
            genesis_ok,
            policy_pin_ok: pin_ok,
            head_present: self.stored_head.is_some(),
            head_faults,
            merkle_root: root,
            stored_root: self.stored_head.as_ref().map(|h| h.merkle_root),
            assessments,
            chain_faults,
            verdict: d::kagami_verdict(n, q, c, s, t),
            first_halt,
            analyzer,
        }
    }
}
