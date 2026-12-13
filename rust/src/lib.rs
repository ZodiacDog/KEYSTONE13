// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab
// KEYSTONE13 · contributor: Korg (AI assistant)
//! KEYSTONE13: three-layer data verification with KAGAMI editorial verdicts.
//!
//! - Layer 1: structural and numeric integrity (NaN/Inf, bounds, dimension, ordering)
//! - Layer 2: robust statistics (median/MAD z-scores, outlier spikes, variance collapse,
//!   multi-generation decay)
//! - Layer 3: HMAC-SHA256 chain, RFC 6962 Merkle root, signed head, locked policy
//!
//! Created by Michael L. McKnight (ML) / ML Innovations Research Lab; Korg (AI assistant),
//! contributor. Zero crate dependencies; `unsafe` appears only in the C ABI (`ffi`).

#![deny(unsafe_op_in_unsafe_fn)]

pub mod block;
pub mod bundle;
pub mod chain;
pub mod codec;
pub mod crc32;
pub mod crypto;
pub mod decisions;
pub mod demo;
pub mod engine;
pub mod ffi;
pub mod flux;
pub mod hex;
pub mod hmac;
pub mod json;
pub mod policy;
pub mod report;
pub mod stats;
pub mod vectors;

pub use chain::{ChainReport, KeystoneChain};
pub use policy::VerificationPolicy;
