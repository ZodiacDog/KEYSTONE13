// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab
// KEYSTONE13 · contributor: Korg (AI assistant)
//! Chains and audit reports as FLUX 2.1 frames (same values as python/keystone13/bundle.py).

use crate::block::{canonical_metadata, check_fields, DataBlock, I64_MAX};
use crate::chain::{Head, KeystoneChain};
use crate::codec;
use crate::flux::{self, Value};
use crate::json::Json;
use crate::policy::VerificationPolicy;

pub const CHAIN_FORMAT: &str = "keystone13/chain/1";
pub const AUDIT_FORMAT: &str = "keystone13/audit/1";
pub const CODEC_RAW: &str = "raw";
pub const CODEC_SRLE: &str = "k13-srle1";

fn st(v: &str) -> Value {
    Value::Str(v.to_string())
}

pub fn chain_value(chain: &KeystoneChain, codec_name: &str) -> Result<Value, String> {
    if codec_name != CODEC_RAW && codec_name != CODEC_SRLE {
        return Err(format!("unknown codec {codec_name:?}"));
    }
    let head = chain.head();
    let mut blocks = Vec::with_capacity(chain.blocks.len());
    for b in &chain.blocks {
        if b.index > I64_MAX {
            return Err("block index does not fit a FLUX int".into());
        }
        let data = if codec_name == CODEC_RAW { b.payload.clone() } else { codec::srle_encode(&b.payload).ok_or("bad payload")? };
        blocks.push(Value::Dict(vec![
            ("index".into(), Value::Int(b.index as i64)),
            ("id".into(), st(&b.block_id)),
            ("gen".into(), Value::Int(i64::from(b.generation))),
            ("ts".into(), Value::Int(b.timestamp_ns as i64)),
            ("meta".into(), Value::Dict(b.metadata.iter().map(|(k, v)| (k.clone(), st(v))).collect())),
            ("dim".into(), Value::Int(i64::from(b.dim()))),
            ("data".into(), Value::Bytes(data)),
            ("prev".into(), Value::Bytes(b.prev_hash.to_vec())),
            ("hash".into(), Value::Bytes(b.block_hash.to_vec())),
            ("tag".into(), Value::Bytes(b.hmac_tag.to_vec())),
        ]));
    }
    Ok(Value::Dict(vec![
        ("format".into(), st(CHAIN_FORMAT)),
        ("chain_id".into(), st(&chain.chain_id)),
        ("policy".into(), Value::Bytes(chain.policy.canonical_bytes())),
        ("genesis".into(), Value::Bytes(chain.genesis_tag.to_vec())),
        ("codec".into(), st(codec_name)),
        ("blocks".into(), Value::List(blocks)),
        (
            "head".into(),
            Value::Dict(vec![
                ("count".into(), Value::Int(head.count as i64)),
                ("root".into(), Value::Bytes(head.merkle_root.to_vec())),
                ("tag".into(), Value::Bytes(head.tag.to_vec())),
            ]),
        ),
    ]))
}

pub fn dump_chain(chain: &KeystoneChain, codec_name: &str, flux_key: Option<&[u8]>) -> Result<Vec<u8>, String> {
    let v = chain_value(chain, codec_name)?;
    flux::encode(&v, 0, flux_key).map_err(|e| format!("FLUX encode failed: {}", flux::error_name(e)))
}

fn field<'a>(v: &'a Value, name: &str) -> Result<&'a Value, String> {
    v.get(name).ok_or_else(|| format!("missing field {name:?}"))
}

fn as_str<'a>(v: &'a Value, name: &str) -> Result<&'a str, String> {
    match field(v, name)? {
        Value::Str(s) => Ok(s),
        _ => Err(format!("field {name:?} has the wrong type")),
    }
}

fn as_int(v: &Value, name: &str) -> Result<i64, String> {
    match field(v, name)? {
        Value::Int(i) => Ok(*i),
        _ => Err(format!("field {name:?} has the wrong type")),
    }
}

fn as_bytes<'a>(v: &'a Value, name: &str) -> Result<&'a [u8], String> {
    match field(v, name)? {
        Value::Bytes(b) => Ok(b),
        _ => Err(format!("field {name:?} has the wrong type")),
    }
}

fn hash32(v: &Value, name: &str) -> Result<[u8; 32], String> {
    let b = as_bytes(v, name)?;
    b.try_into().map_err(|_| format!("field {name:?} must be 32 bytes"))
}

pub fn chain_from_value(v: &Value, key: [u8; 32]) -> Result<KeystoneChain, String> {
    if as_str(v, "format")? != CHAIN_FORMAT {
        return Err("not a keystone13/chain/1 bundle".into());
    }
    let policy = VerificationPolicy::from_canonical(as_bytes(v, "policy")?).map_err(|e| format!("policy: {e}"))?;
    let chain_id = as_str(v, "chain_id")?.to_string();
    let codec_name = as_str(v, "codec")?;
    if codec_name != CODEC_RAW && codec_name != CODEC_SRLE {
        return Err(format!("unknown codec {codec_name:?}"));
    }
    let items = match field(v, "blocks")? {
        Value::List(items) => items,
        _ => return Err("field \"blocks\" has the wrong type".into()),
    };
    let mut blocks = Vec::with_capacity(items.len());
    for item in items {
        let dim = as_int(item, "dim")?;
        if !(0..=1 << 24).contains(&dim) {
            return Err("dim out of range".into());
        }
        let meta = match field(item, "meta")? {
            Value::Dict(m) => m
                .iter()
                .map(|(k, val)| match val {
                    Value::Str(s) => Ok((k.clone(), s.clone())),
                    _ => Err("metadata keys and values must be strings".to_string()),
                })
                .collect::<Result<Vec<_>, _>>()?,
            _ => return Err("field \"meta\" has the wrong type".into()),
        };
        let meta = canonical_metadata(meta).map_err(|e| format!("block: {e}"))?;
        let index = as_int(item, "index")?;
        let generation = as_int(item, "gen")?;
        let ts = as_int(item, "ts")?;
        let block_id = as_str(item, "id")?.to_string();
        if index < 0 || ts < 0 || !(0..=i64::from(u32::MAX)).contains(&generation) {
            return Err("block: index, gen or ts out of range".into());
        }
        check_fields(index as u64, &block_id, ts as u64).map_err(|e| format!("block: {e}"))?;
        let data = as_bytes(item, "data")?;
        let len = dim as usize * 8;
        let payload = if codec_name == CODEC_RAW {
            if data.len() != len {
                return Err(format!("block: raw payload is {} bytes, expected {len}", data.len()));
            }
            data.to_vec()
        } else {
            codec::srle_decode(data, len).ok_or("block: k13-srle1 data is malformed")?
        };
        blocks.push(DataBlock {
            index: index as u64,
            block_id,
            generation: generation as u32,
            timestamp_ns: ts as u64,
            metadata: meta,
            payload,
            prev_hash: hash32(item, "prev")?,
            block_hash: hash32(item, "hash")?,
            hmac_tag: hash32(item, "tag")?,
        });
    }
    let head_v = field(v, "head")?;
    let count = as_int(head_v, "count")?;
    if count < 0 {
        return Err("head count is negative".into());
    }
    let head = Head { count: count as u64, merkle_root: hash32(head_v, "root")?, tag: hash32(head_v, "tag")? };
    Ok(KeystoneChain::from_parts(policy, key, chain_id, hash32(v, "genesis")?, blocks, Some(head)))
}

pub fn load_chain(data: &[u8], key: [u8; 32], flux_key: Option<&[u8]>) -> Result<KeystoneChain, String> {
    let (_, v) = flux::decode(data, flux_key, None).map_err(|e| format!("FLUX: {}", flux::error_name(e)))?;
    chain_from_value(&v, key)
}

/// JSON -> FLUX value (ints stay ints, other numbers become floats).
pub fn json_to_value(j: &Json) -> Value {
    match j {
        Json::Null => Value::Null,
        Json::Bool(b) => Value::Bool(*b),
        Json::Int(i) => i64::try_from(*i).map_or(Value::Float(*i as f64), Value::Int),
        Json::Num(f) => Value::Float(*f),
        Json::Str(s) => Value::Str(s.clone()),
        Json::Arr(a) => Value::List(a.iter().map(json_to_value).collect()),
        Json::Obj(o) => Value::Dict(o.iter().map(|(k, v)| (k.clone(), json_to_value(v))).collect()),
    }
}

pub fn dump_report(report: &Json, flux_key: Option<&[u8]>) -> Result<Vec<u8>, String> {
    let v = Value::Dict(vec![("format".into(), st(AUDIT_FORMAT)), ("report".into(), json_to_value(report))]);
    flux::encode(&v, 0, flux_key).map_err(|e| format!("FLUX encode failed: {}", flux::error_name(e)))
}
