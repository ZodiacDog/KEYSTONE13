// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab
// KEYSTONE13 · contributor: Korg (AI assistant)
//! FLUX 2.1 frames: FLX2 and FLX3 with the SIGNED flag (byte-exact with FLUX 2.1 and with
//! python/keystone13/flux.py). Dictionary and session frames are rejected the way a FLUX decoder
//! without a dictionary or session rejects them.

use crate::crc32::crc32;
use crate::hmac::{constant_time_eq, hmac_sha256};

pub const MAX_DEPTH: usize = 64;
pub const MAX_PAYLOAD: u64 = 64 * 1024 * 1024;
const FLAG_DICTIONARY: u8 = 1;
const FLAG_SESSION: u8 = 2;
const FLAG_SIGNED: u8 = 4;
const TAG_SIZE: usize = 32;

pub const BAD_MAGIC: u8 = 1;
pub const UNSUPPORTED_VERSION: u8 = 2;
pub const TOO_LARGE: u8 = 3;
pub const TRUNCATED: u8 = 4;
pub const TRAILING_BYTES: u8 = 5;
pub const CRC_MISMATCH: u8 = 6;
pub const DEPTH_EXCEEDED: u8 = 7;
pub const MALFORMED: u8 = 8;
pub const DICTIONARY_MISMATCH: u8 = 16;
pub const AUTH_REQUIRED: u8 = 17;
pub const AUTH_FAILED: u8 = 18;
pub const SESSION_MISMATCH: u8 = 19;
pub const UNSUPPORTED_FEATURE: u8 = 20;

pub fn error_name(code: u8) -> &'static str {
    match code {
        BAD_MAGIC => "BAD_MAGIC",
        UNSUPPORTED_VERSION => "UNSUPPORTED_VERSION",
        TOO_LARGE => "TOO_LARGE",
        TRUNCATED => "TRUNCATED",
        TRAILING_BYTES => "TRAILING_BYTES",
        CRC_MISMATCH => "CRC_MISMATCH",
        DEPTH_EXCEEDED => "DEPTH_EXCEEDED",
        MALFORMED => "MALFORMED",
        DICTIONARY_MISMATCH => "DICTIONARY_MISMATCH",
        AUTH_REQUIRED => "AUTH_REQUIRED",
        AUTH_FAILED => "AUTH_FAILED",
        SESSION_MISMATCH => "SESSION_MISMATCH",
        UNSUPPORTED_FEATURE => "UNSUPPORTED_FEATURE",
        _ => "UNKNOWN",
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Bytes(Vec<u8>),
    List(Vec<Value>),
    /// Ordered keys, unique.
    Dict(Vec<(String, Value)>),
}

impl Value {
    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Dict(items) => items.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
}

fn put_varint(out: &mut Vec<u8>, mut n: u64) {
    while n >= 0x80 {
        out.push((n as u8 & 0x7F) | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
}

/// (value, next index, status 0 ok / 1 truncated / 2 too long / 3 non-canonical)
fn scan_varint(buf: &[u8], mut i: usize, end: usize) -> (u64, usize, u8) {
    let mut n: u64 = 0;
    let mut shift = 0u32;
    for count in 0..10 {
        if i >= end {
            return (0, i, 1);
        }
        let byte = buf[i];
        i += 1;
        if count == 9 && byte > 1 {
            return (0, i, 2);
        }
        n |= u64::from(byte & 0x7F) << shift;
        if byte < 0x80 {
            if byte == 0 && count > 0 {
                return (n, i, 3);
            }
            return (n, i, 0);
        }
        shift += 7;
    }
    (0, i, 2)
}

struct Encoder {
    out: Vec<u8>,
    table: Vec<String>,
}

impl Encoder {
    fn string(&mut self, s: &str) {
        if let Some(idx) = self.table.iter().position(|t| t == s) {
            self.out.push(9);
            put_varint(&mut self.out, idx as u64);
            return;
        }
        self.table.push(s.to_string());
        self.out.push(5);
        put_varint(&mut self.out, s.len() as u64);
        self.out.extend_from_slice(s.as_bytes());
    }

    fn value(&mut self, v: &Value, depth: usize) -> Result<(), u8> {
        match v {
            Value::Null => self.out.push(0),
            Value::Bool(false) => self.out.push(1),
            Value::Bool(true) => self.out.push(2),
            Value::Int(i) => {
                self.out.push(3);
                put_varint(&mut self.out, ((*i << 1) ^ (*i >> 63)) as u64);
            }
            Value::Float(f) => {
                self.out.push(4);
                self.out.extend_from_slice(&f.to_le_bytes());
            }
            Value::Str(s) => self.string(s),
            Value::Bytes(b) => {
                self.out.push(6);
                put_varint(&mut self.out, b.len() as u64);
                self.out.extend_from_slice(b);
            }
            Value::List(items) => {
                if depth >= MAX_DEPTH {
                    return Err(DEPTH_EXCEEDED);
                }
                self.out.push(7);
                put_varint(&mut self.out, items.len() as u64);
                for item in items {
                    self.value(item, depth + 1)?;
                }
            }
            Value::Dict(items) => {
                if depth >= MAX_DEPTH {
                    return Err(DEPTH_EXCEEDED);
                }
                self.out.push(8);
                put_varint(&mut self.out, items.len() as u64);
                for (k, item) in items {
                    self.string(k);
                    self.value(item, depth + 1)?;
                }
            }
        }
        Ok(())
    }
}

pub fn encode_payload(v: &Value) -> Result<Vec<u8>, u8> {
    let mut enc = Encoder { out: Vec::new(), table: Vec::new() };
    enc.value(v, 0)?;
    Ok(enc.out)
}

/// One value -> FLX2 frame, or FLX3 (flags = SIGNED) with an HMAC-SHA256 tag when key is set.
pub fn encode(v: &Value, message_type: u8, key: Option<&[u8]>) -> Result<Vec<u8>, u8> {
    let payload = encode_payload(v)?;
    if payload.len() as u64 > MAX_PAYLOAD {
        return Err(TOO_LARGE);
    }
    let mut out = Vec::with_capacity(payload.len() + 48);
    match key {
        None => {
            out.extend_from_slice(b"FLX2");
            out.push(message_type);
        }
        Some(k) => {
            if k.is_empty() {
                return Err(AUTH_FAILED);
            }
            out.extend_from_slice(b"FLX3");
            out.push(message_type);
            out.push(FLAG_SIGNED);
        }
    }
    put_varint(&mut out, payload.len() as u64);
    out.extend_from_slice(&payload);
    let crc = crc32(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    if let Some(k) = key {
        let tag = hmac_sha256(k, &out);
        out.extend_from_slice(&tag);
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
pub fn frame_verdict(magic: u8, length: u8, oversize: bool, crc_ok: bool, payload: u8, auth: u8, context: u8) -> u8 {
    if magic == 1 {
        BAD_MAGIC
    } else if magic == 2 {
        UNSUPPORTED_VERSION
    } else if magic >= 3 {
        UNSUPPORTED_FEATURE
    } else if oversize {
        TOO_LARGE
    } else if length == 1 {
        TRUNCATED
    } else if length >= 2 {
        TRAILING_BYTES
    } else if auth == 1 {
        AUTH_REQUIRED
    } else if auth >= 2 {
        AUTH_FAILED
    } else if !crc_ok {
        CRC_MISMATCH
    } else if context == 1 {
        DICTIONARY_MISMATCH
    } else if context >= 2 {
        SESSION_MISMATCH
    } else if payload == 1 {
        DEPTH_EXCEEDED
    } else if payload >= 2 {
        MALFORMED
    } else {
        0
    }
}

struct Reader<'a> {
    buf: &'a [u8],
    i: usize,
    end: usize,
    table: Vec<String>,
}

impl Reader<'_> {
    fn varint(&mut self) -> Result<u64, u8> {
        let (n, next, status) = scan_varint(self.buf, self.i, self.end);
        self.i = next;
        if status != 0 {
            return Err(MALFORMED);
        }
        Ok(n)
    }

    fn take(&mut self, n: u64) -> Result<&[u8], u8> {
        if n > (self.end - self.i) as u64 {
            return Err(MALFORMED);
        }
        let start = self.i;
        self.i += n as usize;
        Ok(&self.buf[start..self.i])
    }

    fn new_string(&mut self) -> Result<String, u8> {
        let n = self.varint()?;
        let raw = self.take(n)?.to_vec();
        let s = String::from_utf8(raw).map_err(|_| MALFORMED)?;
        self.table.push(s.clone());
        Ok(s)
    }

    fn reference(&mut self) -> Result<String, u8> {
        let idx = self.varint()?;
        self.table.get(idx as usize).cloned().ok_or(MALFORMED)
    }

    fn value(&mut self, depth: usize) -> Result<Value, u8> {
        if self.i >= self.end {
            return Err(MALFORMED);
        }
        let tag = self.buf[self.i];
        self.i += 1;
        Ok(match tag {
            0 => Value::Null,
            1 => Value::Bool(false),
            2 => Value::Bool(true),
            3 => {
                let z = self.varint()?;
                Value::Int(((z >> 1) as i64) ^ -((z & 1) as i64))
            }
            4 => {
                let b = self.take(8)?;
                Value::Float(f64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
            }
            5 => Value::Str(self.new_string()?),
            6 => {
                let n = self.varint()?;
                Value::Bytes(self.take(n)?.to_vec())
            }
            7 => {
                if depth >= MAX_DEPTH {
                    return Err(DEPTH_EXCEEDED);
                }
                let n = self.varint()?;
                if n > (self.end - self.i) as u64 {
                    return Err(MALFORMED);
                }
                let mut items = Vec::with_capacity(n as usize);
                for _ in 0..n {
                    items.push(self.value(depth + 1)?);
                }
                Value::List(items)
            }
            8 => {
                if depth >= MAX_DEPTH {
                    return Err(DEPTH_EXCEEDED);
                }
                let n = self.varint()?;
                if n > ((self.end - self.i) / 2) as u64 {
                    return Err(MALFORMED);
                }
                let mut items: Vec<(String, Value)> = Vec::with_capacity(n as usize);
                for _ in 0..n {
                    if self.i >= self.end {
                        return Err(MALFORMED);
                    }
                    let t = self.buf[self.i];
                    self.i += 1;
                    let key = match t {
                        5 => self.new_string()?,
                        9 => self.reference()?,
                        _ => return Err(MALFORMED),
                    };
                    if items.iter().any(|(k, _)| *k == key) {
                        return Err(MALFORMED);
                    }
                    let v = self.value(depth + 1)?;
                    items.push((key, v));
                }
                Value::Dict(items)
            }
            9 => Value::Str(self.reference()?),
            _ => return Err(MALFORMED),
        })
    }
}

/// Frame -> (message_type, value). With a key, unsigned frames are AUTH_REQUIRED unless require_auth is Some(false).
pub fn decode(buf: &[u8], key: Option<&[u8]>, require_auth: Option<bool>) -> Result<(u8, Value), u8> {
    let need_auth = require_auth.unwrap_or(key.is_some());
    let (mut magic, mut length, mut oversize, mut payload_state) = (0u8, 0u8, false, 0u8);
    let (mut version, mut message_type, mut flags, mut start, mut end) = (0u8, 0u8, 0u8, 0usize, 0usize);
    let mut complete = false;
    let mut canon = false;
    let head = &buf[..buf.len().min(4)];
    if head == b"FLX2" {
        version = 2;
    } else if head == b"FLX3" {
        version = 3;
    } else if head == b"FLX1" {
        version = 1;
    } else if head.len() < 4 && (b"FLX2".starts_with(head) || b"FLX1".starts_with(head)) {
        length = 1;
    } else if head.len() >= 3 && &head[..3] == b"FLX" {
        magic = 2;
    } else {
        magic = 1;
    }
    let n = buf.len();
    'scan: {
        if version == 0 || magic != 0 || length != 0 {
            break 'scan;
        }
        if n < 5 {
            length = 1;
            break 'scan;
        }
        message_type = buf[4];
        let mut i = 5;
        if version == 3 {
            if n < 6 {
                length = 1;
                break 'scan;
            }
            flags = buf[5];
            i = 6;
            if flags & !7 != 0 {
                magic = 3;
                break 'scan;
            }
            if flags == 0 {
                canon = true;
            }
            if flags & FLAG_DICTIONARY != 0 {
                if n < i + 4 {
                    length = 1;
                    break 'scan;
                }
                i += 4;
            }
            if flags & FLAG_SESSION != 0 {
                if n < i + 4 {
                    length = 1;
                    break 'scan;
                }
                let (_, next, status) = scan_varint(buf, i + 4, n);
                i = next;
                match status {
                    1 => {
                        length = 1;
                        break 'scan;
                    }
                    2 => {
                        payload_state = 2;
                        break 'scan;
                    }
                    3 => canon = true,
                    _ => {}
                }
            }
        }
        let (len, s, status) = scan_varint(buf, i, n);
        if status == 1 {
            length = 1;
            break 'scan;
        }
        if status == 2 || len > MAX_PAYLOAD {
            oversize = true;
            break 'scan;
        }
        if status == 3 || len == 0 {
            canon = true;
        }
        let e = s + len as usize;
        let total = e + 4 + if flags & FLAG_SIGNED != 0 { TAG_SIZE } else { 0 };
        match n.cmp(&total) {
            std::cmp::Ordering::Less => length = 1,
            std::cmp::Ordering::Greater => length = 2,
            std::cmp::Ordering::Equal => {
                start = s;
                end = e;
                complete = true;
            }
        }
    }
    let (mut crc_ok, mut auth, mut context) = (true, 0u8, 0u8);
    if complete {
        if flags & FLAG_SIGNED != 0 {
            match key {
                Some(k) if !k.is_empty() && constant_time_eq(&hmac_sha256(k, &buf[..end + 4]), &buf[end + 4..]) => {}
                _ => auth = 2,
            }
        } else if need_auth {
            auth = 1;
        }
        let covered = if version >= 2 { &buf[..end] } else { &buf[start..end] };
        let stored = u32::from_le_bytes([buf[end], buf[end + 1], buf[end + 2], buf[end + 3]]);
        crc_ok = crc32(covered) == stored;
        if flags & FLAG_DICTIONARY != 0 {
            context = 1;
        } else if flags & FLAG_SESSION != 0 {
            context = 2;
        }
        if canon {
            payload_state = 2;
        }
    }
    let verdict = frame_verdict(magic, length, oversize, crc_ok, payload_state, auth, context);
    if verdict != 0 {
        return Err(verdict);
    }
    let mut r = Reader { buf, i: start, end, table: Vec::new() };
    let v = r.value(0)?;
    if r.i != r.end {
        return Err(MALFORMED);
    }
    Ok((message_type, v))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worked_examples() {
        let v = Value::Dict(vec![("ok".into(), Value::Bool(true))]);
        let frame = encode(&v, 1, None).unwrap();
        assert_eq!(crate::hex::encode(&frame), "464c58320107080105026f6b02df046625");
        assert_eq!(decode(&frame, None, None).unwrap(), (1, v.clone()));
        assert_eq!(crate::hex::encode(&encode(&Value::Int(-2), 0, None).unwrap()), "464c58320002030365bce783");
        let signed = encode(&v, 0, Some(b"k")).unwrap();
        assert_eq!(decode(&signed, Some(b"k"), None).unwrap().1, v);
        assert_eq!(decode(&signed, Some(b"x"), None), Err(AUTH_FAILED));
        assert_eq!(decode(&signed, None, None), Err(AUTH_FAILED));
        assert_eq!(decode(&frame, Some(b"k"), None), Err(AUTH_REQUIRED));
        let mut bad = frame.clone();
        bad[8] ^= 1;
        assert_eq!(decode(&bad, None, None), Err(CRC_MISMATCH));
        assert_eq!(decode(b"", None, None), Err(TRUNCATED));
        assert_eq!(decode(b"NOPE", None, None), Err(BAD_MAGIC));
        assert_eq!(decode(b"FLX9", None, None), Err(UNSUPPORTED_VERSION));
    }
}
