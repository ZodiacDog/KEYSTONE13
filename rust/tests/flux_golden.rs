// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab
// KEYSTONE13 · contributor: Korg (AI assistant)
//! FLUX 2.1 conformance against the golden vectors published with FLUX (tests/vectors/flux_golden.json).

use keystone13::flux::{self, Value};
use keystone13::hex;
use keystone13::json::{self, Json};

const UNSUPPORTED: [&str; 5] = ["dictionary", "session", "max_payload", "max_depth", "strict_types"];

fn untag(j: &Json) -> Value {
    match j {
        Json::Null => Value::Null,
        Json::Bool(b) => Value::Bool(*b),
        Json::Int(i) => Value::Int(i64::try_from(*i).expect("int in range")),
        Json::Num(f) => Value::Float(*f),
        Json::Str(s) => Value::Str(s.clone()),
        Json::Arr(a) => Value::List(a.iter().map(untag).collect()),
        Json::Obj(o) => match (o.len(), o.first()) {
            (1, Some((k, Json::Str(h)))) if k == "f64" => {
                let b = hex::decode(h).unwrap();
                Value::Float(f64::from_be_bytes(b.try_into().unwrap()))
            }
            (1, Some((k, Json::Str(h)))) if k == "bytes" => Value::Bytes(hex::decode(h).unwrap()),
            (1, Some((k, Json::Arr(pairs)))) if k == "dict" => Value::Dict(
                pairs
                    .iter()
                    .map(|p| match p {
                        Json::Arr(kv) => match &kv[0] {
                            Json::Str(k) => (k.clone(), untag(&kv[1])),
                            _ => panic!("dict key"),
                        },
                        _ => panic!("dict pair"),
                    })
                    .collect(),
            ),
            _ => panic!("unknown tagged form"),
        },
    }
}

fn same(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Float(x), Value::Float(y)) => x.to_bits() == y.to_bits(),
        (Value::List(x), Value::List(y)) => x.len() == y.len() && x.iter().zip(y).all(|(p, q)| same(p, q)),
        (Value::Dict(x), Value::Dict(y)) => x.len() == y.len() && x.iter().zip(y).all(|(p, q)| p.0 == q.0 && same(&p.1, &q.1)),
        _ => a == b,
    }
}

fn golden() -> Json {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/vectors/flux_golden.json");
    json::parse(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn cases<'a>(g: &'a Json, name: &str) -> &'a Vec<Json> {
    match g.get(name) {
        Some(Json::Arr(a)) => a,
        _ => panic!("missing {name}"),
    }
}

fn s<'a>(c: &'a Json, k: &str) -> &'a str {
    match c.get(k) {
        Some(Json::Str(v)) => v,
        _ => panic!("missing {k}"),
    }
}

fn supported(c: &Json) -> bool {
    match c.get("options") {
        Some(Json::Obj(o)) => !o.iter().any(|(k, _)| UNSUPPORTED.contains(&k.as_str())),
        _ => true,
    }
}

#[test]
fn valid_frames_encode_and_decode() {
    let g = golden();
    let mut n = 0;
    for c in cases(&g, "valid") {
        let v = untag(c.get("value").unwrap());
        let mt = c.get("message_type").unwrap().as_u64().unwrap() as u8;
        assert_eq!(hex::encode(&flux::encode(&v, mt, None).unwrap()), s(c, "hex"), "{}", s(c, "name"));
        let (got_mt, got) = flux::decode(&hex::decode(s(c, "hex")).unwrap(), None, None).unwrap();
        assert!(got_mt == mt && same(&got, &v), "{}", s(c, "name"));
        n += 1;
    }
    for c in cases(&g, "decode_valid").iter().filter(|c| supported(c)) {
        let (_, got) = flux::decode(&hex::decode(s(c, "hex")).unwrap(), None, None).unwrap();
        assert!(same(&got, &untag(c.get("value").unwrap())), "{}", s(c, "name"));
        n += 1;
    }
    assert!(n >= 25);
}

#[test]
fn invalid_frames_fail_with_the_same_code() {
    let g = golden();
    let mut n = 0;
    for c in cases(&g, "invalid").iter().filter(|c| supported(c)) {
        let opts = c.get("options").unwrap();
        let key = match opts.get("key_hex") {
            Some(Json::Str(h)) => Some(hex::decode(h).unwrap()),
            _ => None,
        };
        let require = match opts.get("require_auth") {
            Some(Json::Bool(b)) => Some(*b),
            _ => None,
        };
        let err = flux::decode(&hex::decode(s(c, "hex")).unwrap(), key.as_deref(), require).unwrap_err();
        assert_eq!(flux::error_name(err), s(c, "error_name"), "{}", s(c, "name"));
        n += 1;
    }
    assert!(n >= 40);
}

#[test]
fn signed_frames_match() {
    let g = golden();
    let mut n = 0;
    for c in cases(&g, "extended") {
        if !matches!(c.get("dictionary"), Some(Json::Null)) {
            continue;
        }
        let key = hex::decode(s(c, "key_hex")).unwrap();
        let v = untag(c.get("value").unwrap());
        let mt = c.get("message_type").unwrap().as_u64().unwrap() as u8;
        assert_eq!(hex::encode(&flux::encode(&v, mt, Some(&key)).unwrap()), s(c, "hex"));
        let (_, got) = flux::decode(&hex::decode(s(c, "hex")).unwrap(), Some(&key), None).unwrap();
        assert!(same(&got, &v));
        n += 1;
    }
    assert_eq!(n, 3);
}
