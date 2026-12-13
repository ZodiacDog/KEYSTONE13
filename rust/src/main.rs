// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab
// KEYSTONE13 · contributor: Korg (AI assistant)
//! keystone13-rs: the standalone Rust command-line tool.

use std::collections::HashMap;
use std::fs;
use std::process::ExitCode;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use keystone13::block::payload_values;
use keystone13::bundle::{self, CODEC_RAW, CODEC_SRLE};
use keystone13::chain::KeystoneChain;
use keystone13::decisions as d;
use keystone13::demo::{build_scenario, demo_key};
use keystone13::json::{self, Json};
use keystone13::policy::VerificationPolicy;
use keystone13::report;
use keystone13::stats::summarize;
use keystone13::vectors::SplitMix64;
use keystone13::{codec, crypto, flux, hex, hmac};

const USAGE: &str = "keystone13-rs (KEYSTONE13 Rust CLI)

usage:
  keystone13-rs init --chain F --key-file K --dim N [--chain-id ID] [--new-key]
  keystone13-rs ingest --chain F --key-file K --input FILE(.jsonl|.json|.f64) [--dim N] [--generation G]
  keystone13-rs verify --chain F --key-file K [--json] [--expect-policy HEX]
  keystone13-rs audit --chain F --key-file K [--format json|md|text] [-o OUT] [--expect-policy HEX]
  keystone13-rs pack-flux --chain F --key-file K -o OUT [--codec raw|k13-srle1] [--flux-key-file FK]
  keystone13-rs unpack-flux --input F --key-file K -o OUT [--flux-key-file FK]
  keystone13-rs demo --scenario clean|mixed|collapse --chain OUT [--dim 64] [--seed 13] [--codec raw|k13-srle1]
  keystone13-rs policy-table            (reads optional {\"l2_gate\": [[...6 ints]...]} JSON on stdin)
  keystone13-rs summarize --input FILE.f64 --dim N [--min A --max B --mad-floor F]
  keystone13-rs benchmark [--blocks N] [--dim D] [--repeat R] [--json]
  keystone13-rs selftest

verify/audit exit with the chain verdict code (0 VERIFIED ... 5 CRITICAL_MULTI_LAYER).
Created by Michael L. McKnight (ML) / ML Innovations Research Lab; Korg (AI assistant), contributor.";

struct Args {
    flags: HashMap<String, String>,
    switches: Vec<String>,
}

impl Args {
    fn parse(raw: &[String]) -> Result<Self, String> {
        let mut flags = HashMap::new();
        let mut switches = Vec::new();
        let mut i = 0;
        while i < raw.len() {
            let a = &raw[i];
            let name = match a.as_str() {
                "-o" => "--output".to_string(),
                other => other.to_string(),
            };
            if !name.starts_with("--") {
                return Err(format!("unexpected argument {a:?}"));
            }
            let takes_value = !matches!(name.as_str(), "--json" | "--new-key");
            if takes_value {
                let v = raw.get(i + 1).ok_or_else(|| format!("{name} needs a value"))?;
                flags.insert(name[2..].to_string(), v.clone());
                i += 2;
            } else {
                switches.push(name[2..].to_string());
                i += 1;
            }
        }
        Ok(Args { flags, switches })
    }

    fn get(&self, k: &str) -> Option<&str> {
        self.flags.get(k).map(String::as_str)
    }

    fn req(&self, k: &str) -> Result<&str, String> {
        self.get(k).ok_or_else(|| format!("--{k} is required"))
    }

    fn num<T: std::str::FromStr>(&self, k: &str, default: T) -> Result<T, String> {
        match self.get(k) {
            None => Ok(default),
            Some(v) => v.parse().map_err(|_| format!("--{k}: bad number {v:?}")),
        }
    }

    fn has(&self, k: &str) -> bool {
        self.switches.iter().any(|s| s == k)
    }
}

fn parse_key(data: &[u8]) -> Result<[u8; 32], String> {
    if data.len() == 32 {
        let mut k = [0u8; 32];
        k.copy_from_slice(data);
        return Ok(k);
    }
    let text = String::from_utf8_lossy(data);
    let bytes = hex::decode(text.trim()).filter(|b| b.len() == 32).ok_or("a key file must hold 32 raw bytes or 64 hex characters")?;
    let mut k = [0u8; 32];
    k.copy_from_slice(&bytes);
    Ok(k)
}

fn read_key(path: &str) -> Result<[u8; 32], String> {
    parse_key(&fs::read(path).map_err(|e| format!("{path}: {e}"))?)
}

fn flux_key(args: &Args) -> Result<Option<[u8; 32]>, String> {
    args.get("flux-key-file").map(read_key).transpose()
}

fn load(path: &str, key: [u8; 32], fk: Option<&[u8]>) -> Result<KeystoneChain, String> {
    let data = fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    bundle::load_chain(&data, key, fk)
}

fn save(path: &str, chain: &KeystoneChain, codec_name: &str, fk: Option<&[u8]>) -> Result<usize, String> {
    let data = bundle::dump_chain(chain, codec_name, fk)?;
    let tmp = format!("{path}.tmp");
    fs::write(&tmp, &data).map_err(|e| format!("{tmp}: {e}"))?;
    fs::rename(&tmp, path).map_err(|e| format!("{path}: {e}"))?;
    Ok(data.len())
}

fn now_ns() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos() as u64)
}

fn cmd_init(a: &Args) -> Result<u8, String> {
    let key_path = a.req("key-file")?;
    let key = if a.has("new-key") {
        if fs::metadata(key_path).is_ok() {
            return Err(format!("{key_path} exists; refusing to overwrite a key"));
        }
        let mut buf = [0u8; 32];
        use std::io::Read;
        fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut buf)).map_err(|e| format!("/dev/urandom: {e}"))?;
        fs::write(key_path, hex::encode(&buf) + "\n").map_err(|e| format!("{key_path}: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(key_path, fs::Permissions::from_mode(0o600));
        }
        println!("wrote new 32-byte key to {key_path} (mode 0600): keep it secret, keep a backup");
        buf
    } else {
        read_key(key_path)?
    };
    let dim: u32 = a.num("dim", 0)?;
    let policy = VerificationPolicy::new(dim)?;
    let chain = KeystoneChain::create(policy, key, a.get("chain-id").unwrap_or("keystone13"))?;
    save(a.req("chain")?, &chain, CODEC_RAW, None)?;
    println!("initialized {}: dim={dim} policy digest {}", a.req("chain")?, hex::encode(&chain.policy.digest()));
    Ok(0)
}

struct Row {
    vector: Vec<f64>,
    generation: Option<u32>,
    metadata: Vec<(String, String)>,
    id: Option<String>,
    timestamp: Option<u64>,
}

fn row_from_json(j: &Json) -> Result<Row, String> {
    let vec_of = |v: &Json| -> Result<Vec<f64>, String> {
        match v {
            Json::Arr(items) => items.iter().map(|x| x.as_f64().ok_or_else(|| "vector entries must be numbers".to_string())).collect(),
            _ => Err("vector must be an array".into()),
        }
    };
    match j {
        Json::Arr(_) => Ok(Row { vector: vec_of(j)?, generation: None, metadata: Vec::new(), id: None, timestamp: None }),
        Json::Obj(_) => {
            let vector = vec_of(j.get("vector").ok_or("row object needs a \"vector\"")?)?;
            let generation = match j.get("generation") {
                None | Some(Json::Null) => None,
                Some(g) => Some(g.as_u64().and_then(|v| u32::try_from(v).ok()).ok_or("generation must be a u32")?),
            };
            let metadata = match j.get("metadata") {
                None | Some(Json::Null) => Vec::new(),
                Some(Json::Obj(m)) => m
                    .iter()
                    .map(|(k, v)| match v {
                        Json::Str(s) => Ok((k.clone(), s.clone())),
                        _ => Err("metadata values must be strings".to_string()),
                    })
                    .collect::<Result<_, _>>()?,
                Some(_) => return Err("metadata must be an object".into()),
            };
            let id = match j.get("id") {
                Some(Json::Str(s)) => Some(s.clone()),
                None | Some(Json::Null) => None,
                Some(_) => return Err("id must be a string".into()),
            };
            let timestamp = match j.get("timestamp_ns") {
                None | Some(Json::Null) => None,
                Some(t) => Some(t.as_u64().ok_or("timestamp_ns must be a non-negative integer")?),
            };
            Ok(Row { vector, generation, metadata, id, timestamp })
        }
        _ => Err("each row must be an array or an object".into()),
    }
}

fn read_rows(path: &str, dim: u32) -> Result<Vec<Row>, String> {
    if path.ends_with(".f64") {
        let raw = fs::read(path).map_err(|e| format!("{path}: {e}"))?;
        let d = dim as usize * 8;
        if d == 0 || raw.len() % d != 0 {
            return Err(format!("{path} is not a whole number of {dim}-value float64 vectors"));
        }
        return Ok(raw
            .chunks(d)
            .map(|c| Row { vector: payload_values(c), generation: None, metadata: Vec::new(), id: None, timestamp: None })
            .collect());
    }
    let text = fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let trimmed = text.trim();
    if trimmed.starts_with('[') && !trimmed.contains("\n[") {
        if let Ok(Json::Arr(items)) = json::parse(trimmed) {
            if items.first().is_some_and(|x| matches!(x, Json::Arr(_) | Json::Obj(_))) {
                return items.iter().map(row_from_json).collect();
            }
            return Ok(vec![row_from_json(&Json::Arr(items))?]);
        }
    }
    text.lines().filter(|l| !l.trim().is_empty()).map(|l| json::parse(l).and_then(|j| row_from_json(&j))).collect()
}

fn cmd_ingest(a: &Args) -> Result<u8, String> {
    let key = read_key(a.req("key-file")?)?;
    let path = a.req("chain")?;
    let mut chain = load(path, key, None)?;
    let dim = a.num("dim", chain.policy.dim)?;
    let rows = read_rows(a.req("input")?, dim)?;
    let gen_default: Option<u32> = a.get("generation").map(|g| g.parse().map_err(|_| "bad --generation")).transpose()?;
    let total = rows.len();
    let mut appended = 0;
    for row in rows {
        let ts = row.timestamp.unwrap_or_else(|| now_ns().max(chain.blocks.last().map_or(0, |b| b.timestamp_ns)));
        let out = chain.ingest(&row.vector, row.generation.or(gen_default), row.metadata, row.id, ts)?;
        let x = &out.assessment;
        appended += usize::from(out.appended);
        println!("{:>6} {:<21} {:<14} {}", x.position, d::VERDICT_NAMES[x.verdict as usize], d::ACTION_NAMES[x.action as usize], x.explanation);
        if chain.halted {
            eprintln!("ingestion HALTED by the quarantine router; review the verdicts above");
            break;
        }
    }
    save(path, &chain, CODEC_RAW, None)?;
    println!("appended {appended} of {total} vectors; chain now has {} blocks", chain.blocks.len());
    Ok(if chain.halted { 2 } else { 0 })
}

fn verify_report(a: &Args) -> Result<keystone13::ChainReport, String> {
    let key = read_key(a.req("key-file")?)?;
    let fk = flux_key(a)?;
    let chain = load(a.req("chain")?, key, fk.as_ref().map(|k| &k[..]))?;
    let pin = a.get("expect-policy").map(|h| hex::decode(h).ok_or("bad --expect-policy hex")).transpose()?;
    Ok(chain.verify(pin.as_deref()))
}

fn cmd_verify(a: &Args) -> Result<u8, String> {
    let r = verify_report(a)?;
    if a.has("json") {
        println!("{}", report::report_json(&r).to_string_pretty());
    } else {
        print!("{}", report::to_text(&r, 50));
    }
    Ok(r.verdict)
}

fn cmd_audit(a: &Args) -> Result<u8, String> {
    let r = verify_report(a)?;
    let text = match a.get("format").unwrap_or("md") {
        "json" => report::report_json(&r).to_string_pretty() + "\n",
        "md" => report::to_markdown(&r, 200),
        "text" => report::to_text(&r, 50),
        other => return Err(format!("unknown format {other:?}")),
    };
    match a.get("output") {
        Some(p) => {
            fs::write(p, &text).map_err(|e| format!("{p}: {e}"))?;
            println!("wrote report to {p}: {}", d::VERDICT_NAMES[r.verdict as usize]);
        }
        None => print!("{text}"),
    }
    Ok(r.verdict)
}

fn cmd_pack(a: &Args) -> Result<u8, String> {
    let key = read_key(a.req("key-file")?)?;
    let chain = load(a.req("chain")?, key, None)?;
    let fk = flux_key(a)?;
    let codec_name = a.get("codec").unwrap_or(CODEC_SRLE);
    let raw = bundle::dump_chain(&chain, CODEC_RAW, None)?.len();
    let size = save(a.req("output")?, &chain, codec_name, fk.as_ref().map(|k| &k[..]))?;
    println!(
        "packed {} blocks into {}: {size} bytes [{codec_name}{}]; raw envelope {raw} bytes, ratio {:.3}x",
        chain.blocks.len(),
        a.req("output")?,
        if fk.is_some() { ", FLX3 signed" } else { ", FLX2" },
        raw as f64 / size as f64
    );
    Ok(0)
}

fn cmd_unpack(a: &Args) -> Result<u8, String> {
    let key = read_key(a.req("key-file")?)?;
    let fk = flux_key(a)?;
    let chain = load(a.req("input")?, key, fk.as_ref().map(|k| &k[..]))?;
    let r = chain.verify(None);
    save(a.req("output")?, &chain, CODEC_RAW, None)?;
    println!("unpacked {} blocks to {}: {}", chain.blocks.len(), a.req("output")?, d::VERDICT_NAMES[r.verdict as usize]);
    Ok(r.verdict)
}

fn cmd_demo(a: &Args) -> Result<u8, String> {
    let seed: u64 = a.num("seed", 13)?;
    let dim: u32 = a.num("dim", 64)?;
    let name = a.get("scenario").unwrap_or("mixed");
    let key = match a.get("key-file") {
        Some(p) => read_key(p)?,
        None => demo_key(seed),
    };
    let (chain, log) = build_scenario(name, dim, seed, key)?;
    save(a.req("chain")?, &chain, a.get("codec").unwrap_or(CODEC_RAW), None)?;
    let rejected = log.iter().filter(|x| x.action > d::QUARANTINE).count();
    println!("{name}: {} vectors, {} blocks appended, {rejected} rejected/halted -> {}", log.len(), chain.blocks.len(), a.req("chain")?);
    Ok(0)
}

fn row(inputs: Vec<i128>, yields: Vec<i128>) -> Json {
    Json::Obj(vec![
        ("inputs".into(), Json::Arr(inputs.into_iter().map(Json::Int).collect())),
        ("yields".into(), Json::Arr(yields.into_iter().map(Json::Int).collect())),
    ])
}

fn cmd_policy_table() -> Result<u8, String> {
    use std::io::Read;
    let mut input = String::new();
    std::io::stdin().read_to_string(&mut input).map_err(|e| e.to_string())?;
    let mut verdicts = Vec::new();
    for bits in 0..32u8 {
        let b: Vec<bool> = (0..5).map(|k| (bits >> (4 - k)) & 1 == 1).collect();
        let v = d::kagami_verdict(b[0], b[1], b[2], b[3], b[4]);
        verdicts.push(row(b.iter().map(|&x| i128::from(x)).collect(), vec![i128::from(v)]));
    }
    let mut routes = Vec::new();
    for verdict in 0..6u8 {
        for strikes in 0..4u8 {
            for limit in 1..4u8 {
                let (act, new, tier) = d::quarantine_route(verdict, strikes, limit).ok_or("route out of range")?;
                routes.push(row(
                    vec![verdict.into(), strikes.into(), limit.into()],
                    vec![act.into(), new.into(), tier.into()],
                ));
            }
        }
    }
    let mut gates = Vec::new();
    if !input.trim().is_empty() {
        let j = json::parse(&input)?;
        if let Some(Json::Arr(cases)) = j.get("l2_gate") {
            for c in cases {
                let Json::Arr(vals) = c else { return Err("l2_gate cases must be arrays".into()) };
                let v: Vec<u32> = vals.iter().map(|x| x.as_u64().map(|u| u as u32).ok_or("bad case")).collect::<Result<_, _>>()?;
                if v.len() != 6 {
                    return Err("l2_gate cases need 6 values".into());
                }
                let (s, m) = d::l2_gate(v[0], v[1], v[2], v[3], v[4], v[5]).ok_or("l2_gate input out of range")?;
                gates.push(row(v.iter().map(|&x| i128::from(x)).collect(), vec![s.into(), m.into()]));
            }
        }
    }
    let out = Json::Obj(vec![
        ("kagami_verdict".into(), Json::Arr(verdicts)),
        ("quarantine_route".into(), Json::Arr(routes)),
        ("l2_gate".into(), Json::Arr(gates)),
    ]);
    println!("{}", out.to_string_compact());
    Ok(0)
}

fn cmd_summarize(a: &Args) -> Result<u8, String> {
    let dim: usize = a.num("dim", 0)?;
    let raw = fs::read(a.req("input")?).map_err(|e| e.to_string())?;
    if dim == 0 || raw.len() % (dim * 8) != 0 {
        return Err("input is not a whole number of float64 vectors".into());
    }
    let (lo, hi, floor) = (a.num("min", -1.0e6)?, a.num("max", 1.0e6)?, a.num("mad-floor", 1.0e-12)?);
    let rows: Vec<Json> = raw
        .chunks(dim * 8)
        .map(|c| {
            let s = summarize(&payload_values(c), lo, hi, floor);
            let bits = |f: f64| Json::Str(hex::encode(&f.to_bits().to_be_bytes()));
            Json::Obj(vec![
                ("counts".into(), Json::Arr([s.n, s.nan, s.posinf, s.neginf, s.out_of_bounds].iter().map(|&x| Json::Int(x.into())).collect())),
                ("bits".into(), Json::Arr([s.minimum, s.maximum, s.mean, s.std, s.rms, s.spike_z].iter().map(|&f| bits(f)).collect())),
            ])
        })
        .collect();
    println!("{}", Json::Arr(rows).to_string_compact());
    Ok(0)
}

fn best_of<F: FnMut()>(repeat: usize, mut f: F) -> f64 {
    let mut best = f64::INFINITY;
    for _ in 0..repeat.max(1) {
        let t = Instant::now();
        f();
        best = best.min(t.elapsed().as_secs_f64());
    }
    best
}

fn cmd_benchmark(a: &Args) -> Result<u8, String> {
    let blocks: usize = a.num("blocks", 2000)?;
    let dim: usize = a.num("dim", 256)?;
    let repeat: usize = a.num("repeat", 3)?;
    let mut rng = SplitMix64::new(42);
    let vectors: Vec<Vec<f64>> = (0..blocks).map(|_| rng.vector(dim, 0.0, 1.0)).collect();
    let mb = (blocks * dim * 8) as f64 / 1e6;
    let key = demo_key(1);
    let policy = VerificationPolicy::new(dim as u32)?;
    let mut built: Option<KeystoneChain> = None;
    let ingest = best_of(repeat, || {
        let mut c = KeystoneChain::create(policy.clone(), key, "bench").expect("policy is valid");
        for (i, v) in vectors.iter().enumerate() {
            c.ingest(v, Some(0), Vec::new(), None, i as u64).expect("ingest");
            if c.halted {
                c.resume();
            }
        }
        built = Some(c);
    });
    let chain = built.ok_or("benchmark built no chain")?;
    let verify = best_of(repeat, || {
        let r = chain.verify(None);
        assert!(r.assessments.len() == chain.blocks.len());
    });
    let summ = best_of(repeat, || {
        for v in &vectors {
            std::hint::black_box(summarize(v, -1e6, 1e6, 1e-12));
        }
    });
    let raw = bundle::dump_chain(&chain, CODEC_RAW, None)?;
    let mut packed = Vec::new();
    let pack = best_of(repeat, || packed = bundle::dump_chain(&chain, CODEC_SRLE, None).expect("pack"));
    let unpack = best_of(repeat, || {
        bundle::load_chain(&packed, key, None).expect("unpack");
    });
    let rate = |secs: f64| Json::Obj(vec![
        ("seconds".into(), Json::Num(secs)),
        ("blocks_per_sec".into(), Json::Num(blocks as f64 / secs)),
        ("mb_per_sec".into(), Json::Num(mb / secs)),
    ]);
    let out = Json::Obj(vec![
        ("backend".into(), Json::Str("rust-native".into())),
        ("blocks".into(), Json::Int(blocks as i128)),
        ("dim".into(), Json::Int(dim as i128)),
        ("payload_mb".into(), Json::Num(mb)),
        ("ingest".into(), rate(ingest)),
        ("verify".into(), rate(verify)),
        ("summarize".into(), rate(summ)),
        ("pack_srle".into(), rate(pack)),
        ("unpack_srle".into(), rate(unpack)),
        ("flux_raw_bytes".into(), Json::Int(raw.len() as i128)),
        ("flux_srle_bytes".into(), Json::Int(packed.len() as i128)),
    ]);
    if a.has("json") {
        println!("{}", out.to_string_pretty());
    } else {
        println!("keystone13-rs benchmark: {blocks} blocks x {dim} float64 ({mb:.2} MB payload), best of {repeat}");
        for (name, secs) in [("ingest", ingest), ("verify", verify), ("summarize", summ), ("pack k13-srle1", pack), ("unpack k13-srle1", unpack)] {
            println!("  {name:<17} {:>10.0} blocks/s {:>9.1} MB/s", blocks as f64 / secs, mb / secs);
        }
        println!("  FLUX envelope: raw {} bytes, k13-srle1 {} bytes (ratio {:.3}x)", raw.len(), packed.len(), raw.len() as f64 / packed.len() as f64);
    }
    Ok(0)
}

fn cmd_selftest() -> Result<u8, String> {
    let mut results: Vec<(&str, bool)> = Vec::new();
    results.push((
        "HMAC-SHA256 RFC 4231 test case 2",
        hex::encode(&hmac::hmac_sha256(b"Jefe", b"what do ya want for nothing?")) == "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
    ));
    results.push(("SHA-256 empty Merkle tree (RFC 6962)", hex::encode(&crypto::merkle_root(&[])) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
    let ok_frame = flux::encode(&flux::Value::Dict(vec![("ok".into(), flux::Value::Bool(true))]), 1, None).map(|f| hex::encode(&f));
    results.push(("FLUX 2.1 worked example {\"ok\": true}", ok_frame.as_deref() == Ok("464c58320107080105026f6b02df046625")));
    let key = demo_key(13);
    let (chain, _) = build_scenario("clean", 32, 13, key)?;
    results.push(("clean chain -> VERIFIED", chain.verify(None).verdict == d::VERIFIED));
    let packed = bundle::dump_chain(&chain, CODEC_SRLE, Some(&[7u8; 32]))?;
    let back = bundle::load_chain(&packed, key, Some(&[7u8; 32]))?;
    results.push(("FLUX round trip (k13-srle1, signed FLX3)", back.blocks == chain.blocks));
    let mut flipped = bundle::load_chain(&bundle::dump_chain(&chain, CODEC_RAW, None)?, key, None)?;
    flipped.blocks[40].payload[0] ^= 1;
    results.push(("bit flip -> TAMPERED_CRYPTO", flipped.verify(None).verdict == d::TAMPERED_CRYPTO));
    let mut downgraded = bundle::load_chain(&bundle::dump_chain(&chain, CODEC_RAW, None)?, key, None)?;
    downgraded.policy.z_limit_t = 254;
    results.push(("ATK-14 policy downgrade -> TAMPERED_CRYPTO", downgraded.verify(None).verdict == d::TAMPERED_CRYPTO));
    let mut nan_chain = KeystoneChain::create(VerificationPolicy::new(4)?, key, "t")?;
    let out = nan_chain.ingest(&[1.0, f64::NAN, 2.0, 3.0], None, Vec::new(), None, 0)?;
    results.push(("NaN at ingest -> CORRUPTED_NUMERIC, not appended", !out.appended && out.assessment.verdict == d::CORRUPTED_NUMERIC));
    let payload: Vec<u8> = (0..512u32).flat_map(|i| f64::from(i as f32 * 0.25).to_le_bytes()).collect();
    results.push(("k13-srle1 round trip", codec::srle_encode(&payload).and_then(|e| codec::srle_decode(&e, payload.len())) == Some(payload)));
    let passed = results.iter().filter(|r| r.1).count();
    for (name, ok) in &results {
        println!("  {}  {name}", if *ok { "PASS" } else { "FAIL" });
    }
    println!("{passed}/{} self-test checks passed", results.len());
    Ok(u8::from(passed != results.len()))
}

fn run() -> Result<u8, String> {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let Some((cmd, rest)) = argv.split_first() else {
        println!("{USAGE}");
        return Ok(0);
    };
    if cmd == "--version" {
        println!("keystone13-rs {}", report::VERSION);
        return Ok(0);
    }
    if cmd == "--help" || cmd == "-h" {
        println!("{USAGE}");
        return Ok(0);
    }
    let a = Args::parse(rest)?;
    match cmd.as_str() {
        "init" => cmd_init(&a),
        "ingest" => cmd_ingest(&a),
        "verify" => cmd_verify(&a),
        "audit" => cmd_audit(&a),
        "pack-flux" => cmd_pack(&a),
        "unpack-flux" => cmd_unpack(&a),
        "demo" => cmd_demo(&a),
        "policy-table" => cmd_policy_table(),
        "summarize" => cmd_summarize(&a),
        "benchmark" => cmd_benchmark(&a),
        "selftest" => cmd_selftest(),
        other => Err(format!("unknown command {other:?}\n\n{USAGE}")),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("keystone13-rs: {e}");
            ExitCode::from(64)
        }
    }
}
