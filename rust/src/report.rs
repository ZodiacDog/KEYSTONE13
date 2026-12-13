// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab
// KEYSTONE13 · contributor: Korg (AI assistant)
//! KAGAMI reports: JSON (same structure as the Python report), Markdown and text.

use crate::chain::ChainReport;
use crate::decisions as d;
use crate::engine::{Assessment, FEATURES};
use crate::hex;
use crate::json::Json;
use crate::policy::VerificationPolicy;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

fn s(v: &str) -> Json {
    Json::Str(v.to_string())
}

fn strs(v: &[&str]) -> Json {
    Json::Arr(v.iter().map(|x| s(x)).collect())
}

fn int<T: Into<i128>>(v: T) -> Json {
    Json::Int(v.into())
}

pub fn policy_json(p: &VerificationPolicy) -> Json {
    Json::Obj(vec![
        ("dim".into(), int(p.dim)),
        ("value_min".into(), Json::Num(p.value_min)),
        ("value_max".into(), Json::Num(p.value_max)),
        ("baseline_blocks".into(), int(p.baseline_blocks)),
        ("z_limit_t".into(), int(p.z_limit_t)),
        ("spike_limit_t".into(), int(p.spike_limit_t)),
        ("collapse_pct".into(), int(p.collapse_pct)),
        ("mad_floor".into(), Json::Num(p.mad_floor)),
        ("drift_window".into(), int(p.drift_window)),
        ("drift_step_pct".into(), int(p.drift_step_pct)),
        ("drift_total_pct".into(), int(p.drift_total_pct)),
        ("quarantine_strikes".into(), int(p.quarantine_strikes)),
        ("reject_constant".into(), int(p.reject_constant)),
    ])
}

pub fn assessment_json(a: &Assessment) -> Json {
    let sm = &a.summary;
    let z = match a.z {
        Some(z) => Json::Obj(FEATURES.iter().zip(z.iter()).map(|(k, v)| (k.to_string(), Json::Num(*v))).collect()),
        None => Json::Null,
    };
    let zt = match a.zt {
        Some(zt) => Json::Obj(FEATURES.iter().zip(zt.iter()).map(|(k, v)| (k.to_string(), int(*v))).collect()),
        None => Json::Null,
    };
    Json::Obj(vec![
        ("index".into(), int(a.position)),
        ("block_id".into(), s(&a.block_id)),
        ("generation".into(), int(a.generation)),
        (
            "summary".into(),
            Json::Obj(vec![
                ("n".into(), int(sm.n)),
                ("mean".into(), Json::Num(sm.mean)),
                ("std".into(), Json::Num(sm.std)),
                ("min".into(), Json::Num(sm.minimum)),
                ("max".into(), Json::Num(sm.maximum)),
                ("rms".into(), Json::Num(sm.rms)),
            ]),
        ),
        (
            "layer1".into(),
            Json::Obj(vec![
                ("pass".into(), Json::Bool(a.layer1_pass())),
                ("faults".into(), strs(&a.numeric_faults)),
                ("sequence_faults".into(), strs(&a.sequence_faults)),
                ("nan".into(), int(sm.nan)),
                ("posinf".into(), int(sm.posinf)),
                ("neginf".into(), int(sm.neginf)),
                ("out_of_bounds".into(), int(sm.out_of_bounds)),
            ]),
        ),
        (
            "layer2".into(),
            Json::Obj(vec![
                ("status".into(), s(a.l2_status)),
                ("z".into(), z),
                ("zt".into(), zt),
                ("zt_max".into(), int(a.zt_max)),
                ("spike_z".into(), Json::Num(sm.spike_z)),
                ("spike_t".into(), int(a.spike_t)),
                ("std_pct".into(), int(a.std_pct)),
                ("mask".into(), int(a.l2_mask)),
                ("reasons".into(), Json::Arr(a.l2_reasons.iter().map(|r| s(r)).collect())),
            ]),
        ),
        (
            "layer3".into(),
            Json::Obj(vec![("pass".into(), Json::Bool(a.crypto_faults.is_empty())), ("faults".into(), strs(&a.crypto_faults))]),
        ),
        ("trend".into(), Json::Bool(a.trend)),
        ("verdict".into(), s(d::VERDICT_NAMES[a.verdict as usize])),
        ("verdict_code".into(), int(a.verdict)),
        ("disagreement".into(), Json::Bool(a.disagreement())),
        ("explanation".into(), s(&a.explanation)),
        ("recommended_action".into(), s(a.recommended_action)),
        (
            "route".into(),
            Json::Obj(vec![
                ("action".into(), s(d::ACTION_NAMES[a.action as usize])),
                ("strikes".into(), int(a.strikes)),
                ("tier".into(), s(d::TIER_NAMES[a.tier as usize])),
            ]),
        ),
    ])
}

pub fn report_json(r: &ChainReport) -> Json {
    let counts = r.counts();
    let opt_bool = |v: Option<bool>| v.map_or(Json::Null, Json::Bool);
    Json::Obj(vec![
        ("keystone13".into(), s(VERSION)),
        ("chain_id".into(), s(&r.chain_id)),
        ("policy".into(), policy_json(&r.policy)),
        ("policy_digest".into(), s(&hex::encode(&r.policy_digest))),
        ("blocks".into(), int(r.assessments.len() as u64)),
        ("verdict".into(), s(d::VERDICT_NAMES[r.verdict as usize])),
        ("verdict_code".into(), int(r.verdict)),
        ("chain_faults".into(), strs(&r.chain_faults)),
        ("genesis_ok".into(), Json::Bool(r.genesis_ok)),
        ("policy_pin_ok".into(), opt_bool(r.policy_pin_ok)),
        (
            "head".into(),
            Json::Obj(vec![
                ("present".into(), Json::Bool(r.head_present)),
                ("faults".into(), strs(&r.head_faults)),
                ("merkle_root".into(), s(&hex::encode(&r.merkle_root))),
                ("stored_root".into(), r.stored_root.map_or(Json::Null, |h| s(&hex::encode(&h)))),
            ]),
        ),
        ("counts".into(), Json::Obj(d::VERDICT_NAMES.iter().zip(counts.iter()).map(|(k, v)| (k.to_string(), int(*v))).collect())),
        ("disagreements".into(), int(r.disagreements())),
        ("first_halt".into(), r.first_halt.map_or(Json::Null, int)),
        ("assessments".into(), Json::Arr(r.assessments.iter().map(assessment_json).collect())),
    ])
}

fn head_status(r: &ChainReport) -> String {
    if !r.head_present {
        "missing".into()
    } else if r.head_faults.is_empty() {
        "ok".into()
    } else {
        r.head_faults.join(",")
    }
}

pub fn to_text(r: &ChainReport, limit: usize) -> String {
    let counts = r.counts();
    let mut out = format!(
        "KEYSTONE13 audit  chain={}  blocks={}\nVERDICT: {}   disagreements={}   first_halt={}\npolicy {}...  genesis_lock={}  head={}\n ",
        r.chain_id,
        r.assessments.len(),
        d::VERDICT_NAMES[r.verdict as usize],
        r.disagreements(),
        r.first_halt.map_or("None".to_string(), |v| v.to_string()),
        &hex::encode(&r.policy_digest)[..16],
        if r.genesis_ok { "ok" } else { "BROKEN" },
        head_status(r)
    );
    for (name, c) in d::VERDICT_NAMES.iter().zip(counts.iter()) {
        if *c > 0 {
            out.push_str(&format!(" {name}={c}"));
        }
    }
    out.push('\n');
    let flagged: Vec<&Assessment> = r.assessments.iter().filter(|a| a.verdict != d::VERIFIED).collect();
    for a in flagged.iter().take(limit) {
        out.push_str(&format!(
            "  #{:<5} {:<21} {:<14} {}\n",
            a.position,
            d::VERDICT_NAMES[a.verdict as usize],
            d::ACTION_NAMES[a.action as usize],
            a.explanation
        ));
    }
    if flagged.len() > limit {
        out.push_str(&format!("  ... {} more\n", flagged.len() - limit));
    }
    out
}

pub fn to_markdown(r: &ChainReport, limit: usize) -> String {
    let counts = r.counts();
    let mut out = format!(
        "# KEYSTONE13 audit: `{}`\n\n**Chain verdict: {}**  \nBlocks: {} · layer disagreements: {} · first HALT: {}  \nPolicy digest: `{}` (genesis lock {})  \nMerkle root: `{}` · signed head: {}\n\n| Verdict | Blocks |\n|---|---:|\n",
        r.chain_id,
        d::VERDICT_NAMES[r.verdict as usize],
        r.assessments.len(),
        r.disagreements(),
        r.first_halt.map_or("none".to_string(), |v| v.to_string()),
        hex::encode(&r.policy_digest),
        if r.genesis_ok { "OK" } else { "BROKEN" },
        hex::encode(&r.merkle_root),
        if head_status(r) == "ok" { "OK".to_string() } else { head_status(r) }
    );
    for (name, c) in d::VERDICT_NAMES.iter().zip(counts.iter()) {
        out.push_str(&format!("| {name} | {c} |\n"));
    }
    if !r.chain_faults.is_empty() {
        out.push_str(&format!("\nChain-level faults: {}\n", r.chain_faults.join(", ")));
    }
    out.push_str("\n## Blocks that need attention\n\n");
    let flagged: Vec<&Assessment> = r.assessments.iter().filter(|a| a.verdict != d::VERIFIED).collect();
    if flagged.is_empty() {
        out.push_str("None: every block is VERIFIED.\n");
    }
    for a in flagged.iter().take(limit) {
        let z = match a.z {
            Some(z) => FEATURES.iter().zip(z.iter()).map(|(k, v)| format!("{k}={v:+.2}")).collect::<Vec<_>>().join(" "),
            None => a.l2_status.to_string(),
        };
        out.push_str(&format!(
            "### #{} `{}` (generation {}): {}\n\n- Layers: L1 {} · L2 {} · L3 {} · disagreement: {}\n- Robust z: {}; spike z {:.1}; std {}% of baseline\n- Why: {}\n- Do: {}\n- Route: {} (strikes {}, tier {})\n\n",
            a.position,
            a.block_id,
            a.generation,
            d::VERDICT_NAMES[a.verdict as usize],
            if a.layer1_pass() { "pass" } else { "FAIL" },
            a.l2_status,
            if a.crypto_faults.is_empty() { "pass" } else { "FAIL" },
            if a.disagreement() { "yes" } else { "no" },
            z,
            f64::from(a.spike_t) / 10.0,
            a.std_pct,
            a.explanation,
            a.recommended_action,
            d::ACTION_NAMES[a.action as usize],
            a.strikes,
            d::TIER_NAMES[a.tier as usize]
        ));
    }
    if flagged.len() > limit {
        out.push_str(&format!("... and {} more flagged blocks (see the JSON report).\n", flagged.len() - limit));
    }
    out.trim_end().to_string() + "\n"
}
