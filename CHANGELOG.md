# Changelog

## 1.0.0 (2026-12-13)

First release.

- Three-layer engine: Layer 1 structure checks, Layer 2 robust statistics (median/MAD baseline, spike,
  variance collapse, generation trend), Layer 3 HMAC-SHA256 chain, RFC 6962 Merkle root, signed head,
  policy digest locked into every tag (ATK-12, ATK-14).
- KAGAMI verdicts with explanations and recommended actions; quarantine router with strike escalation.
- Python package (stdlib only) with optional Rust accelerator over ctypes; `keystone13` CLI.
- Rust crate (zero dependencies): library, cdylib, `keystone13-rs` CLI; byte-identical files and reports.
- FLUX 2.1 envelopes (FLX2/FLX3 signed) and the `k13-srle1` payload codec.
- SCRAWL decision programs checked on rosetta 1.4.0 against Python and Rust.
- Test suites, adversarial suite, cross-language parity script, benchmarks, Code Cleaner audit.
