# KEYSTONE13

**A tamper-evident, self-checking log for numeric data.**
Created by **Michael L. McKnight (ML) / ML Innovations Research Lab** · contributor: **Korg** (AI assistant)

KEYSTONE13 stores numbers you care about (sensor readings, model embeddings, training batches, metrics) in a signed chain, and asks three separate questions about every block before it is accepted:

| Layer | Question | How |
|---|---|---|
| 1. Structure | Are these numbers usable at all? | NaN, infinity, out-of-range, wrong length, a stuck constant value, out-of-order timestamps |
| 2. Statistics | Do they look like what came before? | Robust median/MAD baseline, spikes, variance collapse, a slow shrink across generations |
| 3. Authenticity | Is this exactly what was written, in order? | HMAC-SHA256 chain, SHA-256 Merkle root, a signed head, and a policy locked into the signatures |

The three answers are combined into one plain-language verdict (the **KAGAMI** verdict) with an explanation and a recommended action:

| Verdict | Meaning | Default action |
|---|---|---|
| `VERIFIED` | All three layers agree | accept |
| `CORRUPTED_NUMERIC` | The numbers are broken (NaN, inf, out of range…) | reject, never stored |
| `TAMPERED_CRYPTO` | The stored data is not what was signed (edited, reordered, dropped, truncated, wrong key) | halt |
| `DRIFT_OR_POISONED` | Well-formed and genuinely signed, but statistically abnormal | quarantine (stored, flagged) |
| `COLLAPSE_WARNING` | Spread is shrinking generation after generation (model collapse pattern) | accept and monitor |
| `CRITICAL_MULTI_LAYER` | Two or more independent layers failed | halt |

The interesting case is the disagreement: when the signature is valid but the statistics are not, the problem is at the **source** (a drifting sensor, a poisoned feed, a model eating its own output), not in storage. Most integrity tools can only say "the bytes match". KEYSTONE13 also says "the bytes match, but the data has gone wrong".

Three strikes of bad data in a row escalate the router from NORMAL to ELEVATED to LOCKDOWN and halt ingestion until a person reviews it and calls `resume()`.

## What it is good for

- **ML data pipelines:** sign embeddings or feature batches as they are produced; catch poisoning, distribution shift and synthetic-data collapse before training, and prove later exactly what went into a model.
- **Sensor and IoT logging:** reject garbage readings at the door, flag a drifting or stuck sensor, and keep an audit trail that shows any later edit.
- **Dataset audit trails:** ship a chain file with a dataset; anyone with the verification key can confirm nothing was changed, removed or reordered.
- **Monitoring generations of synthetic data:** the generation-trend check warns when variety keeps shrinking.

## What it does not do (please read)

- **One shared secret key.** HMAC means whoever holds the key can create valid chains, including rewritten ones (the test suite demonstrates this). Keep the key in a secrets manager. There are no public-key signatures, so a third party can only verify if you share the key with them.
- **Whole-file rollback needs an outside anchor.** Replacing the file with an older, genuine copy cannot be detected from the file alone. Publish or store the head (block count, Merkle root, head tag) somewhere the writer cannot change to close that gap.
- **Statistics are not proof.** Layer 2 compares new data to a baseline learned from the first 32 trusted blocks. If those blocks are already poisoned, the baseline is poisoned. Small shifts go unnoticed (see the detection table below), a calibration window with unusually low spread can flag ordinary variation, and data with heavy tails or seasonality needs its own thresholds. Calibrate on your data.
- **Rejected and halted blocks are reported, not stored.** Only accepted, monitored and quarantined blocks enter the chain.
- **The built-in compression (`k13-srle1`) is modest.** It barely shrinks random float64 noise (about 1.01x); it helps on float32-sourced data and integer-valued readings. zlib does better; `k13-srle1` exists because it is tiny, dependency-free and identical in Python and Rust.
- **FLUX subset.** The FLUX 2.1 envelopes are plain (FLX2) or signed (FLX3); FLUX dictionary and session frames are not implemented and are rejected with the FLUX error codes.
- **Not independently audited.** The cryptography is standard (HMAC-SHA256, SHA-256, RFC 6962 Merkle trees) and checked against published test vectors, but this code has not had an outside security review.

## Quick start

### Python (3.10+, standard library only)

```bash
pip install -e .            # from this folder
keystone13 selftest         # crypto vectors, FLUX vector, attack checks
python examples/quickstart.py
```

```python
import os
from keystone13 import KeystoneChain, VerificationPolicy

chain = KeystoneChain.create(VerificationPolicy(dim=64), key=os.urandom(32), chain_id="sensor-7")
result = chain.ingest(reading, generation=0, metadata={"site": "north"})
print(result.verdict, result.action, result.assessment.explanation)
report = chain.verify()            # re-checks every block, link, signature and the head
```

### Command line

```bash
keystone13 init   --chain data.k13 --key-file k13.key --dim 64      # creates a 0600 key file if missing
keystone13 ingest --chain data.k13 --key-file k13.key --input readings.jsonl   # {"vector": [...], "metadata": {...}} per line
keystone13 verify --chain data.k13 --key-file k13.key               # exit code = verdict code (0 = VERIFIED)
keystone13 audit  --chain data.k13 --key-file k13.key --format md -o report.md
keystone13 pack-flux --chain data.k13 --key-file k13.key -o data.flux --flux-key-file k13.key
keystone13 demo --scenario mixed --chain demo.k13                   # clean, mixed or collapse
```

### Rust (zero dependencies)

```bash
cd rust && cargo build --release
./target/release/keystone13-rs selftest
./target/release/keystone13-rs verify --chain ../data.k13 --key-file ../k13.key
```

The Rust CLI reads and writes the same files as the Python one, byte for byte. Building the Rust library also gives Python a faster statistics backend automatically (`keystone13 info` shows which one is in use; `K13_NO_NATIVE=1` turns it off).

### SCRAWL

The three decision tables (KAGAMI verdict, quarantine router, Layer 2 gate) are also written as SCRAWL programs in `scrawl/` and run on the real `rosetta` 1.4.0 VM. `scrawl/check_scrawl.py` runs them over their whole input domains and compares every answer with Python and Rust.

## How it is verified

Everything below was run on this code; nothing is estimated.

| Check | Result |
|---|---|
| Python tests (pytest, incl. Hypothesis properties) | 190 passed on Python 3.13.5 and 3.10.22; 93% line+branch coverage |
| Rust tests (`cargo test`) | 31 passed (19 unit, 9 adversarial, 3 FLUX golden-vector); `cargo clippy --all-targets -D warnings` clean |
| Adversarial suite (both languages) | bit flip, injected NaN/inf/out-of-range, reorder, drop, truncation, truncation with recomputed head, genesis forgery, ATK-12 full chain rebuild, ATK-14 threshold manipulation (stored policy swap, rebuild with a loosened policy, in-memory mutation), centroid-shift poisoning, variance collapse, FLUX envelope tampering: all caught with the expected verdict and fault |
| FLUX 2.1 conformance | the golden vectors published with FLUX: all plain and signed frames encode byte-identically and every supported invalid frame fails with the same error code, in Python and Rust |
| Cross-language parity (`scripts/parity.py`) | 12/12 demo chains byte-identical, 12/12 reports equal, 22/22 attacked-chain reports equal, 2/2 signed envelopes byte-identical, 147/147 summaries bit-identical |
| SCRAWL on rosetta 1.4.0 | 720/720 table cases agree with Python and Rust; 283/283 real decisions replayed from the chains above agree |
| Code Cleaner v2.0 bug hunt | 0 proven bugs (81 static warnings, reviewed in `docs/CODE_CLEANER_AUDIT.md`) |
| Lint and types | ruff clean; mypy --strict clean |

## Measured performance

One run on an 8-vCPU Intel Xeon VM, Python 3.13.5, Rust 1.85.1, 2,000 blocks of 256 float64 values (4.1 MB), best of 3. Your numbers will differ; run `keystone13 benchmark --rust rust/target/release/keystone13-rs` to measure yours.

| Backend | Ingest (blocks/s) | Verify (blocks/s) |
|---|---|---|
| Pure Python | 7,578 | 8,534 |
| Python + Rust statistics (ctypes) | 20,200 | 27,588 |
| Native Rust | 45,761 | 48,251 |

FLUX envelope size for 400 blocks x 256 values: random float64 1.008x smaller with `k13-srle1` (zlib: 1.041x), float32-sourced values 1.551x (zlib 1.845x), integer-valued readings 3.172x (zlib 3.776x). Full table: `benchmarks/RESULTS.md`.

### Layer 2 accuracy on synthetic data

Default policy, 30 seeded streams of 400 approximately normal blocks each (`benchmarks/false_positive.py`):

| Vector length | False positives | Mean shift of 0.5σ caught | 1σ caught | Spread halved caught | Single outlier of 6σ caught |
|---|---|---|---|---|---|
| 16 | 0.17% | 0% | 20% | 0% | 77% |
| 64 | 0.07% | 30% | 100% | 93% | 100% |
| 256 | 0.05% | 100% | 100% | 100% | 100% |

Longer vectors give Layer 2 more to work with. Short vectors only catch large changes.

## Layout

```
python/keystone13/   Python package (stdlib only) and the keystone13 CLI
rust/                Rust crate: library, C ABI (cdylib) for the Python accelerator, keystone13-rs CLI
scrawl/              SCRAWL decision programs, compiled frames, three-way checker
tests/               pytest suite (unit, properties, adversarial, FLUX golden vectors, CLI, cross-language)
scripts/parity.py    Python vs Rust vs SCRAWL parity run
benchmarks/          throughput, compression and false-positive measurements
docs/                SPEC.md (exact formats), SECURITY.md (threat model), CODE_CLEANER_AUDIT.md
examples/            quickstart.py
```

## Credits and license

KEYSTONE13 was created by Michael L. McKnight (ML), ML Innovations Research Lab, with Korg (AI assistant) as contributor. It builds on ML's FLUX 2.1 envelope format and SCRAWL language. MIT licensed (see `LICENSE`); the SHA-256/HMAC and CRC-32 Rust files are vendored from FLUX under Apache-2.0 (see `NOTICE`).
