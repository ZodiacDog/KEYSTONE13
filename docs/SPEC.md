# KEYSTONE13 1.0 specification

Exact formats and rules shared by the Python package, the Rust crate and the SCRAWL programs. Every
multi-byte integer is little-endian unless noted. `||` is concatenation. Strings are UTF-8.

## 1. Policy (locked)

Canonical bytes (74): `"K13POLICY" 0x01` then struct `<IddIIIIdIIIII`:

| Field | Type | Default | Meaning |
|---|---|---|---|
| dim | u32 | required | values per block (1 .. 2^24) |
| value_min, value_max | f64 | -1e6, 1e6 | finite bounds, min < max |
| baseline_blocks | u32 | 32 | trusted blocks used to calibrate Layer 2 (3..65535) |
| z_limit_t | u32 | 50 | robust z limit in tenths (5.0); 1..254 |
| spike_limit_t | u32 | 120 | single-value spike limit in tenths (12.0); 1..254 |
| collapse_pct | u32 | 25 | std below this % of the baseline std is a collapse; 1..100 |
| mad_floor | f64 | 1e-12 | lower bound for MAD in divisions, > 0 |
| drift_window | u32 | 4 | generations compared by the trend check (W, 1..64) |
| drift_step_pct | u32 | 100 | a step "falls" when gen std is below this % of the previous (1..100) |
| drift_total_pct | u32 | 85 | over the window, last/first must be below this % (1..100) |
| quarantine_strikes | u32 | 3 | strikes before HALT (1..3) |
| reject_constant | u32 | 1 | 1 = a block whose values are all equal is a Layer 1 fault |

`policy_digest = SHA-256(canonical bytes)`. The digest is inside every tag (section 3), so changing any
threshold breaks the genesis tag, every block tag and the head tag (closes ATK-14). Verifiers may also
pin the expected digest; a mismatch is the chain fault `POLICY_PIN`.

## 2. Block

Header: `"K13B" 0x01 || u64 index || u32 generation || u64 timestamp_ns || u32 dim || u16 len(id) || id ||
u16 count || (u16 len(k) || k || u32 len(v) || v)*` with metadata sorted by key bytes, keys unique and
1-255 bytes, at most 64 entries, values up to 65535 bytes, id up to 255 bytes, timestamp <= 2^63-1.
Payload: the float64 values, IEEE-754 little-endian. `block_hash = SHA-256(header || payload)`.

## 3. Tags and head

```
genesis   = HMAC(key, "K13-GENESIS-v1" || policy_digest || u16 len(chain_id) || chain_id)
tag_i     = HMAC(key, "K13-BLOCK-v1"   || policy_digest || prev_i || block_hash_i)
prev_0    = genesis,  prev_i = tag_(i-1)
leaf_i    = SHA-256(0x00 || u64 i || block_hash_i || tag_i)
root      = RFC 6962 Merkle tree hash over the leaves: node = SHA-256(0x01 || left || right), split at the
            largest power of two below n, empty tree = SHA-256("")
head_tag  = HMAC(key, "K13-HEAD-v1" || policy_digest || genesis || u64 count || root)
```

HMAC is HMAC-SHA256 (RFC 2104), key exactly 32 bytes; comparisons are constant-time.

## 4. Layer 1 and the block summary

Counts over the values: NaN, +inf, -inf, finite values outside [value_min, value_max]. If any NaN/inf or
n = 0 the float fields are 0. Otherwise, with sequential left-to-right float64 sums (no pairwise or
compensated summation, so Python and Rust agree bit for bit):

`mean = sum/n; std = sqrt(sum((x-mean)^2)/n); rms = sqrt(sum(x^2)/n); median and MAD by sorting;
spike_z = 0.6745 * max|x - median| / max(MAD, mad_floor)`.

Layer 1 faults: `EMPTY`, `DIMENSION` (n != dim), `NAN`, `POS_INF`, `NEG_INF`, `BOUNDS`, `CONSTANT` (n >= 2,
all finite, min == max, when reject_constant = 1). Sequence faults: `INDEX` (stored index != position),
`GENERATION` (decreases), `TIMESTAMP` (decreases).

## 5. Layer 2

Features per block: mean, std, range (max-min), rms. A block is *trusted* when it has no Layer 1
numeric fault and no Layer 3 fault. The baseline is the per-feature median and MAD of the first
`baseline_blocks` trusted blocks; until then Layer 2 reports `calibrating`. After that:

```
z_f      = 0.6745 * (feature_f - median_f) / max(MAD_f, mad_floor)
zt_f     = floor(|z_f| * 10), capped at 255 (non-finite -> 255);  zt_max = max over features
spike_t  = the same scaling of spike_z
std_pct  = floor(100 * std / median_std) capped at 255 (median_std = 0: 100 if std = 0 else 255)
l2_gate(zt_max, z_limit_t, spike_t, spike_limit_t, std_pct, collapse_pct) -> (anomaly, mask)
  mask bit 1: zt_max > z_limit_t   bit 2: spike_t > spike_limit_t   bit 4: std_pct < collapse_pct
```

Trend (T): the mean std of trusted blocks per generation, in order. Over the last W+1 generations, if at
least max(1, W-1) consecutive steps satisfy `percent(g_k, g_(k-1)) < drift_step_pct` and
`percent(last, first) < drift_total_pct`, T = 1.

## 6. KAGAMI verdict and router

```
kagami_verdict(N, Q, C, S, T):
  layer1 = N or (Q and not C)        # sequence faults with crypto faults are blamed on tampering
  failed = layer1 + C + S
  failed >= 2 -> CRITICAL_MULTI_LAYER (5); layer1 -> CORRUPTED_NUMERIC (1); C -> TAMPERED_CRYPTO (2)
  S -> DRIFT_OR_POISONED (3); T -> COLLAPSE_WARNING (4); else VERIFIED (0)

quarantine_route(verdict, strikes 0..3, limit 1..3) -> (action, strikes', tier)
  VERIFIED                -> ACCEPT, 0, NORMAL
  COLLAPSE_WARNING        -> ACCEPT_MONITOR, strikes, ELEVATED if strikes > 0 else NORMAL
  TAMPERED / CRITICAL     -> HALT, min(strikes+1, 3), LOCKDOWN
  CORRUPTED / DRIFT       -> s = min(strikes+1, 3); s >= limit -> HALT, LOCKDOWN
                             else REJECT (corrupted) or QUARANTINE (drift), ELEVATED
```

Ingest appends ACCEPT, ACCEPT_MONITOR and QUARANTINE blocks; REJECT and HALT blocks are reported and
not stored; HALT stops ingestion until `resume()` (which resets strikes). Verification replays the same
analysis over the stored blocks, adds Layer 3 faults per block (`POLICY`, `HASH`, `LINK`, `HMAC`) and chain
faults (`POLICY_LOCK`, `POLICY_PIN`, `HEAD_COUNT`, `HEAD_ROOT`, `HEAD_TAG`). The chain verdict is
`kagami_verdict` over the OR of each bit across all blocks (chain faults count as C).

## 7. Files: FLUX 2.1 envelopes

A chain file is one FLUX 2.1 frame (message type 0): FLX2, or FLX3 with only the SIGNED flag when a FLUX
key is given (HMAC-SHA256 over the frame, as FLUX specifies). The value:

```
{"format": "keystone13/chain/1", "chain_id": str, "policy": bytes(74), "genesis": bytes(32),
 "codec": "raw" | "k13-srle1",
 "blocks": [{"index", "id", "gen", "ts", "meta": {k: v}, "dim", "data": bytes, "prev", "hash", "tag"}],
 "head": {"count", "root", "tag"}}
```

Audit reports use `"format": "keystone13/audit/1"` with the JSON report as the value.

**k13-srle1** (payload codec): byte-shuffle the float64 payload into 8 planes (byte 0 of every value, then
byte 1, ...), then PackBits-style RLE: control 0x00-0x7F = c+1 literal bytes follow; 0x80-0xFF = the next
byte repeated c-0x80+3 times (3..130). Encoders emit runs of 3 or more greedily, longest first.

## 8. Deterministic test data

SplitMix64 (`state += 0x9E3779B97F4A7C15`, the standard mix), uniform = (u64 >> 11) * 2^-53, normal =
(sum of 4 uniforms - 2) * sqrt(3). Scenarios: `clean` (48 blocks), `mixed` (32 calibration, a mean shift
of 2.5, a 30.0 spike, 2 normal, then generations 1..8 of 3 blocks with scale x0.95 each), `collapse`
(32 calibration, then generations 1..12 of 4 blocks with scale x0.95 each).
