# KEYSTONE13 threat model

## Assets and trust

The 32-byte chain key is the root of trust. Anyone holding it can write chains that verify, including a
complete rewrite of history (ATK-12); the test suites demonstrate this deliberately. Store the key in a
secrets manager, give writers and verifiers the key only where needed, rotate by starting a new chain.

## What is detected

| Attack | Detected by | Verdict |
|---|---|---|
| Edit any payload byte, header field or metadata | recomputed block hash ≠ stored hash; block tag fails | TAMPERED_CRYPTO (CRITICAL_MULTI_LAYER if the edit also breaks Layer 1) |
| Reorder blocks | INDEX + LINK + HMAC faults, head root | TAMPERED_CRYPTO |
| Delete a block | LINK on the next block, HEAD_COUNT / HEAD_ROOT | TAMPERED_CRYPTO |
| Cut the end off the chain | HEAD_COUNT, HEAD_ROOT (stored head) | TAMPERED_CRYPTO |
| Cut the end off and recompute count and root | HEAD_TAG (needs the key) | TAMPERED_CRYPTO |
| Replace the genesis tag | POLICY_LOCK, block 0 link | TAMPERED_CRYPTO |
| ATK-12 full rebuild with another key | every block HMAC, genesis, head tag | TAMPERED_CRYPTO |
| ATK-14 loosen thresholds in the stored policy | policy digest is inside every tag: POLICY_LOCK + all HMAC | TAMPERED_CRYPTO |
| ATK-14 loosen thresholds and re-sign with another key | pinned policy digest (`expected_policy_digest` / `--expect-policy`) | TAMPERED_CRYPTO (POLICY_PIN) |
| ATK-14 mutate the policy object in memory | genesis re-check before every ingest (refuses), POLICY_LOCK on verify | refused / TAMPERED_CRYPTO |
| Change bytes of a FLUX envelope | CRC-32 (FLX2) or HMAC-SHA256 (FLX3) | FLUX CRC_MISMATCH / AUTH_FAILED |
| Strip the signature from a signed envelope | verifier with a FLUX key requires FLX3 | FLUX AUTH_REQUIRED |
| Feed NaN, infinity, out-of-range or constant data | Layer 1 | CORRUPTED_NUMERIC, not stored |
| Feed well-formed but shifted, spiky or collapsed data | Layer 2 | DRIFT_OR_POISONED (quarantined) / COLLAPSE_WARNING |

## What is not detected

- **Rollback of the whole file** to an older genuine version. Anchor the head (count, root, head tag)
  outside the writer's control, for example in a separate log, a ticket, or a public post.
- **Forgery by a key holder.** HMAC is symmetric; there are no public-key signatures in 1.0.
- **Poisoned calibration.** If the first `baseline_blocks` trusted blocks are already bad, Layer 2 learns
  the bad baseline. Calibrate on data you have reviewed.
- **Small or slow statistical changes** below the thresholds (see the detection table in the README).
- **Side channels.** Tag comparisons are constant-time; nothing else has been hardened against timing or
  power analysis.

## Cryptography

HMAC-SHA256 (RFC 2104, checked against all RFC 4231 cases), SHA-256 (FIPS 180-4), RFC 6962 Merkle trees
with leaf/node domain separation, and separate domain strings for genesis, block and head tags. Python
uses the standard library (`hashlib`, `hmac`); Rust uses the zero-dependency implementation vendored
from FLUX. These are symmetric primitives; KEYSTONE13 makes no post-quantum or public-key claims.
No third-party security audit has been done.

## Reporting

Please report security issues privately to the author (Michael L. McKnight, ML Innovations Research Lab)
before opening a public issue.
