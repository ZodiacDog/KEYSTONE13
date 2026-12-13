# Code Cleaner audit

Tool: Code Cleaner v2.0.0 (`code-cleaner hunt`, deterministic mode, no AI review), run 2026-12-13 over
`python scrawl scripts benchmarks tests rust/src rust/tests` (59 files, 532 functions).

```bash
code-cleaner hunt python scrawl scripts benchmarks tests rust/src rust/tests --fail-on proven
```

## Result: 0 proven bugs

The first run reported **1 proven bug**, which was fixed:

| Rule | Location | Finding | Fix |
|---|---|---|---|
| RS-TAINT-INDEX (CWE-129) | `rust/src/main.rs` `run` | `argv[1..]` sliced untrusted arguments | The slice was guarded by an earlier `argv.first()` check, so it could not panic, but the code now uses `argv.split_first()` so the guard and the slice are one expression. |

## Static warnings (81), reviewed

| Rule | Count | Assessment |
|---|---|---|
| CLEAN-COMPLEXITY / CLEAN-LONG-FUNCTION | 48 | Style: the FLUX decoders, verifier, Layer 2 assessment and CLI dispatchers are long by nature. Kept as straight-line code to keep the Python and Rust versions line-by-line comparable. |
| SC-CONFLICT-VERDICT | 8 | Model artefact. Code Cleaner treats SCRAWL inputs as booleans preset to 1; these programs read integer inputs through `compare_and_swap(Rn, expected=0, new=v)` lines between `@inputs-begin/@inputs-end`, so the sample values are the real inputs, not a conflict. |
| SC-SHADOWED-BRANCH / SC-UNREACHABLE | 24 | Same artefact: with boolean inputs the countdown comparisons for values 2..255 never run. On the real VM all 720 domain cases execute and agree with Python and Rust (`scrawl/check_scrawl.py`). |
| PY-UNCHECKED-RETURN | 1 | `os.replace()` returns `None`; nothing is discarded (atomic file save in `cli.py`). False positive. |
