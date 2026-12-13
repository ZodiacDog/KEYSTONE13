# Measured results

Recorded 2026-12-13 on an 8-vCPU Intel Xeon VM (Linux x86_64), Python 3.13.5, Rust 1.85.1 (release, LTO).
Single run each; no numbers here are estimated or adjusted. Re-run on your own hardware:

```bash
keystone13 benchmark --blocks 2000 --dim 256 --repeat 3 --rust rust/target/release/keystone13-rs
python benchmarks/false_positive.py --seeds 30
```

## Throughput and FLUX envelope sizes

```
KEYSTONE13 1.0.0 benchmark · 2000 blocks x 256 float64 (4.10 MB payload) · best of 3 · Python 3.13.5 · x86_64

backend              operation        blocks/s       MB/s
python-pure          ingest              7,578      15.52
python-pure          verify              8,534      17.48
python-pure          summarize          11,271      23.08
python-pure          pack_srle          14,838      30.39
python-pure          unpack_srle        27,405      56.12
python+rust-ctypes   ingest             20,200      41.37
python+rust-ctypes   verify             27,588      56.50
python+rust-ctypes   summarize          51,102     104.66
python+rust-ctypes   pack_srle          14,335      29.36
python+rust-ctypes   unpack_srle        12,838      26.29
rust-native          ingest             45,761      93.72
rust-native          verify             48,251      98.82
rust-native          summarize         108,899     223.03
rust-native          pack_srle          73,216     149.95
rust-native          unpack_srle       226,470     463.81

FLUX envelope (400 blocks)   raw bytes   k13-srle1   ratio  zlib-6 ref
gaussian_float64               881,009     873,704  1.008x      1.041x
float32_widened                881,009     568,056  1.551x      1.845x
integer_counts                 881,009     277,752  3.172x      3.776x
```

Notes: "python+rust-ctypes" moves the per-block statistics into Rust; hashing, HMAC and bookkeeping stay in
Python, which is why ingest gains less than summarize. Packing and unpacking through ctypes is not faster
than Python's own regex/bytes code for this codec, so the Python package only uses the native codec when
asked. The zlib column compresses the raw payload with zlib level 6 for reference; KEYSTONE13 does not use
zlib.

## Layer 2 false positives and detection (synthetic, approximately normal data)

```
default policy, 30 seeds, 400-block clean streams (synthetic, approximately normal)
dim   16: false positives 19/11040 = 0.17%
           mean_shift         0.1: 0%  0.25: 0%  0.5: 0%  1.0: 20%
           spread_scale       0.2: 97%  0.5: 0%  1.5: 30%  2.0: 83%
           single_outlier     6.0: 77%  10.0: 100%  20.0: 100%
dim   64: false positives 8/11040 = 0.07%
           mean_shift         0.1: 0%  0.25: 7%  0.5: 30%  1.0: 100%
           spread_scale       0.2: 100%  0.5: 93%  1.5: 80%  2.0: 100%
           single_outlier     6.0: 100%  10.0: 100%  20.0: 100%
dim  256: false positives 5/11040 = 0.05%
           mean_shift         0.1: 0%  0.25: 30%  0.5: 100%  1.0: 100%
           spread_scale       0.2: 100%  0.5: 100%  1.5: 100%  2.0: 100%
           single_outlier     6.0: 100%  10.0: 100%  20.0: 100%
```

Rows show the share of single altered blocks flagged after calibration: mean shift by the given number
of standard deviations, spread multiplied by the given factor, or one value replaced by the given
outlier. A false positive is any clean post-calibration block that was not VERIFIED.
