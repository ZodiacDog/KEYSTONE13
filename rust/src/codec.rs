// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab
// KEYSTONE13 · contributor: Korg (AI assistant)
//! k13-srle1: byte-shuffle + run-length codec (identical bytes to python/keystone13/codec.py).

pub const MAX_RUN: usize = 130;
pub const MAX_LITERAL: usize = 128;

pub fn shuffle(data: &[u8]) -> Option<Vec<u8>> {
    if data.len() % 8 != 0 {
        return None;
    }
    let n = data.len() / 8;
    let mut out = vec![0u8; data.len()];
    for (i, chunk) in data.chunks_exact(8).enumerate() {
        for (p, &b) in chunk.iter().enumerate() {
            out[p * n + i] = b;
        }
    }
    Some(out)
}

pub fn unshuffle(data: &[u8]) -> Option<Vec<u8>> {
    if data.len() % 8 != 0 {
        return None;
    }
    let n = data.len() / 8;
    let mut out = vec![0u8; data.len()];
    for p in 0..8 {
        for i in 0..n {
            out[i * 8 + p] = data[p * n + i];
        }
    }
    Some(out)
}

fn literals(out: &mut Vec<u8>, chunk: &[u8]) {
    for part in chunk.chunks(MAX_LITERAL) {
        out.push((part.len() - 1) as u8);
        out.extend_from_slice(part);
    }
}

/// Worst case output size for input of length n.
pub fn bound(n: usize) -> usize {
    n + n / MAX_LITERAL + 1
}

pub fn rle_encode(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() / 2 + 16);
    let n = data.len();
    let mut pending = 0usize;
    let mut i = 0usize;
    while i < n {
        let b = data[i];
        let mut j = i + 1;
        while j < n && data[j] == b {
            j += 1;
        }
        let mut len = j - i;
        if len >= 3 {
            let mut start = i;
            while len >= 3 {
                let run = len.min(MAX_RUN);
                if pending < start {
                    literals(&mut out, &data[pending..start]);
                }
                out.push((0x80 + run - 3) as u8);
                out.push(b);
                start += run;
                len -= run;
                pending = start;
            }
        }
        i = j;
    }
    if pending < n {
        literals(&mut out, &data[pending..]);
    }
    out
}

pub fn rle_decode(data: &[u8], expected: usize) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(expected);
    let mut i = 0usize;
    while i < data.len() {
        let control = data[i] as usize;
        i += 1;
        if control < 0x80 {
            let count = control + 1;
            if i + count > data.len() {
                return None;
            }
            out.extend_from_slice(&data[i..i + count]);
            i += count;
        } else {
            if i >= data.len() {
                return None;
            }
            let count = control - 0x80 + 3;
            out.resize(out.len() + count, data[i]);
            i += 1;
        }
        if out.len() > expected {
            return None;
        }
    }
    (out.len() == expected).then_some(out)
}

pub fn srle_encode(payload: &[u8]) -> Option<Vec<u8>> {
    shuffle(payload).map(|s| rle_encode(&s))
}

pub fn srle_decode(data: &[u8], length: usize) -> Option<Vec<u8>> {
    if length % 8 != 0 {
        return None;
    }
    rle_decode(data, length).and_then(|d| unshuffle(&d))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_runs() {
        let data: Vec<u8> = (0..800u32).flat_map(|i| (f64::from(i) * 0.5).to_le_bytes()).collect();
        let enc = srle_encode(&data).unwrap();
        assert!(enc.len() < data.len());
        assert_eq!(srle_decode(&enc, data.len()).unwrap(), data);
        assert_eq!(rle_encode(&[7; 300]), vec![0xFF, 7, 0xFF, 7, 0x80 + 37, 7]);
        assert_eq!(rle_encode(&[1, 2, 2, 3]), vec![3, 1, 2, 2, 3]);
        assert_eq!(rle_encode(&[5; 131]), vec![0xFF, 5, 0, 5]);
        assert!(rle_decode(&[0x05, 1], 6).is_none());
        assert!(rle_decode(&[0x80], 3).is_none());
        assert!(rle_decode(&[0x80, 1], 2).is_none());
    }
}
