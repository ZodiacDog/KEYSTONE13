// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab
// KEYSTONE13 · contributor: Korg (AI assistant)
//! C ABI for python/keystone13/native.py (ctypes). The only unsafe code in the crate lives here:
//! turning (pointer, length) pairs into slices and writing results through out-pointers. Every
//! entry point checks for null pointers and catches panics, so a panic never unwinds into C.
//!
//! Return values: 0 / a byte count on success; -1 null pointer or bad argument; -2 malformed
//! input; -3 output buffer too small; -4 Rust panicked.

use std::panic::{catch_unwind, AssertUnwindSafe};

use crate::codec;
use crate::stats::summarize;

pub const ABI_VERSION: u32 = 1;

#[no_mangle]
pub extern "C" fn k13_abi_version() -> u32 {
    ABI_VERSION
}

/// # Safety
/// `ptr` must point to `len` readable bytes (or be null with `len == 0`).
unsafe fn slice<'a, T>(ptr: *const T, len: usize) -> Option<&'a [T]> {
    if len == 0 {
        return Some(&[]);
    }
    if ptr.is_null() {
        return None;
    }
    // SAFETY: the caller guarantees ptr points to len valid, initialized elements.
    Some(unsafe { std::slice::from_raw_parts(ptr, len) })
}

/// # Safety
/// `ptr` must point to `len` writable elements.
unsafe fn slice_mut<'a, T>(ptr: *mut T, len: usize) -> Option<&'a mut [T]> {
    if ptr.is_null() {
        return None;
    }
    // SAFETY: the caller guarantees ptr points to len writable elements.
    Some(unsafe { std::slice::from_raw_parts_mut(ptr, len) })
}

/// Summarize `len` float64 values. Writes 5 counts (n, nan, posinf, neginf, out_of_bounds) and
/// 6 floats (min, max, mean, std, rms, spike_z).
///
/// # Safety
/// `values` must point to `len` doubles; `counts` to 5 u64; `floats` to 6 doubles.
#[no_mangle]
pub unsafe extern "C" fn k13_summarize(
    values: *const f64,
    len: usize,
    value_min: f64,
    value_max: f64,
    mad_floor: f64,
    counts: *mut u64,
    floats: *mut f64,
) -> i32 {
    let result = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: forwarded caller guarantees (see the function docs).
        let (Some(v), Some(c), Some(f)) = (unsafe { slice(values, len) }, unsafe { slice_mut(counts, 5) }, unsafe { slice_mut(floats, 6) }) else {
            return -1;
        };
        let s = summarize(v, value_min, value_max, mad_floor);
        c.copy_from_slice(&[s.n, s.nan, s.posinf, s.neginf, s.out_of_bounds]);
        f.copy_from_slice(&[s.minimum, s.maximum, s.mean, s.std, s.rms, s.spike_z]);
        0
    }));
    result.unwrap_or(-4)
}

#[no_mangle]
pub extern "C" fn k13_srle_bound(len: usize) -> usize {
    codec::bound(len)
}

fn write_out(data: &[u8], out: Option<&mut [u8]>) -> i64 {
    match out {
        None => -1,
        Some(o) if o.len() < data.len() => -3,
        Some(o) => {
            o[..data.len()].copy_from_slice(data);
            data.len() as i64
        }
    }
}

/// # Safety
/// `input` must point to `len` bytes and `out` to `cap` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn k13_srle_encode(input: *const u8, len: usize, out: *mut u8, cap: usize) -> i64 {
    catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: forwarded caller guarantees.
        let Some(data) = (unsafe { slice(input, len) }) else { return -1 };
        let Some(enc) = codec::srle_encode(data) else { return -2 };
        // SAFETY: forwarded caller guarantees.
        write_out(&enc, unsafe { slice_mut(out, cap) })
    }))
    .unwrap_or(-4)
}

/// Decode exactly `expected` bytes into `out` (which holds `expected` bytes).
///
/// # Safety
/// `input` must point to `len` bytes and `out` to `expected` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn k13_srle_decode(input: *const u8, len: usize, out: *mut u8, expected: usize) -> i64 {
    catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: forwarded caller guarantees.
        let Some(data) = (unsafe { slice(input, len) }) else { return -1 };
        let Some(dec) = codec::srle_decode(data, expected) else { return -2 };
        // SAFETY: forwarded caller guarantees.
        write_out(&dec, unsafe { slice_mut(out, expected.max(1)) })
    }))
    .unwrap_or(-4)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffi_round_trip() {
        let vals = [1.0f64, 2.0, 3.5, -1.0];
        let mut c = [0u64; 5];
        let mut f = [0f64; 6];
        // SAFETY: valid pointers to arrays of the documented sizes.
        let rc = unsafe { k13_summarize(vals.as_ptr(), vals.len(), -10.0, 10.0, 1e-12, c.as_mut_ptr(), f.as_mut_ptr()) };
        assert_eq!(rc, 0);
        assert_eq!(c[0], 4);
        assert_eq!(f[2], 1.375);
        // SAFETY: null pointers are rejected.
        assert_eq!(unsafe { k13_summarize(std::ptr::null(), 3, 0.0, 1.0, 1e-12, c.as_mut_ptr(), f.as_mut_ptr()) }, -1);
        let payload: Vec<u8> = (0..64u32).flat_map(|i| f64::from(i).to_le_bytes()).collect();
        let mut enc = vec![0u8; k13_srle_bound(payload.len())];
        // SAFETY: buffers sized as documented.
        let n = unsafe { k13_srle_encode(payload.as_ptr(), payload.len(), enc.as_mut_ptr(), enc.len()) };
        assert!(n > 0);
        let mut dec = vec![0u8; payload.len()];
        // SAFETY: buffers sized as documented.
        let m = unsafe { k13_srle_decode(enc.as_ptr(), n as usize, dec.as_mut_ptr(), dec.len()) };
        assert_eq!(m as usize, payload.len());
        assert_eq!(dec, payload);
        // SAFETY: buffers sized as documented; truncated input must fail cleanly.
        assert_eq!(unsafe { k13_srle_decode(enc.as_ptr(), 1, dec.as_mut_ptr(), dec.len()) }, -2);
    }
}
