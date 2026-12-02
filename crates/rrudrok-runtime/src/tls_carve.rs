//! Runtime-agnostic TLS key-schedule, OpenSSL/rustls ChaCha20 state, and residual TLS record carving.

use crate::EvidenceRecordItem;
use rrudrok_core::elf_core::{ElfCore, PodTarget};
use rrudrok_core::tls_crypto::{
    carve_tls_ciphertext_records, scan_aes_key_schedules, CarvedChaChaCandidate,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

const MAX_WRITABLE_SCAN_BYTES: usize = 256 * 1024 * 1024;
const MAX_AES_KEYS_PER_CORE: usize = 64;
const MAX_NEIGHBORHOODS_PER_KEY: usize = 4;
const MAX_CHACHA_PER_CORE: usize = 96;
const MAX_PRE_READ_CHACHA_KEYS: usize = 8;
const MAX_STANDALONE_IVS_PER_CORE: usize = 32;
const MAX_RESIDUAL_RECORDS_PER_CORE: usize = 48;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CarvedAesKeyEntry {
    pub key_hex: String,
    pub word_swapped: bool,
    pub neighborhoods_hex: Vec<String>,
    #[serde(default)]
    pub iv_candidates_hex: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeTlsMaterial {
    pub target_id: String,
    pub aes_schedules: Vec<CarvedAesKeyEntry>,
    pub chacha_candidates: Vec<CarvedChaChaCandidate>,
    pub residual_records_hex: Vec<String>,
}

#[inline]
fn read_u64_le(buf: &[u8], off: usize) -> Option<u64> {
    let s = buf.get(off..off + 8)?;
    Some(u64::from_le_bytes(s.try_into().ok()?))
}

#[inline]
fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let s = buf.get(off..off + 4)?;
    Some(u32::from_le_bytes(s.try_into().ok()?))
}

#[inline]
fn in_ranges(addr: u64, ranges: &[(u64, u64)]) -> bool {
    ranges.iter().any(|&(lo, hi)| addr >= lo && addr < hi)
}

pub fn looks_high_entropy_key(bytes: &[u8]) -> bool {
    if bytes.len() != 32 || bytes.chunks_exact(4).any(|w| w == [0, 0, 0, 0]) {
        return false;
    }
    let mut seen = [false; 256];
    let mut distinct = 0usize;
    let mut ascii_cnt = 0usize;
    let mut zeros = 0usize;
    let mut ffs = 0usize;
    for &b in bytes {
        if !seen[b as usize] {
            seen[b as usize] = true;
            distinct += 1;
        }
        if (0x20..=0x7e).contains(&b) || b == b'\n' || b == b'\r' || b == b'\t' {
            ascii_cnt += 1;
        }
        if b == 0 {
            zeros += 1;
        } else if b == 0xff {
            ffs += 1;
        }
    }
    distinct >= 16 && ascii_cnt <= 26 && zeros <= 2 && ffs <= 2
}

fn looks_like_ciphertext(payload: &[u8]) -> bool {
    if payload.len() < 17 {
        return false;
    }
    let sample = &payload[..payload.len().min(256)];
    let mut ascii_cnt = 0usize;
    let mut zero_cnt = 0usize;
    for &b in sample {
        if (0x20..=0x7e).contains(&b) || b == b'\n' || b == b'\r' || b == b'\t' {
            ascii_cnt += 1;
        } else if b == 0 {
            zero_cnt += 1;
        }
    }
    ascii_cnt * 10 <= sample.len() * 8 && zero_cnt * 2 <= sample.len()
}

fn looks_plausible_tls_iv(b: &[u8]) -> bool {
    if b.len() != 12 {
        return false;
    }
    let mut seen = [false; 256];
    let mut distinct = 0usize;
    let mut zeros = 0usize;
    let mut ffs = 0usize;
    for &x in b {
        if !seen[x as usize] {
            seen[x as usize] = true;
            distinct += 1;
        }
        if x == 0 {
            zeros += 1;
        } else if x == 0xff {
            ffs += 1;
        }
    }
    zeros <= 3 && ffs <= 3 && distinct >= 6
}

fn looks_strict_standalone_iv(b: &[u8]) -> bool {
    if b.len() != 12 {
        return false;
    }
    let mut seen = [false; 256];
    let mut distinct = 0usize;
    let mut zeros = 0usize;
    let mut ffs = 0usize;
    let mut ascii_cnt = 0usize;
    for &x in b {
        if !seen[x as usize] {
            seen[x as usize] = true;
            distinct += 1;
        }
        if x == 0 {
            zeros += 1;
        } else if x == 0xff {
            ffs += 1;
        }
        if (0x20..=0x7e).contains(&x) {
            ascii_cnt += 1;
        }
    }
    zeros <= 1 && ffs <= 1 && distinct >= 8 && ascii_cnt <= 6
}

fn scan_openssl_standalone_ivs_in_slice(
    slice: &[u8],
    seen: &mut HashSet<[u8; 12]>,
    out: &mut Vec<[u8; 12]>,
) {
    if slice.len() < 32 || out.len() >= MAX_STANDALONE_IVS_PER_CORE {
        return;
    }
    let mut p = 8usize;
    while p + 24 <= slice.len() && out.len() < MAX_STANDALONE_IVS_PER_CORE {
        if let Some(hdr) = read_u64_le(slice, p - 8) {
            if (hdr & !7) == 0x20
                && slice.get(p + 12..p + 24) == Some(&[0u8; 12])
                && looks_strict_standalone_iv(&slice[p..p + 12])
            {
                if let Ok(iv) = <[u8; 12]>::try_from(&slice[p..p + 12]) {
                    if seen.insert(iv) {
                        out.push(iv);
                    }
                    p += 24;
                    continue;
                }
            }
        }
        p += 8;
    }
}

fn scan_openssl_chacha_in_slice(
    slice: &[u8],
    crypto_ptr_ranges: &[(u64, u64)],
    seen_pairs: &mut HashSet<([u8; 32], [u8; 12])>,
    out: &mut Vec<CarvedChaChaCandidate>,
    pre_read_keys: &mut Vec<[u8; 32]>,
) {
    if slice.len() < 72 || crypto_ptr_ranges.is_empty() || out.len() >= MAX_CHACHA_PER_CORE {
        return;
    }
    let mut off = 24usize;
    while off + 48 <= slice.len() && out.len() < MAX_CHACHA_PER_CORE {
        // Check counter field at +32..+36 (chunk block counter <= 1024) and plausible 12B IV at +36..+48
        if let (Some(ctr), Some(nonce)) =
            (read_u32_le(slice, off + 32), slice.get(off + 36..off + 48))
        {
            if ctr <= 1024 && looks_plausible_tls_iv(nonce) {
                let ptr_window_hit = [16usize, 24, 32]
                    .iter()
                    .filter_map(|&d| off.checked_sub(d))
                    .any(|p_off| {
                        read_u64_le(slice, p_off)
                            .is_some_and(|ptr| in_ranges(ptr, crypto_ptr_ranges))
                    });
                if ptr_window_hit {
                    let key_slice = &slice[off..off + 32];
                    if looks_high_entropy_key(key_slice) {
                        if let (Ok(k), Ok(n)) =
                            (<[u8; 32]>::try_from(key_slice), <[u8; 12]>::try_from(nonce))
                        {
                            if seen_pairs.insert((k, n)) {
                                out.push(CarvedChaChaCandidate {
                                    key: k,
                                    nonce_sample: n,
                                    basis: "openssl_chacha_struct".to_string(),
                                });
                            }
                            off += 48;
                            continue;
                        }
                    }
                }
            }
        }
        // OpenSSL 3 pre-SSL_read() RX EVP_CIPHER_CTX keeps key populated while ctr+iv(+32..+48) stay zeroed
        if pre_read_keys.len() < MAX_PRE_READ_CHACHA_KEYS
            && slice.get(off - 16..off) == Some(&[0u8; 16])
            && slice.get(off + 32..off + 48) == Some(&[0u8; 16])
            && read_u64_le(slice, off - 24).is_some_and(|ptr| in_ranges(ptr, crypto_ptr_ranges))
        {
            let key_slice = &slice[off..off + 32];
            if looks_high_entropy_key(key_slice) {
                if let Ok(k) = <[u8; 32]>::try_from(key_slice) {
                    if !pre_read_keys.contains(&k) {
                        pre_read_keys.push(k);
                    }
                    off += 48;
                    continue;
                }
            }
        }
        off += 8;
    }
}

fn looks_plausible_iv_16(b: &[u8]) -> bool {
    if b.len() != 16 {
        return false;
    }
    let mut seen = [false; 256];
    let mut distinct = 0usize;
    let mut zeros = 0usize;
    let mut ffs = 0usize;
    let mut ascii_cnt = 0usize;
    for &x in b {
        if !seen[x as usize] {
            seen[x as usize] = true;
            distinct += 1;
        }
        if x == 0 {
            zeros += 1;
        } else if x == 0xff {
            ffs += 1;
        }
        if (0x20..=0x7e).contains(&x) || x == b'\n' || x == b'\r' || x == b'\t' {
            ascii_cnt += 1;
        }
    }
    zeros <= 2 && ffs <= 2 && distinct >= 8 && ascii_cnt <= 10
}

fn scan_chacha20_state_blocks_in_slice(
    slice: &[u8],
    seen_pairs: &mut HashSet<([u8; 32], [u8; 12])>,
    out: &mut Vec<CarvedChaChaCandidate>,
) {
    const SIGMA: &[u8; 16] = b"expand 32-byte k";
    if slice.len() < 64 || out.len() >= MAX_CHACHA_PER_CORE {
        return;
    }
    let mut off = 0usize;
    while off + 64 <= slice.len() && out.len() < MAX_CHACHA_PER_CORE {
        if &slice[off..off + 16] == SIGMA {
            let key_slice = &slice[off + 16..off + 48];
            let ctr = read_u32_le(slice, off + 48).unwrap_or(u32::MAX);
            let nonce_slice = &slice[off + 52..off + 64];
            if ctr <= 1_048_576
                && looks_high_entropy_key(key_slice)
                && nonce_slice.iter().any(|&b| b != 0)
            {
                if let (Ok(k), Ok(n)) = (
                    <[u8; 32]>::try_from(key_slice),
                    <[u8; 12]>::try_from(nonce_slice),
                ) {
                    if seen_pairs.insert((k, n)) {
                        out.push(CarvedChaChaCandidate {
                            key: k,
                            nonce_sample: n,
                            basis: "chacha20_state_matrix".to_string(),
                        });
                    }
                    off += 64;
                    continue;
                }
            }
        }
        off += 4;
    }
}

fn scan_salsa20_state_blocks_in_slice(
    slice: &[u8],
    seen_pairs: &mut HashSet<([u8; 32], [u8; 12])>,
    out: &mut Vec<CarvedChaChaCandidate>,
) {
    if slice.len() < 64 || out.len() >= MAX_CHACHA_PER_CORE {
        return;
    }
    let mut off = 0usize;
    while off + 64 <= slice.len() && out.len() < MAX_CHACHA_PER_CORE {
        if &slice[off..off + 4] == b"expa"
            && &slice[off + 20..off + 24] == b"nd 3"
            && &slice[off + 40..off + 44] == b"2-by"
            && &slice[off + 60..off + 64] == b"te k"
        {
            let mut key = [0u8; 32];
            key[..16].copy_from_slice(&slice[off + 4..off + 20]);
            key[16..32].copy_from_slice(&slice[off + 44..off + 60]);
            let ctr = read_u32_le(slice, off + 32).unwrap_or(u32::MAX);
            let nonce8 = &slice[off + 24..off + 32];
            if ctr <= 1_048_576 && looks_high_entropy_key(&key) && nonce8.iter().any(|&b| b != 0) {
                let mut nonce12 = [0u8; 12];
                nonce12[..8].copy_from_slice(nonce8);
                if seen_pairs.insert((key, nonce12)) {
                    out.push(CarvedChaChaCandidate {
                        key,
                        nonce_sample: nonce12,
                        basis: "salsa20_state_matrix".to_string(),
                    });
                }
                off += 64;
                continue;
            }
        }
        off += 4;
    }
}

fn scan_rustls_chacha_in_slice(
    core: &ElfCore,
    slice: &[u8],
    writable_ranges: &[(u64, u64)],
    ro_file_ranges: &[(u64, u64)],
    exec_ranges: &[(u64, u64)],
    seen_pairs: &mut HashSet<([u8; 32], [u8; 12])>,
    out: &mut Vec<CarvedChaChaCandidate>,
) {
    if slice.len() < 16 || ro_file_ranges.is_empty() || exec_ranges.is_empty() {
        return;
    }
    let mut visited_objs: HashSet<u64> = HashSet::new();
    let mut off = 0usize;
    while off + 16 <= slice.len() && out.len() < MAX_CHACHA_PER_CORE {
        let Some(data_ptr) = read_u64_le(slice, off) else {
            break;
        };
        let Some(vtable_ptr) = read_u64_le(slice, off + 8) else {
            break;
        };
        if (data_ptr & 7) == 0
            && (vtable_ptr & 7) == 0
            && in_ranges(data_ptr, writable_ranges)
            && in_ranges(vtable_ptr, ro_file_ranges)
        {
            if let Some(vt) = core.slice_virt(vtable_ptr, 32) {
                if let (Some(drop_fn), Some(size), Some(align), Some(fn0)) = (
                    read_u64_le(vt, 0),
                    read_u64_le(vt, 8),
                    read_u64_le(vt, 16),
                    read_u64_le(vt, 24),
                ) {
                    let valid_vt = matches!(align, 4 | 8)
                        && (44..=160).contains(&size)
                        && size % align == 0
                        && in_ranges(fn0, exec_ranges)
                        && (drop_fn == 0 || in_ranges(drop_fn, exec_ranges));
                    if valid_vt && visited_objs.insert(data_ptr) {
                        if let Some(obj) = core.slice_virt(data_ptr, size as usize) {
                            extract_rustls_key_iv_pairs(obj, seen_pairs, out);
                        }
                    }
                }
            }
        }
        off += 8;
    }
}

fn extract_rustls_key_iv_pairs(
    obj: &[u8],
    seen_pairs: &mut HashSet<([u8; 32], [u8; 12])>,
    out: &mut Vec<CarvedChaChaCandidate>,
) {
    if obj.len() < 44 {
        return;
    }
    for i in [0usize, 4, 8] {
        if i + 44 > obj.len() || out.len() >= MAX_CHACHA_PER_CORE {
            break;
        }
        let mut matched_here = false;
        // Layout A: [key: 32B, iv: 12B]
        let (k_a, iv_a) = (&obj[i..i + 32], &obj[i + 32..i + 44]);
        if looks_plausible_tls_iv(iv_a) && looks_high_entropy_key(k_a) {
            if let (Ok(k), Ok(n)) = (<[u8; 32]>::try_from(k_a), <[u8; 12]>::try_from(iv_a)) {
                if seen_pairs.insert((k, n)) {
                    out.push(CarvedChaChaCandidate {
                        key: k,
                        nonce_sample: n,
                        basis: "rustls_dyn_fixed_base_iv".to_string(),
                    });
                }
                matched_here = true;
            }
        }
        // Layout B: [iv: 12B, key: 32B]
        let (iv_b, k_b) = (&obj[i..i + 12], &obj[i + 12..i + 44]);
        if looks_plausible_tls_iv(iv_b) && looks_high_entropy_key(k_b) {
            if let (Ok(k), Ok(n)) = (<[u8; 32]>::try_from(k_b), <[u8; 12]>::try_from(iv_b)) {
                if seen_pairs.insert((k, n)) {
                    out.push(CarvedChaChaCandidate {
                        key: k,
                        nonce_sample: n,
                        basis: "rustls_dyn_fixed_base_iv".to_string(),
                    });
                }
                matched_here = true;
            }
        }
        if matched_here {
            break;
        }
    }
}

/// Scans writable ELF core segments for AES key schedules, OpenSSL/`rustls` ChaCha20
/// candidates, and framed residual TLS ciphertext records.
pub fn scan_core_tls_material_raw(target_id: &str, core: &ElfCore) -> Option<RuntimeTlsMaterial> {
    let mut writable_ranges: Vec<(u64, u64)> = Vec::new();
    let mut ro_file_ranges: Vec<(u64, u64)> = Vec::new();
    let mut exec_ranges: Vec<(u64, u64)> = Vec::new();
    let mut crypto_ptr_ranges: Vec<(u64, u64)> = Vec::new();

    for m in &core.mappings {
        if m.end <= m.start {
            continue;
        }
        if m.is_writable() {
            writable_ranges.push((m.start, m.end));
        }
        if m.is_executable() {
            exec_ranges.push((m.start, m.end));
        }
        if m.is_readable() && !m.is_executable() && !m.path.starts_with('[') && !m.path.is_empty() {
            ro_file_ranges.push((m.start, m.end));
        }
        let lower_path = m.path.to_ascii_lowercase();
        if (m.is_executable() || (m.is_readable() && !m.is_writable()))
            && (lower_path.contains("libcrypto") || lower_path.contains("libssl"))
        {
            crypto_ptr_ranges.push((m.start, m.end));
        }
    }
    if crypto_ptr_ranges.is_empty() {
        crypto_ptr_ranges = ro_file_ranges.clone();
        crypto_ptr_ranges.extend_from_slice(&exec_ranges);
    }

    let mut aes_map: HashMap<(String, bool), Vec<String>> = HashMap::new();
    let mut aes_iv_map: HashMap<(String, bool), Vec<String>> = HashMap::new();
    let mut aes_sched_addrs: Vec<(u64, String, bool)> = Vec::new();
    let mut aes_order: Vec<(String, bool)> = Vec::new();
    let mut chacha_candidates: Vec<CarvedChaChaCandidate> = Vec::new();
    let mut seen_chacha: HashSet<([u8; 32], [u8; 12])> = HashSet::new();
    let mut pre_read_chacha_keys: Vec<[u8; 32]> = Vec::new();
    let mut standalone_ivs: Vec<[u8; 12]> = Vec::new();
    let mut seen_standalone_ivs: HashSet<[u8; 12]> = HashSet::new();
    let mut residual_records_hex: Vec<String> = Vec::new();
    let mut seen_records: HashSet<Vec<u8>> = HashSet::new();

    let mut scanned_bytes = 0usize;
    for seg in &core.segments {
        if (seg.p_flags & 2) == 0 || seg.p_filesz < 48 {
            continue;
        }
        let remain = MAX_WRITABLE_SCAN_BYTES.saturating_sub(scanned_bytes);
        if remain < 48 {
            break;
        }
        let want = (seg.p_filesz as usize).min(remain);
        let slice_cow: std::borrow::Cow<'_, [u8]> =
            if let Some(s) = core.slice_virt(seg.p_vaddr, want) {
                std::borrow::Cow::Borrowed(s)
            } else if let Some(v) = core.read_virt(seg.p_vaddr, want) {
                std::borrow::Cow::Owned(v)
            } else {
                continue;
            };
        let slice: &[u8] = slice_cow.as_ref();
        scanned_bytes += slice.len();

        // 1. AES key schedules (BE & word-swapped LE, forward & Equivalent Inverse Cipher)
        for hit in scan_aes_key_schedules(slice) {
            let sched_len = match hit.key.len() {
                32 => 240,
                24 => 208,
                _ => 176,
            };
            let sched_va = seg.p_vaddr.saturating_add(hit.offset as u64);
            let nb_start = hit.offset.saturating_sub(768);
            let nb_end = (hit.offset + sched_len + 512).min(slice.len());
            let nb_hex = hex::encode(&slice[nb_start..nb_end]);

            let mut local_ivs: Vec<String> = Vec::new();
            let iv_windows = [
                hit.offset.saturating_sub(128)..hit.offset,
                (hit.offset + sched_len)..(hit.offset + sched_len + 128).min(slice.len()),
            ];
            for range in iv_windows {
                if range.end.saturating_sub(range.start) >= 16 {
                    let mut p = range.start;
                    while p + 16 <= range.end && local_ivs.len() < 4 {
                        if looks_plausible_iv_16(&slice[p..p + 16]) {
                            let h = hex::encode(&slice[p..p + 16]);
                            if !local_ivs.contains(&h) {
                                local_ivs.push(h);
                            }
                        }
                        p += 8;
                    }
                }
            }

            let mut variants = Vec::with_capacity(2);
            variants.push((hex::encode(&hit.key), hit.word_swapped));
            if hit.word_swapped && hit.offset + hit.key.len() <= slice.len() {
                let raw_hex = hex::encode(&slice[hit.offset..hit.offset + hit.key.len()]);
                if raw_hex != variants[0].0 {
                    variants.push((raw_hex, false));
                }
            }

            for pair in variants {
                if !aes_map.contains_key(&pair) {
                    if aes_order.len() >= MAX_AES_KEYS_PER_CORE {
                        continue;
                    }
                    aes_order.push(pair.clone());
                    aes_map.insert(pair.clone(), Vec::new());
                    aes_iv_map.insert(pair.clone(), Vec::new());
                }
                if aes_sched_addrs.len() < 128 {
                    aes_sched_addrs.push((sched_va, pair.0.clone(), pair.1));
                }
                if let Some(nbs) = aes_map.get_mut(&pair) {
                    if nbs.len() < MAX_NEIGHBORHOODS_PER_KEY && !nbs.contains(&nb_hex) {
                        nbs.push(nb_hex.clone());
                    }
                }
                if let Some(ivs) = aes_iv_map.get_mut(&pair) {
                    for h in &local_ivs {
                        if ivs.len() < 8 && !ivs.contains(h) {
                            ivs.push(h.clone());
                        }
                    }
                }
            }
        }

        // 2. ChaCha20/Salsa20 state matrices & TLS OpenSSL/BoringSSL/rustls ChaCha structs
        scan_chacha20_state_blocks_in_slice(slice, &mut seen_chacha, &mut chacha_candidates);
        scan_salsa20_state_blocks_in_slice(slice, &mut seen_chacha, &mut chacha_candidates);
        scan_openssl_chacha_in_slice(
            slice,
            &crypto_ptr_ranges,
            &mut seen_chacha,
            &mut chacha_candidates,
            &mut pre_read_chacha_keys,
        );
        scan_openssl_standalone_ivs_in_slice(slice, &mut seen_standalone_ivs, &mut standalone_ivs);
        scan_rustls_chacha_in_slice(
            core,
            slice,
            &writable_ranges,
            &ro_file_ranges,
            &exec_ranges,
            &mut seen_chacha,
            &mut chacha_candidates,
        );

        // 3. Framed residual TLS ciphertext records in writable heap/buffers
        if residual_records_hex.len() < MAX_RESIDUAL_RECORDS_PER_CORE {
            for (off, wire_len) in carve_tls_ciphertext_records(slice, 16) {
                if residual_records_hex.len() >= MAX_RESIDUAL_RECORDS_PER_CORE {
                    break;
                }
                let rec = &slice[off..off + wire_len];
                if looks_like_ciphertext(&rec[5..]) && seen_records.insert(rec.to_vec()) {
                    residual_records_hex.push(hex::encode(rec));
                }
            }
        }
    }

    // Attach OpenSSL `EVP_CIPHER_CTX` `oiv`/`iv` 16B buffers when `cipher_data` points near a carved AES key schedule
    if !aes_sched_addrs.is_empty() {
        let mut ptr_scanned = 0usize;
        for seg in &core.segments {
            if (seg.p_flags & 2) == 0 || seg.p_filesz < 96 {
                continue;
            }
            let remain = MAX_WRITABLE_SCAN_BYTES.saturating_sub(ptr_scanned);
            if remain < 96 {
                break;
            }
            let want = (seg.p_filesz as usize).min(remain);
            let Some(slice) = core.slice_virt(seg.p_vaddr, want) else {
                continue;
            };
            ptr_scanned += slice.len();
            let mut off = 80usize;
            while off + 8 <= slice.len() {
                if let Some(ptr) = read_u64_le(slice, off) {
                    for (sched_va, khex, swapped) in &aes_sched_addrs {
                        if ptr >= sched_va.saturating_sub(32) && ptr <= *sched_va {
                            for rel in [0x50usize, 0x40, 0x38] {
                                if let Some(iv_slice) =
                                    off.checked_sub(rel).and_then(|s| slice.get(s..s + 16))
                                {
                                    if looks_plausible_iv_16(iv_slice) {
                                        if let Some(ivs) =
                                            aes_iv_map.get_mut(&(khex.clone(), *swapped))
                                        {
                                            let h = hex::encode(iv_slice);
                                            if ivs.len() < 8 && !ivs.contains(&h) {
                                                ivs.push(h);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                off += 8;
            }
        }
    }

    if !standalone_ivs.is_empty() {
        'pair_pre_read: for &key in &pre_read_chacha_keys {
            for &iv in &standalone_ivs {
                if chacha_candidates.len() >= MAX_CHACHA_PER_CORE {
                    break 'pair_pre_read;
                }
                if seen_chacha.insert((key, iv)) {
                    chacha_candidates.push(CarvedChaChaCandidate {
                        key,
                        nonce_sample: iv,
                        basis: "openssl_chacha_pre_read".to_string(),
                    });
                }
            }
        }
    }

    if aes_order.is_empty() && chacha_candidates.is_empty() && residual_records_hex.is_empty() {
        return None;
    }

    let iv_pool_hex = if standalone_ivs.is_empty() {
        None
    } else {
        let mut pool = Vec::with_capacity(standalone_ivs.len() * 16);
        for iv in &standalone_ivs {
            pool.extend_from_slice(iv);
            pool.extend_from_slice(&[0u8; 4]);
        }
        Some(hex::encode(pool))
    };

    let aes_schedules = aes_order
        .into_iter()
        .filter_map(|(key_hex, word_swapped)| {
            let mut neighborhoods_hex = aes_map.remove(&(key_hex.clone(), word_swapped))?;
            let iv_candidates_hex = aes_iv_map
                .remove(&(key_hex.clone(), word_swapped))
                .unwrap_or_default();
            if let Some(ref pool) = iv_pool_hex {
                if !neighborhoods_hex.contains(pool) {
                    neighborhoods_hex.push(pool.clone());
                }
            }
            Some(CarvedAesKeyEntry {
                key_hex,
                word_swapped,
                neighborhoods_hex,
                iv_candidates_hex,
            })
        })
        .collect();

    Some(RuntimeTlsMaterial {
        target_id: target_id.to_string(),
        aes_schedules,
        chacha_candidates,
        residual_records_hex,
    })
}

pub fn scan_core_tls_material(target: &PodTarget, core: &ElfCore) -> Option<EvidenceRecordItem> {
    let mat = scan_core_tls_material_raw(&target.target_id, core)?;
    let prefix = format!("runtime:core:{}", target.target_id);
    let core_input_id = format!("core:{}", target.target_id);
    Some(EvidenceRecordItem {
        record_id: format!("{prefix}:tls_material"),
        target_id: target.target_id.clone(),
        input_id: core_input_id,
        kind: "runtime_tls_material".to_string(),
        detail_file: Some("runtime-state.json".to_string()),
        json_pointer: Some("/tls_material".to_string()),
        payload: serde_json::to_value(mat).ok()?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn carves_openssl_chacha_and_rustls_layout_candidates() {
        let key: [u8; 32] =
            hex::decode("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
                .unwrap()
                .try_into()
                .unwrap();
        let nonce: [u8; 12] = [0xaa, 0xbb, 0xcc, 0xdd, 1, 2, 3, 4, 5, 6, 7, 9];

        // 1. OpenSSL PROV_CHACHA20_POLY1305_CTX layout
        let mut mem = vec![0u8; 128];
        let crypto_ptr: u64 = 0x7f00_0010_1234;
        mem[0..8].copy_from_slice(&crypto_ptr.to_le_bytes()); // at off(24) - 24
        mem[24..56].copy_from_slice(&key);
        mem[56..60].copy_from_slice(&1u32.to_le_bytes());
        mem[60..72].copy_from_slice(&nonce);

        let mut seen = HashSet::new();
        let mut out = Vec::new();
        let mut pre_read = Vec::new();
        scan_openssl_chacha_in_slice(
            &mem,
            &[(0x7f00_0000_0000, 0x7f00_0020_0000)],
            &mut seen,
            &mut out,
            &mut pre_read,
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].key, key);
        assert_eq!(out[0].nonce_sample, nonce);
        assert_eq!(out[0].basis, "openssl_chacha_struct");
        assert!(pre_read.is_empty());

        // 1b. OpenSSL pre-SSL_read() RX key + 0x20 malloc IV chunk pairing
        let mut pre_mem = vec![0u8; 160];
        pre_mem[0..8].copy_from_slice(&crypto_ptr.to_le_bytes()); // off(24) - 24
        pre_mem[24..56].copy_from_slice(&key);
        pre_mem[88..96].copy_from_slice(&0x21u64.to_le_bytes()); // chunk header at p(96) - 8
        pre_mem[96..108].copy_from_slice(&nonce);
        pre_read.clear();
        out.clear();
        seen.clear();
        scan_openssl_chacha_in_slice(
            &pre_mem,
            &[(0x7f00_0000_0000, 0x7f00_0020_0000)],
            &mut seen,
            &mut out,
            &mut pre_read,
        );
        assert!(out.is_empty());
        assert_eq!(pre_read, vec![key]);
        let mut iv_seen = HashSet::new();
        let mut ivs = Vec::new();
        scan_openssl_standalone_ivs_in_slice(&pre_mem, &mut iv_seen, &mut ivs);
        assert_eq!(ivs, vec![nonce]);

        // 2. Rustls boxed decrypter layout ([iv(12), key(32)]) and ([key(32), iv(12)])
        let mut obj = vec![0u8; 56];
        obj[4..16].copy_from_slice(&nonce);
        obj[16..48].copy_from_slice(&key);
        seen.clear();
        out.clear();
        extract_rustls_key_iv_pairs(&obj, &mut seen, &mut out);
        assert!(!out.is_empty() && out.len() <= 2);
        assert!(out.iter().any(|c| c.key == key
            && c.nonce_sample == nonce
            && c.basis == "rustls_dyn_fixed_base_iv"));

        let mut obj2 = vec![0u8; 48];
        obj2[0..32].copy_from_slice(&key);
        obj2[32..44].copy_from_slice(&nonce);
        seen.clear();
        out.clear();
        extract_rustls_key_iv_pairs(&obj2, &mut seen, &mut out);
        assert!(!out.is_empty() && out.len() <= 2);
        assert!(out.iter().any(|c| c.key == key
            && c.nonce_sample == nonce
            && c.basis == "rustls_dyn_fixed_base_iv"));

        // 3. ChaCha20 `"expand 32-byte k"` state block matrix carving
        let mut cc_state = vec![0u8; 80];
        cc_state[8..24].copy_from_slice(b"expand 32-byte k");
        cc_state[24..56].copy_from_slice(&key);
        cc_state[56..60].copy_from_slice(&2u32.to_le_bytes());
        cc_state[60..72].copy_from_slice(&nonce);
        seen.clear();
        out.clear();
        scan_chacha20_state_blocks_in_slice(&cc_state, &mut seen, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].key, key);
        assert_eq!(out[0].nonce_sample, nonce);
        assert_eq!(out[0].basis, "chacha20_state_matrix");
    }
}
