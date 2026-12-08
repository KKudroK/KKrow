//! Pure safe-Rust LZ4 raw block compressor and decompressor (zero `unsafe`, zero external crate).

use anyhow::{bail, ensure, Result};
use std::cell::RefCell;

const HASH_BITS: usize = 14;
const HASH_SIZE: usize = 1 << HASH_BITS;
const MIN_MATCH: usize = 4;
const LAST_LITERALS: usize = 5;
const MF_LIMIT: usize = 12;

thread_local! {
    static LZ4_HASH_TABLE: RefCell<Vec<u32>> = RefCell::new(vec![0u32; HASH_SIZE]);
}

#[inline]
fn hash4(v: u32) -> usize {
    (v.wrapping_mul(2_654_435_761) >> (32 - HASH_BITS)) as usize
}

#[inline]
fn read_u32_le(src: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([src[i], src[i + 1], src[i + 2], src[i + 3]])
}

#[inline]
fn read_u64_le(src: &[u8], i: usize) -> u64 {
    u64::from_le_bytes([
        src[i],
        src[i + 1],
        src[i + 2],
        src[i + 3],
        src[i + 4],
        src[i + 5],
        src[i + 6],
        src[i + 7],
    ])
}

#[inline]
fn match_len_fast(src: &[u8], cand: usize, ip: usize, match_limit: usize) -> usize {
    let mut mlen = MIN_MATCH;
    while ip + mlen + 8 <= match_limit {
        let diff = read_u64_le(src, cand + mlen) ^ read_u64_le(src, ip + mlen);
        if diff == 0 {
            mlen += 8;
        } else {
            return mlen + (diff.trailing_zeros() as usize >> 3);
        }
    }
    while ip + mlen < match_limit && src[cand + mlen] == src[ip + mlen] {
        mlen += 1;
    }
    mlen
}

fn push_len(out: &mut Vec<u8>, mut len: usize) {
    while len >= 255 {
        out.push(255);
        len -= 255;
    }
    out.push(len as u8);
}

/// Compress a raw memory/JSONL chunk into an LZ4 raw block (without frame header).
pub(crate) fn compress(src: &[u8]) -> Vec<u8> {
    if src.len() < MF_LIMIT {
        let mut out = Vec::with_capacity(src.len() + 2);
        let tok = (src.len().min(15) as u8) << 4;
        out.push(tok);
        if src.len() >= 15 {
            push_len(&mut out, src.len() - 15);
        }
        out.extend_from_slice(src);
        return out;
    }

    let mut out = Vec::with_capacity(src.len() / 2 + 16);
    LZ4_HASH_TABLE.with(|cell| {
        let mut table = cell.borrow_mut();
        table.fill(0);
        let mut anchor = 0usize;
        let mut ip = 1usize;
        let limit = src.len() - MF_LIMIT;
        let match_limit = src.len() - LAST_LITERALS;

        while ip <= limit {
            let cur = read_u32_le(src, ip);
            let h = hash4(cur);
            let cand = table[h] as usize;
            table[h] = ip as u32;

            if cand > anchor || (cand < ip && ip - cand <= 65535 && cand != 0) {
                if ip - cand <= 65535 && ip - cand > 0 && read_u32_le(src, cand) == cur {
                    let mlen = match_len_fast(src, cand, ip, match_limit);
                    let lit_len = ip - anchor;
                    let extra_match = mlen - MIN_MATCH;
                    let tok_lit = lit_len.min(15) as u8;
                    let tok_mat = extra_match.min(15) as u8;
                    out.push((tok_lit << 4) | tok_mat);
                    if lit_len >= 15 {
                        push_len(&mut out, lit_len - 15);
                    }
                    out.extend_from_slice(&src[anchor..ip]);
                    let offset = (ip - cand) as u16;
                    out.extend_from_slice(&offset.to_le_bytes());
                    if extra_match >= 15 {
                        push_len(&mut out, extra_match - 15);
                    }
                    ip += mlen;
                    anchor = ip;
                    continue;
                }
            } else if cand == 0 && ip <= 65535 && read_u32_le(src, 0) == cur && ip > anchor {
                let mlen = match_len_fast(src, 0, ip, match_limit);
                let lit_len = ip - anchor;
                let extra_match = mlen - MIN_MATCH;
                out.push(((lit_len.min(15) as u8) << 4) | (extra_match.min(15) as u8));
                if lit_len >= 15 {
                    push_len(&mut out, lit_len - 15);
                }
                out.extend_from_slice(&src[anchor..ip]);
                out.extend_from_slice(&(ip as u16).to_le_bytes());
                if extra_match >= 15 {
                    push_len(&mut out, extra_match - 15);
                }
                ip += mlen;
                anchor = ip;
                continue;
            }
            ip += 1 + ((ip - anchor) >> 6);
        }

        let last_lit = src.len() - anchor;
        out.push((last_lit.min(15) as u8) << 4);
        if last_lit >= 15 {
            push_len(&mut out, last_lit - 15);
        }
        out.extend_from_slice(&src[anchor..]);
    });
    out
}

/// Decompress an LZ4 raw block checking against expected `raw_len`.
pub(crate) fn decompress(src: &[u8], raw_len: usize) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(raw_len);
    let mut i = 0usize;
    while i < src.len() {
        let token = src[i];
        i += 1;

        let mut lit_len = (token >> 4) as usize;
        if lit_len == 15 {
            loop {
                ensure!(i < src.len(), "Truncated LZ4 literal length");
                let b = src[i];
                i += 1;
                lit_len = lit_len
                    .checked_add(b as usize)
                    .ok_or_else(|| anyhow::anyhow!("LZ4 literal overflow"))?;
                if b != 255 {
                    break;
                }
            }
        }
        ensure!(
            i.checked_add(lit_len).is_some_and(|e| e <= src.len()),
            "Truncated LZ4 literal payload"
        );
        ensure!(
            out.len().checked_add(lit_len).is_some_and(|e| e <= raw_len),
            "LZ4 output exceeds expected length"
        );
        out.extend_from_slice(&src[i..i + lit_len]);
        i += lit_len;
        if i == src.len() {
            break;
        }

        ensure!(i + 2 <= src.len(), "Truncated LZ4 match offset");
        let offset = u16::from_le_bytes([src[i], src[i + 1]]) as usize;
        i += 2;
        ensure!(
            offset > 0 && offset <= out.len(),
            "Invalid LZ4 match offset"
        );

        let mut match_len = (token & 0x0f) as usize + MIN_MATCH;
        if (token & 0x0f) == 15 {
            loop {
                ensure!(i < src.len(), "Truncated LZ4 match length");
                let b = src[i];
                i += 1;
                match_len = match_len
                    .checked_add(b as usize)
                    .ok_or_else(|| anyhow::anyhow!("LZ4 match length overflow"))?;
                if b != 255 {
                    break;
                }
            }
        }
        ensure!(
            out.len()
                .checked_add(match_len)
                .is_some_and(|e| e <= raw_len),
            "LZ4 match exceeds expected length"
        );
        for _ in 0..match_len {
            let b = out[out.len() - offset];
            out.push(b);
        }
    }
    if out.len() != raw_len {
        bail!("LZ4 decoded {} bytes, expected {}", out.len(), raw_len);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_various_patterns() {
        let mut lcg = 0x1234_5678_9abc_def0u64;
        let pseudo_random: Vec<u8> = (0..65_536)
            .map(|_| {
                lcg = lcg.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                (lcg >> 33) as u8
            })
            .collect();
        let mut mixed = vec![0x42u8; 4096];
        mixed.extend_from_slice(&pseudo_random[..8192]);
        mixed.extend_from_slice(&[0x42u8; 4096]);
        for raw in [
            b"".as_slice(),
            b"abc",
            b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            &[0x12u8; 4096],
            &(0u8..=255).cycle().take(16_384).collect::<Vec<_>>(),
            pseudo_random.as_slice(),
            mixed.as_slice(),
        ] {
            let c = compress(raw);
            let d = decompress(&c, raw.len()).unwrap();
            assert_eq!(d, raw);
        }
    }

    #[test]
    fn rejects_corrupt_lz4_offset() {
        assert!(decompress(&[0x10, b'a', 0x05, 0x00], 8).is_err());
    }
}
