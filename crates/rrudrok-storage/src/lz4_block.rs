//! Pure safe-Rust LZ4 raw block compressor and decompressor (zero `unsafe`, zero external crate).

use anyhow::{bail, ensure, Result};

const HASH_BITS: usize = 14;
const HASH_SIZE: usize = 1 << HASH_BITS;
const MIN_MATCH: usize = 4;
const LAST_LITERALS: usize = 5;
const MF_LIMIT: usize = 12;

#[inline]
fn hash4(v: u32) -> usize {
    (v.wrapping_mul(2_654_435_761) >> (32 - HASH_BITS)) as usize
}

#[inline]
fn read_u32_le(src: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([src[i], src[i + 1], src[i + 2], src[i + 3]])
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
    let mut table = vec![0u32; HASH_SIZE];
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
                // Verify we haven't collided on index 0 unless src[0..4] truly matches
                let mut mlen = MIN_MATCH;
                while ip + mlen < match_limit && src[cand + mlen] == src[ip + mlen] {
                    mlen += 1;
                }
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
            let mut mlen = MIN_MATCH;
            while ip + mlen < match_limit && src[mlen] == src[ip + mlen] {
                mlen += 1;
            }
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
        ip += 1;
    }

    let last_lit = src.len() - anchor;
    out.push((last_lit.min(15) as u8) << 4);
    if last_lit >= 15 {
        push_len(&mut out, last_lit - 15);
    }
    out.extend_from_slice(&src[anchor..]);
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
        for raw in [
            b"".as_slice(),
            b"abc",
            b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            &[0x12u8; 4096],
            &(0u8..=255).cycle().take(16_384).collect::<Vec<_>>(),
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
