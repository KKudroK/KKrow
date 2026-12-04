//! Pure-Rust NIST/RFC-tested TLS 1.2 and TLS 1.3 AEAD record decryption (`AES-128-GCM`,
//! `AES-256-GCM`, `ChaCha20-Poly1305`) for verified Go `crypto/tls` memory forensics.
//!
//! Only plaintexts whose 128-bit authentication tag verifies against the extracted symmetric key,
//! nonce/IV, sequence number, and TLS AAD are returned.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const MAX_TLS_CIPHERTEXT_RECORD_LEN: usize = 18_432; // Go crypto/tls maxCiphertext = 16384 + 2048
const MAX_STREAM_SCAN_BYTES: usize = 256 * 1024;
const MAX_AEAD_TRIALS_PER_STREAM: usize = 128;
const MAX_ANY_SEQ_TRIALS_PER_STREAM: usize = 2048;

#[rustfmt::skip]
const INV_SBOX: [u8; 256] = [
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsAeadMode {
    /// TLS 1.2 AES-GCM (`crypto/tls.prefixNonceAEAD`): 4B implicit prefix + 8B explicit nonce.
    PrefixNonceAesGcm,
    /// TLS 1.3 AES-GCM (`crypto/tls.xorNonceAEAD`): 12B `nonceMask` XOR big-endian `seq`.
    XorNonceAesGcm,
    /// TLS 1.2/1.3 ChaCha20-Poly1305 (`crypto/tls.xorNonceAEAD`): 12B `nonceMask` XOR `seq`.
    XorNonceChaCha20Poly1305,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsHalfConnState {
    pub tls_version: u16,
    pub cipher_suite: Option<u16>,
    pub mode: TlsAeadMode,
    /// Ordered candidate raw symmetric keys (e.g. direct `enc` bytes and word-swapped `enc` bytes).
    pub key_candidates: Vec<Vec<u8>>,
    /// 4-byte prefix for `PrefixNonceAesGcm`, or 12-byte mask for `xorNonceAEAD`.
    pub nonce_material: Vec<u8>,
    pub seq: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecryptedTlsRecord {
    pub record_offset: usize,
    pub record_wire_len: usize,
    pub outer_type: u8,
    pub inner_type: u8,
    pub matched_seq: u64,
    pub key_candidate_index: usize,
    pub tls_version: u16,
    pub aead_algorithm: String,
    pub plaintext: Vec<u8>,
}

pub fn cipher_suite_name(id: u16) -> Option<&'static str> {
    match id {
        0x1301 => Some("TLS_AES_128_GCM_SHA256"),
        0x1302 => Some("TLS_AES_256_GCM_SHA384"),
        0x1303 => Some("TLS_CHACHA20_POLY1305_SHA256"),
        0xc02b => Some("TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"),
        0xc02c => Some("TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"),
        0xc02f => Some("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"),
        0xc030 => Some("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"),
        0xcca8 => Some("TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"),
        0xcca9 => Some("TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"),
        0x009c => Some("TLS_RSA_WITH_AES_128_GCM_SHA256"),
        0x009d => Some("TLS_RSA_WITH_AES_256_GCM_SHA384"),
        _ => None,
    }
}

pub fn tls_version_label(vers: u16) -> &'static str {
    match vers {
        0x0301 => "TLS 1.0",
        0x0302 => "TLS 1.1",
        0x0303 => "TLS 1.2",
        0x0304 => "TLS 1.3",
        _ => "TLS (unknown version)",
    }
}

pub fn algorithm_name(mode: TlsAeadMode, key_len: usize) -> &'static str {
    match mode {
        TlsAeadMode::PrefixNonceAesGcm | TlsAeadMode::XorNonceAesGcm => match key_len {
            16 => "AES-128-GCM",
            24 => "AES-192-GCM",
            32 => "AES-256-GCM",
            _ => "AES-GCM",
        },
        TlsAeadMode::XorNonceChaCha20Poly1305 => "ChaCha20-Poly1305",
    }
}

fn ct_eq_16(a: &[u8; 16], b: &[u8]) -> bool {
    if b.len() != 16 {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

// ---------------------------------------------------------------------------
// FIPS 197 AES Forward Cipher (128 / 192 / 256-bit keys)
// ---------------------------------------------------------------------------

#[rustfmt::skip]
const SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

const RCON: [u8; 11] = [
    0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36,
];

#[inline]
fn xtime(x: u8) -> u8 {
    (x << 1) ^ if (x & 0x80) != 0 { 0x1b } else { 0 }
}

struct AesKey {
    nr: usize,
    rk: [u32; 60], // big-endian 32-bit words
}

impl AesKey {
    fn new(key: &[u8]) -> Option<Self> {
        let (nk, nr) = match key.len() {
            16 => (4usize, 10usize),
            24 => (6usize, 12usize),
            32 => (8usize, 14usize),
            _ => return None,
        };
        let mut rk = [0u32; 60];
        for (i, chunk) in key.chunks_exact(4).enumerate() {
            rk[i] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        let sub_word = |w: u32| -> u32 {
            u32::from_be_bytes([
                SBOX[((w >> 24) & 0xff) as usize],
                SBOX[((w >> 16) & 0xff) as usize],
                SBOX[((w >> 8) & 0xff) as usize],
                SBOX[(w & 0xff) as usize],
            ])
        };
        let total_words = 4 * (nr + 1);
        for i in nk..total_words {
            let mut temp = rk[i - 1];
            if i % nk == 0 {
                temp = sub_word(temp.rotate_left(8)) ^ ((RCON[i / nk] as u32) << 24);
            } else if nk > 6 && i % nk == 4 {
                temp = sub_word(temp);
            }
            rk[i] = rk[i - nk] ^ temp;
        }
        Some(Self { nr, rk })
    }

    fn encrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        let mut s = *block;
        let add_round_key = |st: &mut [u8; 16], w: &[u32]| {
            for (c, &word) in w.iter().take(4).enumerate() {
                let wb = word.to_be_bytes();
                st[c * 4] ^= wb[0];
                st[c * 4 + 1] ^= wb[1];
                st[c * 4 + 2] ^= wb[2];
                st[c * 4 + 3] ^= wb[3];
            }
        };

        add_round_key(&mut s, &self.rk[0..4]);

        for round in 1..=self.nr {
            for b in &mut s {
                *b = SBOX[*b as usize];
            }
            // ShiftRows on column-major 4x4 state
            let t1 = s[1];
            s[1] = s[5];
            s[5] = s[9];
            s[9] = s[13];
            s[13] = t1;

            s.swap(2, 10);
            s.swap(6, 14);

            let t3 = s[15];
            s[15] = s[11];
            s[11] = s[7];
            s[7] = s[3];
            s[3] = t3;

            if round < self.nr {
                for c in 0..4 {
                    let i = c * 4;
                    let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
                    let t = a0 ^ a1 ^ a2 ^ a3;
                    s[i] ^= t ^ xtime(a0 ^ a1);
                    s[i + 1] ^= t ^ xtime(a1 ^ a2);
                    s[i + 2] ^= t ^ xtime(a2 ^ a3);
                    s[i + 3] ^= t ^ xtime(a3 ^ a0);
                }
            }
            let base = round * 4;
            add_round_key(&mut s, &self.rk[base..base + 4]);
        }
        s
    }

    pub fn decrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        let mut s = *block;
        let add_round_key = |st: &mut [u8; 16], w: &[u32]| {
            for (c, &word) in w.iter().take(4).enumerate() {
                let wb = word.to_be_bytes();
                st[c * 4] ^= wb[0];
                st[c * 4 + 1] ^= wb[1];
                st[c * 4 + 2] ^= wb[2];
                st[c * 4 + 3] ^= wb[3];
            }
        };

        let last = self.nr * 4;
        add_round_key(&mut s, &self.rk[last..last + 4]);

        for round in (1..=self.nr).rev() {
            // InvShiftRows on column-major 4x4 state
            let t1 = s[13];
            s[13] = s[9];
            s[9] = s[5];
            s[5] = s[1];
            s[1] = t1;

            s.swap(2, 10);
            s.swap(6, 14);

            let t3 = s[3];
            s[3] = s[7];
            s[7] = s[11];
            s[11] = s[15];
            s[15] = t3;

            for b in &mut s {
                *b = INV_SBOX[*b as usize];
            }

            let base = (round - 1) * 4;
            add_round_key(&mut s, &self.rk[base..base + 4]);

            if round > 1 {
                for c in 0..4 {
                    let i = c * 4;
                    let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
                    let x02 = xtime(a0);
                    let x04 = xtime(x02);
                    let x08 = xtime(x04);
                    let x12 = xtime(a1);
                    let x14 = xtime(x12);
                    let x18 = xtime(x14);
                    let x22 = xtime(a2);
                    let x24 = xtime(x22);
                    let x28 = xtime(x24);
                    let x32 = xtime(a3);
                    let x34 = xtime(x32);
                    let x38 = xtime(x34);

                    let m9 = |a: u8, x8: u8| x8 ^ a;
                    let m11 = |a: u8, x2: u8, x8: u8| x8 ^ x2 ^ a;
                    let m13 = |a: u8, x4: u8, x8: u8| x8 ^ x4 ^ a;
                    let m14 = |x2: u8, x4: u8, x8: u8| x8 ^ x4 ^ x2;

                    s[i] = m14(x02, x04, x08) ^ m11(a1, x12, x18) ^ m13(a2, x24, x28) ^ m9(a3, x38);
                    s[i + 1] =
                        m9(a0, x08) ^ m14(x12, x14, x18) ^ m11(a2, x22, x28) ^ m13(a3, x34, x38);
                    s[i + 2] =
                        m13(a0, x04, x08) ^ m9(a1, x18) ^ m14(x22, x24, x28) ^ m11(a3, x32, x38);
                    s[i + 3] =
                        m11(a0, x02, x08) ^ m13(a1, x14, x18) ^ m9(a2, x28) ^ m14(x32, x34, x38);
                }
            }
        }
        s
    }

    pub fn encrypt_zero_block(&self) -> u128 {
        u128::from_be_bytes(self.encrypt_block(&[0u8; 16]))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CarvedAesSchedule {
    pub offset: usize,
    pub key: Vec<u8>,
    pub word_swapped: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SymmetricCipherKind {
    Aes128Gcm,
    Aes192Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
    XChaCha20Poly1305,
    XSalsa20Poly1305,
    Fernet,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedSymmetricPlaintext {
    pub cipher: String,
    pub layout: String,
    pub nonce: [u8; 12],
    pub plaintext: Vec<u8>,
    pub tag_verified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedFilePlaintext {
    pub cipher: String,
    pub layout: String,
    pub iv_or_nonce_hex: String,
    pub verification: String,
    pub plaintext: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CarvedChaChaCandidate {
    pub key: [u8; 32],
    pub nonce_sample: [u8; 12],
    pub basis: String,
}

#[inline]
fn aes_sub_word(w: u32) -> u32 {
    u32::from_be_bytes([
        SBOX[((w >> 24) & 0xff) as usize],
        SBOX[((w >> 16) & 0xff) as usize],
        SBOX[((w >> 8) & 0xff) as usize],
        SBOX[(w & 0xff) as usize],
    ])
}

#[inline]
fn read_u32_be_at(buf: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
fn read_u32_le_at(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
fn gf256_mul(mut a: u8, mut b: u8) -> u8 {
    let mut res = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            res ^= a;
        }
        a = xtime(a);
        b >>= 1;
    }
    res
}

/// Apply forward AES MixColumns to one 32-bit big-endian column word, inverting AESIMC (`InvMixColumns`).
#[inline]
fn mix_columns_word(w: u32) -> u32 {
    let [s0, s1, s2, s3] = w.to_be_bytes();
    let r0 = gf256_mul(2, s0) ^ gf256_mul(3, s1) ^ s2 ^ s3;
    let r1 = s0 ^ gf256_mul(2, s1) ^ gf256_mul(3, s2) ^ s3;
    let r2 = s0 ^ s1 ^ gf256_mul(2, s2) ^ gf256_mul(3, s3);
    let r3 = gf256_mul(3, s0) ^ s1 ^ s2 ^ gf256_mul(2, s3);
    u32::from_be_bytes([r0, r1, r2, r3])
}

#[inline]
fn aes_schedule_temp(prev_word: u32, i: usize, nk: usize) -> u32 {
    if i % nk == 0 {
        aes_sub_word(prev_word.rotate_left(8)) ^ ((RCON[i / nk] as u32) << 24)
    } else if nk > 6 && i % nk == 4 {
        aes_sub_word(prev_word)
    } else {
        prev_word
    }
}

/// Invert any `Nk` (4, 6, or 8) or more consecutive forward AES key-schedule words starting at
/// `start_word_idx` deterministically back to the raw 128/192/256-bit master key (`W[0..nk]`).
pub fn invert_aes_round_words_to_master_key(
    words: &[u32],
    start_word_idx: usize,
    nk: usize,
) -> Option<Vec<u8>> {
    let nr = match nk {
        4 => 10usize,
        6 => 12usize,
        8 => 14usize,
        _ => return None,
    };
    let total_words = 4 * (nr + 1);
    if words.len() < nk || start_word_idx.saturating_add(words.len()) > total_words {
        return None;
    }

    let mut rk = [0u32; 60];
    for (idx, &w) in words.iter().enumerate() {
        rk[start_word_idx + idx] = w;
    }

    // Step backward from `start_word_idx + nk - 1` down to `nk` using W[i - nk] = W[i] ^ f(i, W[i - 1])
    for i in (nk..(start_word_idx + nk)).rev() {
        let temp = aes_schedule_temp(rk[i - 1], i, nk);
        rk[i - nk] = rk[i] ^ temp;
    }

    let non_zero = rk[..nk].iter().filter(|&&w| w != 0).count();
    if non_zero < 2 {
        return None;
    }

    // Re-expand forward across the full supplied window to reject false positives.
    for i in nk..total_words {
        let temp = aes_schedule_temp(rk[i - 1], i, nk);
        let expected = rk[i - nk] ^ temp;
        if i >= start_word_idx && i < start_word_idx + words.len() {
            if expected != rk[i] {
                return None;
            }
        } else {
            rk[i] = expected;
        }
    }

    let mut key = Vec::with_capacity(nk * 4);
    for &w in &rk[..nk] {
        key.extend_from_slice(&w.to_be_bytes());
    }
    Some(key)
}

/// Recover the original 128/192/256-bit AES master key from an Equivalent Inverse Cipher (`dec`)
/// round-key schedule (e.g. Go `blockExpanded.dec`, OpenSSL decrypt `AES_KEY`, Rust `Aes*Dec`).
pub fn invert_aes_dec_schedule_to_master_key(dec_words: &[u32], nk: usize) -> Option<Vec<u8>> {
    let nr = match nk {
        4 => 10usize,
        6 => 12usize,
        8 => 14usize,
        _ => return None,
    };
    let total_words = 4 * (nr + 1);
    if dec_words.len() < total_words {
        return None;
    }

    let mut enc = [0u32; 60];
    // dec round 0 == enc round Nr; dec round Nr == enc round 0; interior rounds have InvMixColumns applied
    for r in 0..=nr {
        let enc_r = nr - r;
        let dec_base = r * 4;
        let enc_base = enc_r * 4;
        for c in 0..4 {
            let w = dec_words[dec_base + c];
            enc[enc_base + c] = if r == 0 || r == nr {
                w
            } else {
                mix_columns_word(w)
            };
        }
    }
    if verify_aes_schedule_words(nk, nr, |i| enc[i]) {
        let mut key = Vec::with_capacity(nk * 4);
        for &w in &enc[..nk] {
            key.extend_from_slice(&w.to_be_bytes());
        }
        return Some(key);
    }
    None
}

fn verify_aes_schedule_words<F: Fn(usize) -> u32>(nk: usize, nr: usize, word_at: F) -> bool {
    let mut non_zero = 0usize;
    for i in 0..nk {
        if word_at(i) != 0 {
            non_zero += 1;
        }
    }
    if non_zero < 2 {
        return false;
    }
    let total_words = 4 * (nr + 1);
    let mut rk = [0u32; 60];
    for (i, slot) in rk.iter_mut().enumerate().take(nk) {
        *slot = word_at(i);
    }
    for i in nk..total_words {
        let temp = aes_schedule_temp(rk[i - 1], i, nk);
        let expected = rk[i - nk] ^ temp;
        let actual = word_at(i);
        if expected != actual {
            return false;
        }
        rk[i] = actual;
    }
    true
}

/// Scans an arbitrary byte slice (4-byte aligned) for valid AES-128 (176 B), AES-192 (208 B),
/// and AES-256 (240 B) forward schedules, zeroed-head partial forward schedules, and Equivalent
/// Inverse Cipher (`dec`) schedules in both big-endian and little-endian host `u32` word orders.
pub fn scan_aes_key_schedules(buf: &[u8]) -> Vec<CarvedAesSchedule> {
    let mut out = Vec::new();
    if buf.len() < 176 {
        return out;
    }

    let mut seen: std::collections::HashSet<(usize, Vec<u8>, bool)> =
        std::collections::HashSet::new();
    let mut push_hit = |offset: usize, key: Vec<u8>, word_swapped: bool| {
        if seen.insert((offset, key.clone(), word_swapped)) {
            out.push(CarvedAesSchedule {
                offset,
                key,
                word_swapped,
            });
        }
    };

    let mut off = 0usize;
    while off + 176 <= buf.len() {
        // 1. AES-256 (240 B)
        if off + 240 <= buf.len() {
            // BE forward
            let mut found_be256 = false;
            let w1 = read_u32_be_at(buf, off + 4);
            let w8 = read_u32_be_at(buf, off + 32);
            let w9 = read_u32_be_at(buf, off + 36);
            if (w1 ^ w8) == w9 && w9 != 0 {
                let w2 = read_u32_be_at(buf, off + 8);
                let w10 = read_u32_be_at(buf, off + 40);
                if (w2 ^ w9) == w10
                    && verify_aes_schedule_words(8, 14, |i| read_u32_be_at(buf, off + i * 4))
                {
                    push_hit(off, buf[off..off + 32].to_vec(), false);
                    found_be256 = true;
                }
            }
            if !found_be256 {
                // Zeroed-head forward AES-256 BE: check W[9]^W[16] == W[17]
                let w9 = read_u32_be_at(buf, off + 36);
                let w16 = read_u32_be_at(buf, off + 64);
                let w17 = read_u32_be_at(buf, off + 68);
                if (w9 ^ w16) == w17 && w17 != 0 {
                    let words: Vec<u32> =
                        (8..60).map(|i| read_u32_be_at(buf, off + i * 4)).collect();
                    if let Some(k) = invert_aes_round_words_to_master_key(&words, 8, 8) {
                        push_hit(off, k, false);
                        found_be256 = true;
                    }
                }
            }
            if !found_be256 {
                // Tail round-key inversion for partially overwritten heads: W[44..60]
                let w45 = read_u32_be_at(buf, off + 45 * 4);
                let w52 = read_u32_be_at(buf, off + 52 * 4);
                let w53 = read_u32_be_at(buf, off + 53 * 4);
                if (w45 ^ w52) == w53 && w53 != 0 {
                    let w46 = read_u32_be_at(buf, off + 46 * 4);
                    let w54 = read_u32_be_at(buf, off + 54 * 4);
                    if (w46 ^ w53) == w54 {
                        let words: Vec<u32> =
                            (44..60).map(|i| read_u32_be_at(buf, off + i * 4)).collect();
                        if let Some(k) = invert_aes_round_words_to_master_key(&words, 44, 8) {
                            if AesKey::new(&k).is_some_and(|a| a.rk[44..60] == words[..]) {
                                push_hit(off, k, false);
                            }
                        }
                    }
                }
            }

            // LE word-swapped forward
            let mut found_le256 = false;
            let lw1 = read_u32_le_at(buf, off + 4);
            let lw8 = read_u32_le_at(buf, off + 32);
            let lw9 = read_u32_le_at(buf, off + 36);
            if (lw1 ^ lw8) == lw9 && lw9 != 0 {
                let lw2 = read_u32_le_at(buf, off + 8);
                let lw10 = read_u32_le_at(buf, off + 40);
                if (lw2 ^ lw9) == lw10
                    && verify_aes_schedule_words(8, 14, |i| read_u32_le_at(buf, off + i * 4))
                {
                    let mut k = Vec::with_capacity(32);
                    for i in 0..8 {
                        k.extend_from_slice(&read_u32_le_at(buf, off + i * 4).to_be_bytes());
                    }
                    push_hit(off, k, true);
                    found_le256 = true;
                }
            }
            if !found_le256 {
                let lw9 = read_u32_le_at(buf, off + 36);
                let lw16 = read_u32_le_at(buf, off + 64);
                let lw17 = read_u32_le_at(buf, off + 68);
                if (lw9 ^ lw16) == lw17 && lw17 != 0 {
                    let words: Vec<u32> =
                        (8..60).map(|i| read_u32_le_at(buf, off + i * 4)).collect();
                    if let Some(k) = invert_aes_round_words_to_master_key(&words, 8, 8) {
                        push_hit(off, k, true);
                        found_le256 = true;
                    }
                }
            }
            if !found_le256 {
                let lw45 = read_u32_le_at(buf, off + 45 * 4);
                let lw52 = read_u32_le_at(buf, off + 52 * 4);
                let lw53 = read_u32_le_at(buf, off + 53 * 4);
                if (lw45 ^ lw52) == lw53 && lw53 != 0 {
                    let lw46 = read_u32_le_at(buf, off + 46 * 4);
                    let lw54 = read_u32_le_at(buf, off + 54 * 4);
                    if (lw46 ^ lw53) == lw54 {
                        let words: Vec<u32> =
                            (44..60).map(|i| read_u32_le_at(buf, off + i * 4)).collect();
                        if let Some(k) = invert_aes_round_words_to_master_key(&words, 44, 8) {
                            if AesKey::new(&k).is_some_and(|a| a.rk[44..60] == words[..]) {
                                push_hit(off, k, true);
                            }
                        }
                    }
                }
            }

            // Equivalent Inverse Cipher (`dec`) AES-256 prefilter:
            // dec[0] == enc[56], dec[1] == enc[57], dec[4] == InvMixColumns(enc[52]) -> MixCol(dec[5]) ^ dec[1] == MixCol(dec[9])?
            // Simpler cheap prefilter: MixCol(dec[5]) ^ MixCol(dec[6])? Wait: enc[57] = enc[49] ^ enc[56] => enc[57]^enc[56] == enc[49] = MixCol(dec[9])!
            let d0 = read_u32_be_at(buf, off);
            let d1 = read_u32_be_at(buf, off + 4);
            let d9 = read_u32_be_at(buf, off + 36);
            if d1 != 0 && (d1 ^ d0) == mix_columns_word(d9) {
                let dec_words: Vec<u32> =
                    (0..60).map(|i| read_u32_be_at(buf, off + i * 4)).collect();
                if let Some(k) = invert_aes_dec_schedule_to_master_key(&dec_words, 8) {
                    push_hit(off, k, false);
                }
            }
            let ld0 = read_u32_le_at(buf, off);
            let ld1 = read_u32_le_at(buf, off + 4);
            let ld9 = read_u32_le_at(buf, off + 36);
            if ld1 != 0 && (ld1 ^ ld0) == mix_columns_word(ld9) {
                let dec_words: Vec<u32> =
                    (0..60).map(|i| read_u32_le_at(buf, off + i * 4)).collect();
                if let Some(k) = invert_aes_dec_schedule_to_master_key(&dec_words, 8) {
                    push_hit(off, k, true);
                }
            }
        }

        // 2. AES-192 (208 B)
        if off + 208 <= buf.len() {
            let w1 = read_u32_be_at(buf, off + 4);
            let w6 = read_u32_be_at(buf, off + 24);
            let w7 = read_u32_be_at(buf, off + 28);
            if (w1 ^ w6) == w7 && w7 != 0 {
                let w2 = read_u32_be_at(buf, off + 8);
                let w8 = read_u32_be_at(buf, off + 32);
                if (w2 ^ w7) == w8
                    && verify_aes_schedule_words(6, 12, |i| read_u32_be_at(buf, off + i * 4))
                {
                    push_hit(off, buf[off..off + 24].to_vec(), false);
                }
            }
            let lw1 = read_u32_le_at(buf, off + 4);
            let lw6 = read_u32_le_at(buf, off + 24);
            let lw7 = read_u32_le_at(buf, off + 28);
            if (lw1 ^ lw6) == lw7 && lw7 != 0 {
                let lw2 = read_u32_le_at(buf, off + 8);
                let lw8 = read_u32_le_at(buf, off + 32);
                if (lw2 ^ lw7) == lw8
                    && verify_aes_schedule_words(6, 12, |i| read_u32_le_at(buf, off + i * 4))
                {
                    let mut k = Vec::with_capacity(24);
                    for i in 0..6 {
                        k.extend_from_slice(&read_u32_le_at(buf, off + i * 4).to_be_bytes());
                    }
                    push_hit(off, k, true);
                }
            }
        }

        // 3. AES-128 (176 B)
        let mut found_be128 = false;
        let w1 = read_u32_be_at(buf, off + 4);
        let w4 = read_u32_be_at(buf, off + 16);
        let w5 = read_u32_be_at(buf, off + 20);
        if (w1 ^ w4) == w5 && w5 != 0 {
            let w2 = read_u32_be_at(buf, off + 8);
            let w6 = read_u32_be_at(buf, off + 24);
            if (w2 ^ w5) == w6
                && verify_aes_schedule_words(4, 10, |i| read_u32_be_at(buf, off + i * 4))
            {
                push_hit(off, buf[off..off + 16].to_vec(), false);
                found_be128 = true;
            }
        }
        if !found_be128 {
            // Zeroed-head forward AES-128 BE: W[5]^W[8] == W[9]
            let w5 = read_u32_be_at(buf, off + 20);
            let w8 = read_u32_be_at(buf, off + 32);
            let w9 = read_u32_be_at(buf, off + 36);
            if (w5 ^ w8) == w9 && w9 != 0 {
                let words: Vec<u32> = (4..44).map(|i| read_u32_be_at(buf, off + i * 4)).collect();
                if let Some(k) = invert_aes_round_words_to_master_key(&words, 4, 4) {
                    push_hit(off, k, false);
                    found_be128 = true;
                }
            }
        }
        if !found_be128 {
            // Tail round-key inversion for partially overwritten heads: W[28..44]
            let w29 = read_u32_be_at(buf, off + 29 * 4);
            let w32 = read_u32_be_at(buf, off + 32 * 4);
            let w33 = read_u32_be_at(buf, off + 33 * 4);
            if (w29 ^ w32) == w33 && w33 != 0 {
                let w30 = read_u32_be_at(buf, off + 30 * 4);
                let w34 = read_u32_be_at(buf, off + 34 * 4);
                if (w30 ^ w33) == w34 {
                    let words: Vec<u32> =
                        (28..44).map(|i| read_u32_be_at(buf, off + i * 4)).collect();
                    if let Some(k) = invert_aes_round_words_to_master_key(&words, 28, 4) {
                        if AesKey::new(&k).is_some_and(|a| a.rk[28..44] == words[..]) {
                            push_hit(off, k, false);
                        }
                    }
                }
            }
        }

        let mut found_le128 = false;
        let lw1 = read_u32_le_at(buf, off + 4);
        let lw4 = read_u32_le_at(buf, off + 16);
        let lw5 = read_u32_le_at(buf, off + 20);
        if (lw1 ^ lw4) == lw5 && lw5 != 0 {
            let lw2 = read_u32_le_at(buf, off + 8);
            let lw6 = read_u32_le_at(buf, off + 24);
            if (lw2 ^ lw5) == lw6
                && verify_aes_schedule_words(4, 10, |i| read_u32_le_at(buf, off + i * 4))
            {
                let mut k = Vec::with_capacity(16);
                for i in 0..4 {
                    k.extend_from_slice(&read_u32_le_at(buf, off + i * 4).to_be_bytes());
                }
                push_hit(off, k, true);
                found_le128 = true;
            }
        }
        if !found_le128 {
            let lw5 = read_u32_le_at(buf, off + 20);
            let lw8 = read_u32_le_at(buf, off + 32);
            let lw9 = read_u32_le_at(buf, off + 36);
            if (lw5 ^ lw8) == lw9 && lw9 != 0 {
                let words: Vec<u32> = (4..44).map(|i| read_u32_le_at(buf, off + i * 4)).collect();
                if let Some(k) = invert_aes_round_words_to_master_key(&words, 4, 4) {
                    push_hit(off, k, true);
                    found_le128 = true;
                }
            }
        }
        if !found_le128 {
            let lw29 = read_u32_le_at(buf, off + 29 * 4);
            let lw32 = read_u32_le_at(buf, off + 32 * 4);
            let lw33 = read_u32_le_at(buf, off + 33 * 4);
            if (lw29 ^ lw32) == lw33 && lw33 != 0 {
                let lw30 = read_u32_le_at(buf, off + 30 * 4);
                let lw34 = read_u32_le_at(buf, off + 34 * 4);
                if (lw30 ^ lw33) == lw34 {
                    let words: Vec<u32> =
                        (28..44).map(|i| read_u32_le_at(buf, off + i * 4)).collect();
                    if let Some(k) = invert_aes_round_words_to_master_key(&words, 28, 4) {
                        if AesKey::new(&k).is_some_and(|a| a.rk[28..44] == words[..]) {
                            push_hit(off, k, true);
                        }
                    }
                }
            }
        }

        // Equivalent Inverse Cipher (`dec`) AES-128: enc[41]^enc[40] == enc[37] = MixCol(dec[5])
        let d0 = read_u32_be_at(buf, off);
        let d1 = read_u32_be_at(buf, off + 4);
        let d5 = read_u32_be_at(buf, off + 20);
        if d1 != 0 && (d1 ^ d0) == mix_columns_word(d5) {
            let dec_words: Vec<u32> = (0..44).map(|i| read_u32_be_at(buf, off + i * 4)).collect();
            if let Some(k) = invert_aes_dec_schedule_to_master_key(&dec_words, 4) {
                push_hit(off, k, false);
            }
        }
        let ld0 = read_u32_le_at(buf, off);
        let ld1 = read_u32_le_at(buf, off + 4);
        let ld5 = read_u32_le_at(buf, off + 20);
        if ld1 != 0 && (ld1 ^ ld0) == mix_columns_word(ld5) {
            let dec_words: Vec<u32> = (0..44).map(|i| read_u32_le_at(buf, off + i * 4)).collect();
            if let Some(k) = invert_aes_dec_schedule_to_master_key(&dec_words, 4) {
                push_hit(off, k, true);
            }
        }

        off += 4;
    }

    out
}

/// Strictly tag-verified AEAD decryption for non-TLS encrypted files and custom wire blobs
/// (`nonce[12] || ciphertext || tag[16]`, or 4-byte length prefix + `nonce[12] || ct || tag[16]`).
pub fn try_decrypt_aead_blob_with_key(
    key: &[u8],
    cipher_kind: SymmetricCipherKind,
    raw: &[u8],
) -> Option<VerifiedSymmetricPlaintext> {
    let owned_gcm = matches!(
        cipher_kind,
        SymmetricCipherKind::Aes128Gcm
            | SymmetricCipherKind::Aes192Gcm
            | SymmetricCipherKind::Aes256Gcm
    )
    .then(|| AesGcmPreparedKey::new(key))
    .flatten();
    try_decrypt_aead_blob_with_prepared_key(key, owned_gcm.as_ref(), cipher_kind, raw)
}

/// Faster variant of `try_decrypt_aead_blob_with_key` that reuses a pre-expanded
/// `AesGcmPreparedKey` (key schedule + 8-bit Shoup GHASH table) across many buffers.
pub fn try_decrypt_aead_blob_with_prepared_key(
    key: &[u8],
    prepared_gcm: Option<&AesGcmPreparedKey>,
    cipher_kind: SymmetricCipherKind,
    raw: &[u8],
) -> Option<VerifiedSymmetricPlaintext> {
    let expected_key_len = match cipher_kind {
        SymmetricCipherKind::Aes128Gcm => 16,
        SymmetricCipherKind::Aes192Gcm => 24,
        SymmetricCipherKind::Aes256Gcm
        | SymmetricCipherKind::ChaCha20Poly1305
        | SymmetricCipherKind::XChaCha20Poly1305
        | SymmetricCipherKind::XSalsa20Poly1305
        | SymmetricCipherKind::Fernet => 32,
    };
    if key.len() != expected_key_len {
        return None;
    }

    if cipher_kind == SymmetricCipherKind::Fernet {
        let k32: &[u8; 32] = key.try_into().ok()?;
        let (iv, pt) = fernet_open_with_iv(k32, raw)?;
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&iv[..12]);
        return Some(VerifiedSymmetricPlaintext {
            cipher: "Fernet (AES-128-CBC+HMAC-SHA256)".to_string(),
            layout: "fernet_v0x80".to_string(),
            nonce,
            plaintext: pt,
            tag_verified: true,
        });
    }

    if matches!(
        cipher_kind,
        SymmetricCipherKind::XChaCha20Poly1305 | SymmetricCipherKind::XSalsa20Poly1305
    ) {
        let k32: &[u8; 32] = key.try_into().ok()?;
        if raw.len() < 24 + 16 {
            return None;
        }
        let nonce24: [u8; 24] = raw[..24].try_into().ok()?;
        let mut nonce12 = [0u8; 12];
        nonce12.copy_from_slice(&nonce24[..12]);
        if cipher_kind == SymmetricCipherKind::XChaCha20Poly1305 {
            if let Some(pt) = xchacha20_poly1305_open(k32, &nonce24, &[], &raw[24..]) {
                return Some(VerifiedSymmetricPlaintext {
                    cipher: "XChaCha20-Poly1305".to_string(),
                    layout: "nonce24_ct_tag16".to_string(),
                    nonce: nonce12,
                    plaintext: pt,
                    tag_verified: true,
                });
            }
            for hdr_len in [4usize, 8, 12, 16] {
                if raw.len() < hdr_len + 24 + 16 {
                    continue;
                }
                let Ok(n24) = <[u8; 24]>::try_from(&raw[hdr_len..hdr_len + 24]) else {
                    continue;
                };
                let mut n12 = [0u8; 12];
                n12.copy_from_slice(&n24[..12]);
                let ct_tag = &raw[hdr_len + 24..];
                for aad in [&[][..], &raw[..hdr_len]] {
                    if let Some(pt) = xchacha20_poly1305_open(k32, &n24, aad, ct_tag) {
                        return Some(VerifiedSymmetricPlaintext {
                            cipher: "XChaCha20-Poly1305".to_string(),
                            layout: format!("hdr{hdr_len}_nonce24_ct_tag16"),
                            nonce: n12,
                            plaintext: pt,
                            tag_verified: true,
                        });
                    }
                }
            }
        } else if let Some((layout, pt)) = xsalsa20_poly1305_open(k32, &nonce24, &raw[24..]) {
            return Some(VerifiedSymmetricPlaintext {
                cipher: "XSalsa20-Poly1305".to_string(),
                layout: layout.to_string(),
                nonce: nonce12,
                plaintext: pt,
                tag_verified: true,
            });
        }
        return None;
    }

    if raw.len() < 12 + 16 {
        return None;
    }
    let cipher_name = match cipher_kind {
        SymmetricCipherKind::Aes128Gcm => "AES-128-GCM",
        SymmetricCipherKind::Aes192Gcm => "AES-192-GCM",
        SymmetricCipherKind::Aes256Gcm => "AES-256-GCM",
        SymmetricCipherKind::ChaCha20Poly1305 => "ChaCha20-Poly1305",
        _ => unreachable!(),
    };

    let fallback_gcm = if prepared_gcm.is_none()
        && matches!(
            cipher_kind,
            SymmetricCipherKind::Aes128Gcm
                | SymmetricCipherKind::Aes192Gcm
                | SymmetricCipherKind::Aes256Gcm
        ) {
        AesGcmPreparedKey::new(key)
    } else {
        None
    };
    let gcm_ref = prepared_gcm.or(fallback_gcm.as_ref());

    let open_payload = |nonce: &[u8; 12], aad: &[u8], ct_tag: &[u8]| -> Option<Vec<u8>> {
        match cipher_kind {
            SymmetricCipherKind::Aes128Gcm
            | SymmetricCipherKind::Aes192Gcm
            | SymmetricCipherKind::Aes256Gcm => gcm_ref?.open(nonce, aad, ct_tag),
            SymmetricCipherKind::ChaCha20Poly1305 => {
                let k32: &[u8; 32] = key.try_into().ok()?;
                chacha20_poly1305_open(k32, nonce, aad, ct_tag)
            }
            _ => None,
        }
    };

    // Layout 1: `nonce[12] || ciphertext || tag[16]` (Go cipher.AEAD.Seal(nonce, nonce, pt, nil))
    let nonce1: [u8; 12] = raw[..12].try_into().ok()?;
    if let Some(pt) = open_payload(&nonce1, &[], &raw[12..]) {
        return Some(VerifiedSymmetricPlaintext {
            cipher: cipher_name.to_string(),
            layout: "nonce12_ct_tag16".to_string(),
            nonce: nonce1,
            plaintext: pt,
            tag_verified: true,
        });
    }

    // Layout 2: `[u32 len] || nonce[12] || ciphertext || tag[16]`
    if raw.len() >= 4 + 12 + 16 {
        let rem = (raw.len() - 4) as u32;
        let len_be = u32::from_be_bytes(raw[..4].try_into().ok()?);
        let len_le = u32::from_le_bytes(raw[..4].try_into().ok()?);
        for (tag_ok, layout) in [
            (len_be == rem, "u32be_len_nonce12_ct_tag16"),
            (len_le == rem, "u32le_len_nonce12_ct_tag16"),
        ] {
            if tag_ok {
                let nonce2: [u8; 12] = raw[4..16].try_into().ok()?;
                for aad in [&[][..], &raw[..4]] {
                    if let Some(pt) = open_payload(&nonce2, aad, &raw[16..]) {
                        return Some(VerifiedSymmetricPlaintext {
                            cipher: cipher_name.to_string(),
                            layout: layout.to_string(),
                            nonce: nonce2,
                            plaintext: pt,
                            tag_verified: true,
                        });
                    }
                }
            }
        }
    }

    // Layout 3: `[magic/header] || nonce[12] || ciphertext || tag[16]` (4..16 B fixed header)
    for hdr_len in [4usize, 6, 8, 10, 12, 16] {
        if raw.len() < hdr_len + 12 + 16 {
            continue;
        }
        let Ok(nonce3): Result<[u8; 12], _> = raw[hdr_len..hdr_len + 12].try_into() else {
            continue;
        };
        let ct_tag = &raw[hdr_len + 12..];
        for aad in [&[][..], &raw[..hdr_len]] {
            if let Some(pt) = open_payload(&nonce3, aad, ct_tag) {
                return Some(VerifiedSymmetricPlaintext {
                    cipher: cipher_name.to_string(),
                    layout: format!("hdr{hdr_len}_nonce12_ct_tag16"),
                    nonce: nonce3,
                    plaintext: pt,
                    tag_verified: true,
                });
            }
        }
    }

    None
}

// ---------------------------------------------------------------------------
// Non-AEAD Symmetric File Decryption (`AES-CBC`, `AES-CTR`, `ChaCha20`, OpenSSL `Salted__`)
// ---------------------------------------------------------------------------

pub fn aes_cbc_pkcs7_open(key: &[u8], iv: &[u8; 16], ciphertext: &[u8]) -> Option<Vec<u8>> {
    if ciphertext.is_empty() || ciphertext.len() % 16 != 0 {
        return None;
    }
    let aes = AesKey::new(key)?;
    let mut out = Vec::with_capacity(ciphertext.len());
    let mut prev = *iv;
    for chunk in ciphertext.chunks_exact(16) {
        let mut blk: [u8; 16] = chunk.try_into().ok()?;
        let dec = aes.decrypt_block(&blk);
        for (i, d) in dec.iter().enumerate() {
            blk[i] = d ^ prev[i];
        }
        out.extend_from_slice(&blk);
        prev.copy_from_slice(chunk);
    }
    let pad = *out.last()? as usize;
    if pad == 0 || pad > 16 || pad > out.len() {
        return None;
    }
    if !out[out.len() - pad..].iter().all(|&b| b as usize == pad) {
        return None;
    }
    out.truncate(out.len() - pad);
    if out.is_empty() {
        return None;
    }
    Some(out)
}

pub fn aes_ctr_xcrypt(key: &[u8], iv: &[u8; 16], data: &[u8]) -> Option<Vec<u8>> {
    if data.is_empty() {
        return None;
    }
    let aes = AesKey::new(key)?;
    let mut out = Vec::with_capacity(data.len());
    let mut ctr = u128::from_be_bytes(*iv);
    for chunk in data.chunks(16) {
        let ks = aes.encrypt_block(&ctr.to_be_bytes());
        ctr = ctr.wrapping_add(1);
        for (i, &b) in chunk.iter().enumerate() {
            out.push(b ^ ks[i]);
        }
    }
    Some(out)
}

pub fn chacha20_stream_xcrypt(
    key: &[u8; 32],
    initial_counter: u32,
    nonce: &[u8; 12],
    data: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut ctr = initial_counter;
    for chunk in data.chunks(64) {
        let ks = chacha20_block(key, ctr, nonce);
        ctr = ctr.wrapping_add(1);
        for (i, &b) in chunk.iter().enumerate() {
            out.push(b ^ ks[i]);
        }
    }
    out
}

pub fn hchacha20(key: &[u8; 32], nonce16: &[u8; 16]) -> [u8; 32] {
    let mut x = [0u32; 16];
    x[0] = 0x6170_7865;
    x[1] = 0x3320_646e;
    x[2] = 0x7962_2d32;
    x[3] = 0x6b20_6574;
    for i in 0..8 {
        let b = i * 4;
        x[4 + i] = u32::from_le_bytes([key[b], key[b + 1], key[b + 2], key[b + 3]]);
    }
    for i in 0..4 {
        let b = i * 4;
        x[12 + i] =
            u32::from_le_bytes([nonce16[b], nonce16[b + 1], nonce16[b + 2], nonce16[b + 3]]);
    }
    for _ in 0..10 {
        quarter_round(&mut x, 0, 4, 8, 12);
        quarter_round(&mut x, 1, 5, 9, 13);
        quarter_round(&mut x, 2, 6, 10, 14);
        quarter_round(&mut x, 3, 7, 11, 15);
        quarter_round(&mut x, 0, 5, 10, 15);
        quarter_round(&mut x, 1, 6, 11, 12);
        quarter_round(&mut x, 2, 7, 8, 13);
        quarter_round(&mut x, 3, 4, 9, 14);
    }
    let mut subkey = [0u8; 32];
    for (idx, word_idx) in [0usize, 1, 2, 3, 12, 13, 14, 15].iter().enumerate() {
        subkey[idx * 4..idx * 4 + 4].copy_from_slice(&x[*word_idx].to_le_bytes());
    }
    subkey
}

pub fn xchacha20_poly1305_open(
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    ciphertext_and_tag: &[u8],
) -> Option<Vec<u8>> {
    let subkey = hchacha20(key, nonce[..16].try_into().ok()?);
    let mut subnonce = [0u8; 12];
    subnonce[4..12].copy_from_slice(&nonce[16..24]);
    chacha20_poly1305_open(&subkey, &subnonce, aad, ciphertext_and_tag)
}

pub fn xchacha20_stream_xcrypt(
    key: &[u8; 32],
    initial_counter: u32,
    nonce: &[u8; 24],
    data: &[u8],
) -> Vec<u8> {
    let subkey = hchacha20(key, nonce[..16].try_into().unwrap());
    let mut subnonce = [0u8; 12];
    subnonce[4..12].copy_from_slice(&nonce[16..24]);
    chacha20_stream_xcrypt(&subkey, initial_counter, &subnonce, data)
}

#[inline]
fn salsa_quarter_round(st: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    st[b] ^= st[a].wrapping_add(st[d]).rotate_left(7);
    st[c] ^= st[b].wrapping_add(st[a]).rotate_left(9);
    st[d] ^= st[c].wrapping_add(st[b]).rotate_left(13);
    st[a] ^= st[d].wrapping_add(st[c]).rotate_left(18);
}

fn salsa20_permute(x: &mut [u32; 16]) {
    for _ in 0..10 {
        salsa_quarter_round(x, 0, 4, 8, 12);
        salsa_quarter_round(x, 5, 9, 13, 1);
        salsa_quarter_round(x, 10, 14, 2, 6);
        salsa_quarter_round(x, 15, 3, 7, 11);
        salsa_quarter_round(x, 0, 1, 2, 3);
        salsa_quarter_round(x, 5, 6, 7, 4);
        salsa_quarter_round(x, 10, 11, 8, 9);
        salsa_quarter_round(x, 15, 12, 13, 14);
    }
}

fn salsa20_block(key: &[u8; 32], nonce: &[u8; 8], counter: u64) -> [u8; 64] {
    let mut init = [0u32; 16];
    init[0] = 0x6170_7865;
    init[5] = 0x3320_646e;
    init[10] = 0x7962_2d32;
    init[15] = 0x6b20_6574;
    for i in 0..4 {
        let b0 = i * 4;
        init[1 + i] = u32::from_le_bytes([key[b0], key[b0 + 1], key[b0 + 2], key[b0 + 3]]);
        let b1 = 16 + i * 4;
        init[11 + i] = u32::from_le_bytes([key[b1], key[b1 + 1], key[b1 + 2], key[b1 + 3]]);
    }
    init[6] = u32::from_le_bytes(nonce[0..4].try_into().unwrap());
    init[7] = u32::from_le_bytes(nonce[4..8].try_into().unwrap());
    init[8] = (counter & 0xffff_ffff) as u32;
    init[9] = (counter >> 32) as u32;

    let mut x = init;
    salsa20_permute(&mut x);
    let mut out = [0u8; 64];
    for i in 0..16 {
        let w = x[i].wrapping_add(init[i]).to_le_bytes();
        out[i * 4..i * 4 + 4].copy_from_slice(&w);
    }
    out
}

pub fn hsalsa20(key: &[u8; 32], nonce16: &[u8; 16]) -> [u8; 32] {
    let mut x = [0u32; 16];
    x[0] = 0x6170_7865;
    x[5] = 0x3320_646e;
    x[10] = 0x7962_2d32;
    x[15] = 0x6b20_6574;
    for i in 0..4 {
        let b0 = i * 4;
        x[1 + i] = u32::from_le_bytes([key[b0], key[b0 + 1], key[b0 + 2], key[b0 + 3]]);
        let b1 = 16 + i * 4;
        x[11 + i] = u32::from_le_bytes([key[b1], key[b1 + 1], key[b1 + 2], key[b1 + 3]]);
    }
    for i in 0..4 {
        let b = i * 4;
        x[6 + i] = u32::from_le_bytes([nonce16[b], nonce16[b + 1], nonce16[b + 2], nonce16[b + 3]]);
    }
    salsa20_permute(&mut x);
    let mut subkey = [0u8; 32];
    for (idx, word_idx) in [0usize, 5, 10, 15, 6, 7, 8, 9].iter().enumerate() {
        subkey[idx * 4..idx * 4 + 4].copy_from_slice(&x[*word_idx].to_le_bytes());
    }
    subkey
}

pub fn salsa20_stream_xcrypt(
    key: &[u8; 32],
    initial_counter: u64,
    nonce: &[u8; 8],
    data: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut ctr = initial_counter;
    for chunk in data.chunks(64) {
        let ks = salsa20_block(key, nonce, ctr);
        ctr = ctr.wrapping_add(1);
        for (i, &b) in chunk.iter().enumerate() {
            out.push(b ^ ks[i]);
        }
    }
    out
}

pub fn xsalsa20_stream_xcrypt(
    key: &[u8; 32],
    initial_counter: u64,
    nonce: &[u8; 24],
    data: &[u8],
) -> Vec<u8> {
    let subkey = hsalsa20(key, nonce[..16].try_into().unwrap());
    let nonce8: &[u8; 8] = nonce[16..24].try_into().unwrap();
    salsa20_stream_xcrypt(&subkey, initial_counter, nonce8, data)
}

fn poly1305_mac_nacl_raw(otk: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    const M44: u128 = (1u128 << 44) - 1;
    const M42: u128 = (1u128 << 42) - 1;

    let mut r_bytes = [0u8; 16];
    r_bytes.copy_from_slice(&otk[0..16]);
    r_bytes[3] &= 15;
    r_bytes[7] &= 15;
    r_bytes[11] &= 15;
    r_bytes[15] &= 15;
    r_bytes[4] &= 252;
    r_bytes[8] &= 252;
    r_bytes[12] &= 252;

    let r_raw = u128::from_le_bytes(r_bytes);
    let r0 = r_raw & M44;
    let r1 = (r_raw >> 44) & M44;
    let r2 = r_raw >> 88;
    let s1 = r1 * 20;
    let s2 = r2 * 20;

    let mut h0 = 0u128;
    let mut h1 = 0u128;
    let mut h2 = 0u128;

    for chunk in msg.chunks(16) {
        let mut padded = [0u8; 17];
        padded[..chunk.len()].copy_from_slice(chunk);
        padded[chunk.len()] = 1;
        let lo = u128::from_le_bytes(padded[..16].try_into().unwrap());
        let hi_bit = (padded[16] as u128) << 40;

        let t0 = h0 + (lo & M44);
        let t1 = h1 + ((lo >> 44) & M44);
        let t2 = h2 + (lo >> 88) + hi_bit;

        let d0 = t0 * r0 + t1 * s2 + t2 * s1;
        let mut d1 = t0 * r1 + t1 * r0 + t2 * s2;
        let mut d2 = t0 * r2 + t1 * r1 + t2 * r0;

        let mut c = d0 >> 44;
        h0 = d0 & M44;
        d1 += c;
        c = d1 >> 44;
        h1 = d1 & M44;
        d2 += c;
        c = d2 >> 42;
        h2 = d2 & M42;
        h0 += c * 5;
        c = h0 >> 44;
        h0 &= M44;
        h1 += c;
    }

    let mut c = h1 >> 44;
    h1 &= M44;
    h2 += c;
    c = h2 >> 42;
    h2 &= M42;
    h0 += c * 5;
    c = h0 >> 44;
    h0 &= M44;
    h1 += c;
    c = h1 >> 44;
    h1 &= M44;
    h2 += c;
    c = h2 >> 42;
    h2 &= M42;
    h0 += c * 5;
    c = h0 >> 44;
    h0 &= M44;
    h1 += c;

    let mut g0 = h0 + 5;
    c = g0 >> 44;
    g0 &= M44;
    let mut g1 = h1 + c;
    c = g1 >> 44;
    g1 &= M44;
    let g2 = h2 + c;
    if (g2 >> 42) != 0 {
        h0 = g0;
        h1 = g1;
        h2 = g2 & M42;
    }

    let h_u128 = h0 | (h1 << 44) | (h2 << 88);
    let s_u128 = u128::from_le_bytes(otk[16..32].try_into().unwrap());
    h_u128.wrapping_add(s_u128).to_le_bytes()
}

pub fn xsalsa20_poly1305_open(
    key: &[u8; 32],
    nonce: &[u8; 24],
    body: &[u8],
) -> Option<(&'static str, Vec<u8>)> {
    if body.len() < 16 {
        return None;
    }
    let subkey = hsalsa20(key, nonce[..16].try_into().ok()?);
    let nonce8: &[u8; 8] = nonce[16..24].try_into().ok()?;
    let blk0 = salsa20_block(&subkey, nonce8, 0);
    let otk: &[u8; 32] = blk0[..32].try_into().ok()?;

    let decrypt_after_mac = |ct: &[u8]| -> Vec<u8> {
        let mut pt = Vec::with_capacity(ct.len());
        let first = ct.len().min(32);
        for i in 0..first {
            pt.push(ct[i] ^ blk0[32 + i]);
        }
        if ct.len() > 32 {
            pt.extend_from_slice(&salsa20_stream_xcrypt(&subkey, 1, nonce8, &ct[32..]));
        }
        pt
    };

    // Layout 1: NaCl `crypto_secretbox_easy` -> `tag[16] || ciphertext`
    let tag1 = &body[..16];
    let ct1 = &body[16..];
    if ct_eq_16(&poly1305_mac_nacl_raw(otk, ct1), tag1) {
        return Some(("nonce24_tag16_ct_secretbox", decrypt_after_mac(ct1)));
    }
    // Layout 2: trailing tag -> `ciphertext || tag[16]`
    let split = body.len() - 16;
    let ct2 = &body[..split];
    let tag2 = &body[split..];
    if ct_eq_16(&poly1305_mac_nacl_raw(otk, ct2), tag2) {
        return Some(("nonce24_ct_tag16_secretbox", decrypt_after_mac(ct2)));
    }
    None
}

pub fn decode_base64_flex(input: &str) -> Option<Vec<u8>> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return None;
    }
    let val_of = |c: u8| -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' | b'-' => Some(62),
            b'/' | b'_' => Some(63),
            _ => None,
        }
    };
    let clean: Vec<u8> = trimmed
        .bytes()
        .filter(|b| !matches!(b, b' ' | b'\n' | b'\r' | b'\t'))
        .collect();
    let pad = clean.iter().rev().take_while(|&&b| b == b'=').count();
    if pad > 2 {
        return None;
    }
    let body = &clean[..clean.len() - pad];
    if body.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(body.len() * 3 / 4);
    let mut i = 0usize;
    while i + 4 <= body.len() {
        let a = val_of(body[i])?;
        let b = val_of(body[i + 1])?;
        let c = val_of(body[i + 2])?;
        let d = val_of(body[i + 3])?;
        out.push((a << 2) | (b >> 4));
        out.push((b << 4) | (c >> 2));
        out.push((c << 6) | d);
        i += 4;
    }
    match body.len() - i {
        2 => {
            let a = val_of(body[i])?;
            let b = val_of(body[i + 1])?;
            out.push((a << 2) | (b >> 4));
        }
        3 => {
            let a = val_of(body[i])?;
            let b = val_of(body[i + 1])?;
            let c = val_of(body[i + 2])?;
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
        }
        0 => {}
        _ => return None,
    }
    Some(out)
}

fn fernet_open_with_iv(key32: &[u8; 32], raw_or_b64: &[u8]) -> Option<([u8; 16], Vec<u8>)> {
    let owned: Vec<u8>;
    let tok = if raw_or_b64.starts_with(b"gAAAAA") {
        let s = std::str::from_utf8(raw_or_b64).ok()?;
        owned = decode_base64_flex(s)?;
        owned.as_slice()
    } else {
        raw_or_b64
    };
    // Fernet wire layout: 0x80 || ts[8] || iv[16] || ct[16*k >= 16] || hmac_sha256[32]
    if tok.len() < 73 || tok[0] != 0x80 || (tok.len() - 57) % 16 != 0 {
        return None;
    }
    let msg_end = tok.len() - 32;
    let computed = hmac_sha256(&key32[..16], &tok[..msg_end]);
    let mut diff = 0u8;
    for (a, b) in computed.iter().zip(&tok[msg_end..]) {
        diff |= a ^ b;
    }
    if diff != 0 {
        return None;
    }
    let iv: [u8; 16] = tok[9..25].try_into().ok()?;
    let pt = aes_cbc_pkcs7_open(&key32[16..32], &iv, &tok[25..msg_end])?;
    Some((iv, pt))
}

pub fn fernet_open(key32: &[u8; 32], raw_or_b64: &[u8]) -> Option<Vec<u8>> {
    fernet_open_with_iv(key32, raw_or_b64).map(|(_, pt)| pt)
}

pub fn aes_cfb128_open(key: &[u8], iv: &[u8; 16], ciphertext: &[u8]) -> Option<Vec<u8>> {
    if ciphertext.is_empty() {
        return None;
    }
    let aes = AesKey::new(key)?;
    let mut out = Vec::with_capacity(ciphertext.len());
    let mut prev = *iv;
    for chunk in ciphertext.chunks(16) {
        let ks = aes.encrypt_block(&prev);
        for (i, &b) in chunk.iter().enumerate() {
            out.push(b ^ ks[i]);
        }
        if chunk.len() == 16 {
            prev.copy_from_slice(chunk);
        }
    }
    Some(out)
}

pub fn aes_ofb_xcrypt(key: &[u8], iv: &[u8; 16], data: &[u8]) -> Option<Vec<u8>> {
    if data.is_empty() {
        return None;
    }
    let aes = AesKey::new(key)?;
    let mut out = Vec::with_capacity(data.len());
    let mut state = *iv;
    for chunk in data.chunks(16) {
        state = aes.encrypt_block(&state);
        for (i, &b) in chunk.iter().enumerate() {
            out.push(b ^ state[i]);
        }
    }
    Some(out)
}

pub fn aes_ecb_pkcs7_open(key: &[u8], ciphertext: &[u8]) -> Option<Vec<u8>> {
    if ciphertext.is_empty() || ciphertext.len() % 16 != 0 {
        return None;
    }
    let aes = AesKey::new(key)?;
    let mut out = Vec::with_capacity(ciphertext.len());
    for chunk in ciphertext.chunks_exact(16) {
        let blk: [u8; 16] = chunk.try_into().ok()?;
        out.extend_from_slice(&aes.decrypt_block(&blk));
    }
    let pad = *out.last()? as usize;
    if pad == 0 || pad > 16 || pad > out.len() {
        return None;
    }
    if !out[out.len() - pad..].iter().all(|&b| b as usize == pad) {
        return None;
    }
    out.truncate(out.len() - pad);
    if out.is_empty() {
        return None;
    }
    Some(out)
}

fn md5_digest(input: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];
    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut msg = input.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let mut a0: u32 = 0x6745_2301;
    let mut b0: u32 = 0xefcd_ab89;
    let mut c0: u32 = 0x98ba_dcfe;
    let mut d0: u32 = 0x1032_5476;

    for chunk in msg.chunks_exact(64) {
        let mut m = [0u32; 16];
        for i in 0..16 {
            m[i] = u32::from_le_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap());
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let tmp = d;
            d = c;
            c = b;
            b = b.wrapping_add(
                a.wrapping_add(f)
                    .wrapping_add(K[i])
                    .wrapping_add(m[g])
                    .rotate_left(S[i]),
            );
            a = tmp;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let kh = Sha256::digest(key);
        k_block[..32].copy_from_slice(&kh);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32, dk_len: usize) -> Vec<u8> {
    let mut dk = Vec::with_capacity(dk_len);
    let blocks = dk_len.div_ceil(32);
    for blk_idx in 1..=(blocks as u32) {
        let mut msg = Vec::with_capacity(salt.len() + 4);
        msg.extend_from_slice(salt);
        msg.extend_from_slice(&blk_idx.to_be_bytes());
        let mut u = hmac_sha256(password, &msg);
        let mut t = u;
        for _ in 1..iterations {
            u = hmac_sha256(password, &u);
            for i in 0..32 {
                t[i] ^= u[i];
            }
        }
        dk.extend_from_slice(&t);
    }
    dk.truncate(dk_len);
    dk
}

fn evp_bytes_to_key(password: &[u8], salt: &[u8; 8], use_sha256: bool) -> ([u8; 32], [u8; 16]) {
    let mut derived = Vec::with_capacity(64);
    let mut prev: Vec<u8> = Vec::new();
    while derived.len() < 48 {
        let mut buf = Vec::with_capacity(prev.len() + password.len() + 8);
        buf.extend_from_slice(&prev);
        buf.extend_from_slice(password);
        buf.extend_from_slice(salt);
        if use_sha256 {
            let h: [u8; 32] = Sha256::digest(&buf).into();
            prev = h.to_vec();
        } else {
            prev = md5_digest(&buf).to_vec();
        }
        derived.extend_from_slice(&prev);
    }
    let mut key = [0u8; 32];
    let mut iv = [0u8; 16];
    key.copy_from_slice(&derived[..32]);
    iv.copy_from_slice(&derived[32..48]);
    (key, iv)
}

pub fn verify_recovered_file_content(pt: &[u8], strict_stream: bool) -> Option<&'static str> {
    if pt.starts_with(b"%PDF-") {
        return Some("magic_pdf");
    }
    if pt.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Some("magic_png");
    }
    if pt.starts_with(b"PK\x03\x04") && pt.len() >= 30 {
        return Some("magic_zip");
    }
    if pt.starts_with(b"SQLite format 3\0") {
        return Some("magic_sqlite");
    }
    if pt.starts_with(&[0x1f, 0x8b, 0x08]) && pt.len() >= 18 {
        return Some("magic_gzip");
    }
    if pt.starts_with(b"\x7fELF") && pt.len() >= 64 {
        return Some("magic_elf");
    }
    if pt.starts_with(b"-----BEGIN ") {
        return Some("pem_header");
    }

    let min_len = if strict_stream { 24 } else { 12 };
    if pt.len() < min_len || pt.contains(&0) {
        return None;
    }
    let s = std::str::from_utf8(pt).ok()?;
    let sample: String = s.chars().take(1024).collect();
    let total = sample.chars().count();
    if total < min_len {
        return None;
    }
    let printable = sample
        .chars()
        .filter(|&c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
        .count();
    let alnum = sample.chars().filter(|c| c.is_ascii_alphanumeric()).count();
    let threshold = if strict_stream { 98 } else { 95 };
    if printable * 100 >= total * threshold && alnum >= 4 {
        if strict_stream {
            return Some("utf8_strict");
        }
        return Some("pkcs7_and_utf8");
    }
    None
}

fn looks_high_entropy_iv_or_nonce(b: &[u8]) -> bool {
    if b.len() < 12 {
        return false;
    }
    let mut seen = [false; 256];
    let mut distinct = 0usize;
    let mut zeros = 0usize;
    for &x in b {
        if !seen[x as usize] {
            seen[x as usize] = true;
            distinct += 1;
        }
        if x == 0 {
            zeros += 1;
        }
    }
    distinct >= 6 && zeros <= b.len() / 3
}

/// Attempts non-AEAD symmetric file decryption (`AES-CBC` with PKCS#7, `AES-CTR`,
/// `ChaCha20` stream) using recovered raw symmetric keys and optional paired IVs/nonces.
/// Plaintext is emitted only when padding/magic/UTF-8 structure gates verify cleanly.
pub fn try_decrypt_symmetric_blob(
    key: &[u8],
    paired_ivs_16: &[[u8; 16]],
    paired_nonces_12: &[(u32, [u8; 12])],
    raw: &[u8],
) -> Option<VerifiedFilePlaintext> {
    let key_bits = key.len() * 8;
    let cbc_name = match key.len() {
        16 => Some("AES-128-CBC"),
        24 => Some("AES-192-CBC"),
        32 => Some("AES-256-CBC"),
        _ => None,
    };
    let ctr_name = match key.len() {
        16 => Some("AES-128-CTR"),
        24 => Some("AES-192-CTR"),
        32 => Some("AES-256-CTR"),
        _ => None,
    };
    let cfb_name = match key.len() {
        16 => Some("AES-128-CFB"),
        24 => Some("AES-192-CFB"),
        32 => Some("AES-256-CFB"),
        _ => None,
    };
    let ofb_name = match key.len() {
        16 => Some("AES-128-OFB"),
        24 => Some("AES-192-OFB"),
        32 => Some("AES-256-OFB"),
        _ => None,
    };
    let ecb_name = match key.len() {
        16 => Some("AES-128-ECB"),
        24 => Some("AES-192-ECB"),
        32 => Some("AES-256-ECB"),
        _ => None,
    };

    if let (Some(cname), Some(ctr_n), Some(cfb_n), Some(ofb_n), Some(ecb_n)) =
        (cbc_name, ctr_name, cfb_name, ofb_name, ecb_name)
    {
        // 1a. AES-CBC with explicitly paired IV from runtime struct / EVP_CIPHER_CTX
        if raw.len() >= 16 && raw.len() % 16 == 0 {
            for iv in paired_ivs_16 {
                if let Some(pt) = aes_cbc_pkcs7_open(key, iv, raw) {
                    if let Some(ver) = verify_recovered_file_content(&pt, false) {
                        return Some(VerifiedFilePlaintext {
                            cipher: cname.to_string(),
                            layout: "paired_iv_raw_cbc".to_string(),
                            iv_or_nonce_hex: hex::encode(iv),
                            verification: ver.to_string(),
                            plaintext: pt,
                        });
                    }
                }
            }
        }
        // 1b. AES-CTR / AES-CFB / AES-OFB with explicitly paired IV
        if raw.len() >= 24 {
            for iv in paired_ivs_16 {
                if let Some(pt) = aes_ctr_xcrypt(key, iv, raw) {
                    if let Some(ver) = verify_recovered_file_content(&pt, true) {
                        return Some(VerifiedFilePlaintext {
                            cipher: ctr_n.to_string(),
                            layout: "paired_iv_raw_ctr".to_string(),
                            iv_or_nonce_hex: hex::encode(iv),
                            verification: ver.to_string(),
                            plaintext: pt,
                        });
                    }
                }
                if let Some(pt) = aes_cfb128_open(key, iv, raw) {
                    if let Some(ver) = verify_recovered_file_content(&pt, true) {
                        return Some(VerifiedFilePlaintext {
                            cipher: cfb_n.to_string(),
                            layout: "paired_iv_raw_cfb".to_string(),
                            iv_or_nonce_hex: hex::encode(iv),
                            verification: ver.to_string(),
                            plaintext: pt,
                        });
                    }
                }
                if let Some(pt) = aes_ofb_xcrypt(key, iv, raw) {
                    if let Some(ver) = verify_recovered_file_content(&pt, true) {
                        return Some(VerifiedFilePlaintext {
                            cipher: ofb_n.to_string(),
                            layout: "paired_iv_raw_ofb".to_string(),
                            iv_or_nonce_hex: hex::encode(iv),
                            verification: ver.to_string(),
                            plaintext: pt,
                        });
                    }
                }
            }
        }

        // 2a. Prepended IV: `iv[16] || ciphertext` for AES-CBC
        if raw.len() >= 32 && (raw.len() - 16) % 16 == 0 {
            if let Ok(iv) = <[u8; 16]>::try_from(&raw[..16]) {
                if let Some(pt) = aes_cbc_pkcs7_open(key, &iv, &raw[16..]) {
                    if let Some(ver) = verify_recovered_file_content(&pt, false) {
                        return Some(VerifiedFilePlaintext {
                            cipher: cname.to_string(),
                            layout: "iv16_ct_cbc".to_string(),
                            iv_or_nonce_hex: hex::encode(iv),
                            verification: ver.to_string(),
                            plaintext: pt,
                        });
                    }
                }
            }
        }

        // 2b. Prepended IV: `iv[16] || ciphertext` for AES-CTR, AES-CFB, AES-OFB (high-entropy IV + strict verify)
        if raw.len() >= 40 && looks_high_entropy_iv_or_nonce(&raw[..16]) {
            if let Ok(iv) = <[u8; 16]>::try_from(&raw[..16]) {
                for (name, layout, dec) in [
                    (ctr_n, "iv16_ct_ctr", aes_ctr_xcrypt(key, &iv, &raw[16..])),
                    (cfb_n, "iv16_ct_cfb", aes_cfb128_open(key, &iv, &raw[16..])),
                    (ofb_n, "iv16_ct_ofb", aes_ofb_xcrypt(key, &iv, &raw[16..])),
                ] {
                    if let Some(pt) = dec {
                        if let Some(ver) = verify_recovered_file_content(&pt, true) {
                            return Some(VerifiedFilePlaintext {
                                cipher: name.to_string(),
                                layout: layout.to_string(),
                                iv_or_nonce_hex: hex::encode(iv),
                                verification: ver.to_string(),
                                plaintext: pt,
                            });
                        }
                    }
                }
            }
        }

        // 2c. AES-ECB (PKCS#7 padded)
        if raw.len() >= 16 && raw.len() % 16 == 0 {
            if let Some(pt) = aes_ecb_pkcs7_open(key, raw) {
                if let Some(ver) = verify_recovered_file_content(&pt, false) {
                    return Some(VerifiedFilePlaintext {
                        cipher: ecb_n.to_string(),
                        layout: "raw_ecb_pkcs7".to_string(),
                        iv_or_nonce_hex: String::new(),
                        verification: ver.to_string(),
                        plaintext: pt,
                    });
                }
            }
        }
    }

    // 3. ChaCha20, XChaCha20, Salsa20, XSalsa20 stream ciphers (`key[32]`)
    if key_bits == 256 && raw.len() >= 24 {
        if let Ok(k32) = <[u8; 32]>::try_from(key) {
            for &(ctr_hint, ref nonce) in paired_nonces_12 {
                for ctr in [0u32, 1u32, ctr_hint] {
                    let pt = chacha20_stream_xcrypt(&k32, ctr, nonce, raw);
                    if let Some(ver) = verify_recovered_file_content(&pt, true) {
                        return Some(VerifiedFilePlaintext {
                            cipher: "ChaCha20".to_string(),
                            layout: "paired_nonce_raw_chacha20".to_string(),
                            iv_or_nonce_hex: hex::encode(nonce),
                            verification: ver.to_string(),
                            plaintext: pt,
                        });
                    }
                }
                if let Ok(n8) = <[u8; 8]>::try_from(&nonce[..8]) {
                    for ctr in [0u64, 1u64, ctr_hint as u64] {
                        let pt = salsa20_stream_xcrypt(&k32, ctr, &n8, raw);
                        if let Some(ver) = verify_recovered_file_content(&pt, true) {
                            return Some(VerifiedFilePlaintext {
                                cipher: "Salsa20".to_string(),
                                layout: "paired_nonce8_raw_salsa20".to_string(),
                                iv_or_nonce_hex: hex::encode(n8),
                                verification: ver.to_string(),
                                plaintext: pt,
                            });
                        }
                    }
                }
            }
            if raw.len() >= 36 && looks_high_entropy_iv_or_nonce(&raw[..12]) {
                if let Ok(nonce) = <[u8; 12]>::try_from(&raw[..12]) {
                    for ctr in [0u32, 1u32] {
                        let pt = chacha20_stream_xcrypt(&k32, ctr, &nonce, &raw[12..]);
                        if let Some(ver) = verify_recovered_file_content(&pt, true) {
                            return Some(VerifiedFilePlaintext {
                                cipher: "ChaCha20".to_string(),
                                layout: "nonce12_ct_chacha20".to_string(),
                                iv_or_nonce_hex: hex::encode(nonce),
                                verification: ver.to_string(),
                                plaintext: pt,
                            });
                        }
                    }
                }
            }
            if raw.len() >= 32 && looks_high_entropy_iv_or_nonce(&raw[..12]) {
                if let Ok(n8) = <[u8; 8]>::try_from(&raw[..8]) {
                    for ctr in [0u64, 1u64] {
                        let pt = salsa20_stream_xcrypt(&k32, ctr, &n8, &raw[8..]);
                        if let Some(ver) = verify_recovered_file_content(&pt, true) {
                            return Some(VerifiedFilePlaintext {
                                cipher: "Salsa20".to_string(),
                                layout: "nonce8_ct_salsa20".to_string(),
                                iv_or_nonce_hex: hex::encode(n8),
                                verification: ver.to_string(),
                                plaintext: pt,
                            });
                        }
                    }
                }
            }
            if raw.len() >= 48 && looks_high_entropy_iv_or_nonce(&raw[..24]) {
                if let Ok(n24) = <[u8; 24]>::try_from(&raw[..24]) {
                    for ctr in [0u32, 1u32] {
                        let pt = xchacha20_stream_xcrypt(&k32, ctr, &n24, &raw[24..]);
                        if let Some(ver) = verify_recovered_file_content(&pt, true) {
                            return Some(VerifiedFilePlaintext {
                                cipher: "XChaCha20".to_string(),
                                layout: "nonce24_ct_xchacha20".to_string(),
                                iv_or_nonce_hex: hex::encode(n24),
                                verification: ver.to_string(),
                                plaintext: pt,
                            });
                        }
                    }
                    for ctr in [0u64, 1u64] {
                        let pt = xsalsa20_stream_xcrypt(&k32, ctr, &n24, &raw[24..]);
                        if let Some(ver) = verify_recovered_file_content(&pt, true) {
                            return Some(VerifiedFilePlaintext {
                                cipher: "XSalsa20".to_string(),
                                layout: "nonce24_ct_xsalsa20".to_string(),
                                iv_or_nonce_hex: hex::encode(n24),
                                verification: ver.to_string(),
                                plaintext: pt,
                            });
                        }
                    }
                }
            }
        }
    }

    None
}

/// Attempts OpenSSL `enc` `"Salted__" + salt[8] + ciphertext` decryption using candidate
/// passphrases recovered from memory (testing PBKDF2-HMAC-SHA256 10k iters and legacy EVP_BytesToKey
/// across AES-256-CBC, AES-128-CBC, and AES-256-CTR).
pub fn try_decrypt_openssl_salted_blob(
    passphrases: &[String],
    raw: &[u8],
) -> Option<(VerifiedFilePlaintext, Vec<u8>)> {
    if raw.len() < 32 || !raw.starts_with(b"Salted__") {
        return None;
    }
    let salt: [u8; 8] = raw[8..16].try_into().ok()?;
    let ct = &raw[16..];
    for pass in passphrases.iter().take(32) {
        if pass.is_empty() || pass.len() > 256 {
            continue;
        }
        // 1. OpenSSL 3 `-pbkdf2` default (SHA-256, 10000 iterations)
        let dk = pbkdf2_hmac_sha256(pass.as_bytes(), &salt, 10_000, 48);
        let iv256: [u8; 16] = dk[32..48].try_into().ok()?;
        let iv128: [u8; 16] = dk[16..32].try_into().ok()?;
        if ct.len() % 16 == 0 {
            if let Some(pt) = aes_cbc_pkcs7_open(&dk[..32], &iv256, ct) {
                if let Some(ver) = verify_recovered_file_content(&pt, false) {
                    return Some((
                        VerifiedFilePlaintext {
                            cipher: "AES-256-CBC".to_string(),
                            layout: "openssl_salted_pbkdf2_sha256".to_string(),
                            iv_or_nonce_hex: hex::encode(iv256),
                            verification: ver.to_string(),
                            plaintext: pt,
                        },
                        dk[..32].to_vec(),
                    ));
                }
            }
            if let Some(pt) = aes_cbc_pkcs7_open(&dk[..16], &iv128, ct) {
                if let Some(ver) = verify_recovered_file_content(&pt, false) {
                    return Some((
                        VerifiedFilePlaintext {
                            cipher: "AES-128-CBC".to_string(),
                            layout: "openssl_salted_pbkdf2_sha256".to_string(),
                            iv_or_nonce_hex: hex::encode(iv128),
                            verification: ver.to_string(),
                            plaintext: pt,
                        },
                        dk[..16].to_vec(),
                    ));
                }
            }
        }
        if ct.len() >= 24 {
            if let Some(pt) = aes_ctr_xcrypt(&dk[..32], &iv256, ct) {
                if let Some(ver) = verify_recovered_file_content(&pt, true) {
                    return Some((
                        VerifiedFilePlaintext {
                            cipher: "AES-256-CTR".to_string(),
                            layout: "openssl_salted_pbkdf2_sha256".to_string(),
                            iv_or_nonce_hex: hex::encode(iv256),
                            verification: ver.to_string(),
                            plaintext: pt,
                        },
                        dk[..32].to_vec(),
                    ));
                }
            }
        }
        // 2. Legacy `EVP_BytesToKey` (SHA-256 and MD5)
        for use_sha256 in [true, false] {
            let (k, iv) = evp_bytes_to_key(pass.as_bytes(), &salt, use_sha256);
            if ct.len() % 16 == 0 {
                if let Some(pt) = aes_cbc_pkcs7_open(&k, &iv, ct) {
                    if let Some(ver) = verify_recovered_file_content(&pt, false) {
                        return Some((
                            VerifiedFilePlaintext {
                                cipher: "AES-256-CBC".to_string(),
                                layout: if use_sha256 {
                                    "openssl_salted_evp_sha256"
                                } else {
                                    "openssl_salted_evp_md5"
                                }
                                .to_string(),
                                iv_or_nonce_hex: hex::encode(iv),
                                verification: ver.to_string(),
                                plaintext: pt,
                            },
                            k.to_vec(),
                        ));
                    }
                }
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// NIST SP 800-38D AES-GCM Authenticated Decryption
// ---------------------------------------------------------------------------

#[inline]
fn gf128_mul(x: u128, y: u128) -> u128 {
    const R: u128 = 0xe100_0000_0000_0000_0000_0000_0000_0000;
    let mut z = 0u128;
    let mut v = x;
    for i in 0..128 {
        if (y >> (127 - i)) & 1 != 0 {
            z ^= v;
        }
        if (v & 1) == 0 {
            v >>= 1;
        } else {
            v = (v >> 1) ^ R;
        }
    }
    z
}

fn ghash(h: u128, aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let mut y = 0u128;
    for chunk in aad.chunks(16) {
        let mut blk = [0u8; 16];
        blk[..chunk.len()].copy_from_slice(chunk);
        y = gf128_mul(y ^ u128::from_be_bytes(blk), h);
    }
    for chunk in ciphertext.chunks(16) {
        let mut blk = [0u8; 16];
        blk[..chunk.len()].copy_from_slice(chunk);
        y = gf128_mul(y ^ u128::from_be_bytes(blk), h);
    }
    let mut len_blk = [0u8; 16];
    len_blk[0..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
    len_blk[8..16].copy_from_slice(&((ciphertext.len() as u64) * 8).to_be_bytes());
    y = gf128_mul(y ^ u128::from_be_bytes(len_blk), h);
    y.to_be_bytes()
}

const fn build_ghash_red_8bit() -> [u16; 256] {
    let mut tbl = [0u16; 256];
    let mut rem = 0usize;
    while rem < 256 {
        let mut acc = 0u16;
        let mut bit = 0usize;
        while bit < 8 {
            if ((rem >> bit) & 1) != 0 {
                acc ^= 0xe100u16 >> (7 - bit);
            }
            bit += 1;
        }
        tbl[rem] = acc;
        rem += 1;
    }
    tbl
}

const GHASH_RED_8BIT: [u16; 256] = build_ghash_red_8bit();

#[inline]
fn gf128_mul_x(v: u128) -> u128 {
    const R: u128 = 0xe100_0000_0000_0000_0000_0000_0000_0000;
    (v >> 1) ^ if (v & 1) != 0 { R } else { 0 }
}

pub struct AesGcmPreparedKey {
    aes: AesKey,
    ghash_table: [u128; 256],
}

impl AesGcmPreparedKey {
    pub fn new(key: &[u8]) -> Option<Self> {
        let aes = AesKey::new(key)?;
        let h = u128::from_be_bytes(aes.encrypt_block(&[0u8; 16]));
        let mut ghash_table = [0u128; 256];
        ghash_table[0x80] = h;
        ghash_table[0x40] = gf128_mul_x(ghash_table[0x80]);
        ghash_table[0x20] = gf128_mul_x(ghash_table[0x40]);
        ghash_table[0x10] = gf128_mul_x(ghash_table[0x20]);
        ghash_table[0x08] = gf128_mul_x(ghash_table[0x10]);
        ghash_table[0x04] = gf128_mul_x(ghash_table[0x08]);
        ghash_table[0x02] = gf128_mul_x(ghash_table[0x04]);
        ghash_table[0x01] = gf128_mul_x(ghash_table[0x02]);
        let mut i = 2usize;
        while i < 256 {
            let mut j = 1usize;
            while j < i {
                ghash_table[i + j] = ghash_table[i] ^ ghash_table[j];
                j += 1;
            }
            i <<= 1;
        }
        Some(Self { aes, ghash_table })
    }

    #[inline]
    fn mul_h(&self, y: u128) -> u128 {
        let bytes = y.to_be_bytes();
        let mut z = self.ghash_table[bytes[15] as usize];
        for &b in bytes[..15].iter().rev() {
            let rem = (z & 0xff) as usize;
            z = (z >> 8) ^ ((GHASH_RED_8BIT[rem] as u128) << 112) ^ self.ghash_table[b as usize];
        }
        z
    }

    pub fn ghash(&self, aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
        let mut y = 0u128;
        let mut aad_chunks = aad.chunks_exact(16);
        for chunk in aad_chunks.by_ref() {
            let blk: [u8; 16] = chunk.try_into().unwrap();
            y = self.mul_h(y ^ u128::from_be_bytes(blk));
        }
        let aad_rem = aad_chunks.remainder();
        if !aad_rem.is_empty() {
            let mut blk = [0u8; 16];
            blk[..aad_rem.len()].copy_from_slice(aad_rem);
            y = self.mul_h(y ^ u128::from_be_bytes(blk));
        }
        let mut ct_chunks = ciphertext.chunks_exact(16);
        for chunk in ct_chunks.by_ref() {
            let blk: [u8; 16] = chunk.try_into().unwrap();
            y = self.mul_h(y ^ u128::from_be_bytes(blk));
        }
        let ct_rem = ct_chunks.remainder();
        if !ct_rem.is_empty() {
            let mut blk = [0u8; 16];
            blk[..ct_rem.len()].copy_from_slice(ct_rem);
            y = self.mul_h(y ^ u128::from_be_bytes(blk));
        }
        let mut len_blk = [0u8; 16];
        len_blk[0..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
        len_blk[8..16].copy_from_slice(&((ciphertext.len() as u64) * 8).to_be_bytes());
        y = self.mul_h(y ^ u128::from_be_bytes(len_blk));
        y.to_be_bytes()
    }

    pub fn verify_tag_nonce12(&self, raw: &[u8]) -> bool {
        if raw.len() < 28 {
            return false;
        }
        let mut j0 = [0u8; 16];
        j0[..12].copy_from_slice(&raw[..12]);
        j0[15] = 1;
        let tag_mask = self.aes.encrypt_block(&j0);
        let ct_len = raw.len() - 12 - 16;
        let expected = self.ghash(&[], &raw[12..12 + ct_len]);
        let tag = &raw[12 + ct_len..];
        let mut diff = 0u8;
        for i in 0..16 {
            diff |= expected[i] ^ tag_mask[i] ^ tag[i];
        }
        diff == 0
    }

    pub fn open(&self, nonce: &[u8; 12], aad: &[u8], ciphertext_and_tag: &[u8]) -> Option<Vec<u8>> {
        if ciphertext_and_tag.len() < 16 {
            return None;
        }
        let ct_len = ciphertext_and_tag.len() - 16;
        let ct = &ciphertext_and_tag[..ct_len];
        let tag = &ciphertext_and_tag[ct_len..];

        let mut j0 = [0u8; 16];
        j0[..12].copy_from_slice(nonce);
        j0[15] = 1;

        let tag_mask = self.aes.encrypt_block(&j0);
        let mut expected_tag = self.ghash(aad, ct);
        for i in 0..16 {
            expected_tag[i] ^= tag_mask[i];
        }
        if !ct_eq_16(&expected_tag, tag) {
            return None;
        }

        let mut out = Vec::with_capacity(ct_len);
        let mut ctr = 2u32;
        for chunk in ct.chunks(16) {
            let mut icb = j0;
            icb[12..16].copy_from_slice(&ctr.to_be_bytes());
            ctr = ctr.wrapping_add(1);
            let ks = self.aes.encrypt_block(&icb);
            for (i, &b) in chunk.iter().enumerate() {
                out.push(b ^ ks[i]);
            }
        }
        Some(out)
    }
}

pub fn aes_gcm_open(
    key: &[u8],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext_and_tag: &[u8],
) -> Option<Vec<u8>> {
    AesGcmPreparedKey::new(key)?.open(nonce, aad, ciphertext_and_tag)
}

// ---------------------------------------------------------------------------
// RFC 8439 ChaCha20-Poly1305 Authenticated Decryption
// ---------------------------------------------------------------------------

#[inline]
fn quarter_round(st: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    st[a] = st[a].wrapping_add(st[b]);
    st[d] ^= st[a];
    st[d] = st[d].rotate_left(16);

    st[c] = st[c].wrapping_add(st[d]);
    st[b] ^= st[c];
    st[b] = st[b].rotate_left(12);

    st[a] = st[a].wrapping_add(st[b]);
    st[d] ^= st[a];
    st[d] = st[d].rotate_left(8);

    st[c] = st[c].wrapping_add(st[d]);
    st[b] ^= st[c];
    st[b] = st[b].rotate_left(7);
}

fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut init = [0u32; 16];
    init[0] = 0x6170_7865;
    init[1] = 0x3320_646e;
    init[2] = 0x7962_2d32;
    init[3] = 0x6b20_6574;
    for i in 0..8 {
        let b = i * 4;
        init[4 + i] = u32::from_le_bytes([key[b], key[b + 1], key[b + 2], key[b + 3]]);
    }
    init[12] = counter;
    for i in 0..3 {
        let b = i * 4;
        init[13 + i] = u32::from_le_bytes([nonce[b], nonce[b + 1], nonce[b + 2], nonce[b + 3]]);
    }

    let mut x = init;
    for _ in 0..10 {
        quarter_round(&mut x, 0, 4, 8, 12);
        quarter_round(&mut x, 1, 5, 9, 13);
        quarter_round(&mut x, 2, 6, 10, 14);
        quarter_round(&mut x, 3, 7, 11, 15);
        quarter_round(&mut x, 0, 5, 10, 15);
        quarter_round(&mut x, 1, 6, 11, 12);
        quarter_round(&mut x, 2, 7, 8, 13);
        quarter_round(&mut x, 3, 4, 9, 14);
    }

    let mut out = [0u8; 64];
    for i in 0..16 {
        let w = x[i].wrapping_add(init[i]).to_le_bytes();
        out[i * 4..i * 4 + 4].copy_from_slice(&w);
    }
    out
}

fn poly1305_mac(otk: &[u8; 32], aad: &[u8], ct: &[u8]) -> [u8; 16] {
    const M44: u128 = (1u128 << 44) - 1;
    const M42: u128 = (1u128 << 42) - 1;

    let mut r_bytes = [0u8; 16];
    r_bytes.copy_from_slice(&otk[0..16]);
    r_bytes[3] &= 15;
    r_bytes[7] &= 15;
    r_bytes[11] &= 15;
    r_bytes[15] &= 15;
    r_bytes[4] &= 252;
    r_bytes[8] &= 252;
    r_bytes[12] &= 252;

    let r_raw = u128::from_le_bytes(r_bytes);
    let r0 = r_raw & M44;
    let r1 = (r_raw >> 44) & M44;
    let r2 = r_raw >> 88;
    let s1 = r1 * 20;
    let s2 = r2 * 20;

    let mut h0 = 0u128;
    let mut h1 = 0u128;
    let mut h2 = 0u128;

    let mut feed_block = |blk: &[u8; 16]| {
        let n_raw = u128::from_le_bytes(*blk);
        let hibit = 1u128 << 40; // bit 128 >> 88

        let t0 = h0 + (n_raw & M44);
        let t1 = h1 + ((n_raw >> 44) & M44);
        let t2 = h2 + (n_raw >> 88) + hibit;

        let d0 = t0 * r0 + t1 * s2 + t2 * s1;
        let mut d1 = t0 * r1 + t1 * r0 + t2 * s2;
        let mut d2 = t0 * r2 + t1 * r1 + t2 * r0;

        let mut c = d0 >> 44;
        h0 = d0 & M44;
        d1 += c;
        c = d1 >> 44;
        h1 = d1 & M44;
        d2 += c;
        c = d2 >> 42;
        h2 = d2 & M42;
        h0 += c * 5;
        c = h0 >> 44;
        h0 &= M44;
        h1 += c;
    };

    let feed_padded = |data: &[u8], cb: &mut dyn FnMut(&[u8; 16])| {
        for chunk in data.chunks(16) {
            let mut padded = [0u8; 16];
            padded[..chunk.len()].copy_from_slice(chunk);
            cb(&padded);
        }
    };

    feed_padded(aad, &mut feed_block);
    feed_padded(ct, &mut feed_block);

    let mut lens = [0u8; 16];
    lens[0..8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
    lens[8..16].copy_from_slice(&(ct.len() as u64).to_le_bytes());
    feed_block(&lens);

    let mut c = h1 >> 44;
    h1 &= M44;
    h2 += c;
    c = h2 >> 42;
    h2 &= M42;
    h0 += c * 5;
    c = h0 >> 44;
    h0 &= M44;
    h1 += c;
    c = h1 >> 44;
    h1 &= M44;
    h2 += c;
    c = h2 >> 42;
    h2 &= M42;
    h0 += c * 5;
    c = h0 >> 44;
    h0 &= M44;
    h1 += c;

    let mut g0 = h0 + 5;
    c = g0 >> 44;
    g0 &= M44;
    let mut g1 = h1 + c;
    c = g1 >> 44;
    g1 &= M44;
    let g2 = h2 + c;
    if (g2 >> 42) != 0 {
        h0 = g0;
        h1 = g1;
        h2 = g2 & M42;
    }

    let h_u128 = h0 | (h1 << 44) | (h2 << 88);
    let s_u128 = u128::from_le_bytes(otk[16..32].try_into().unwrap());
    h_u128.wrapping_add(s_u128).to_le_bytes()
}

pub fn chacha20_poly1305_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext_and_tag: &[u8],
) -> Option<Vec<u8>> {
    if ciphertext_and_tag.len() < 16 {
        return None;
    }
    let ct_len = ciphertext_and_tag.len() - 16;
    let ct = &ciphertext_and_tag[..ct_len];
    let tag = &ciphertext_and_tag[ct_len..];

    let blk0 = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&blk0[..32]);
    let computed = poly1305_mac(&otk, aad, ct);
    if !ct_eq_16(&computed, tag) {
        return None;
    }

    let mut out = Vec::with_capacity(ct_len);
    let mut counter = 1u32;
    for chunk in ct.chunks(64) {
        let ks = chacha20_block(key, counter, nonce);
        counter = counter.wrapping_add(1);
        for (i, &b) in chunk.iter().enumerate() {
            out.push(b ^ ks[i]);
        }
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// TLS 1.2 & TLS 1.3 Record Layer Decryption (Matches Go `halfConn.decrypt`)
// ---------------------------------------------------------------------------

fn valid_tls_record_header(hdr: &[u8]) -> Option<(u8, u16, usize)> {
    if hdr.len() < 5 {
        return None;
    }
    let rtype = hdr[0];
    if !(0x14..=0x17).contains(&rtype) {
        return None;
    }
    let ver = u16::from_be_bytes([hdr[1], hdr[2]]);
    if !matches!(ver, 0x0301..=0x0304) {
        return None;
    }
    let rlen = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    if rlen == 0 || rlen > MAX_TLS_CIPHERTEXT_RECORD_LEN {
        return None;
    }
    Some((rtype, ver, rlen))
}

fn decrypt_single_record_at_seq(
    state: &TlsHalfConnState,
    record: &[u8],
    offset: usize,
    seq: u64,
) -> Option<DecryptedTlsRecord> {
    let (outer_type, _wire_ver, rec_len) = valid_tls_record_header(record)?;
    let wire_len = 5 + rec_len;
    if record.len() < wire_len || outer_type == 0x14 {
        return None;
    }
    let payload = &record[5..wire_len];
    let is_tls13 = state.tls_version == 0x0304;
    if is_tls13 && outer_type != 0x17 {
        return None;
    }

    let (nonce, ct_and_tag): ([u8; 12], &[u8]) = match state.mode {
        TlsAeadMode::PrefixNonceAesGcm => {
            if state.nonce_material.len() < 4 || payload.len() < 8 + 16 {
                return None;
            }
            let mut n = [0u8; 12];
            n[..4].copy_from_slice(&state.nonce_material[..4]);
            n[4..12].copy_from_slice(&payload[..8]);
            (n, &payload[8..])
        }
        TlsAeadMode::XorNonceAesGcm | TlsAeadMode::XorNonceChaCha20Poly1305 => {
            if state.nonce_material.len() != 12 || payload.len() < 16 {
                return None;
            }
            let mut n = [0u8; 12];
            n.copy_from_slice(&state.nonce_material);
            let sb = seq.to_be_bytes();
            for i in 0..8 {
                n[4 + i] ^= sb[i];
            }
            (n, payload)
        }
    };

    let aad: Vec<u8> = if is_tls13 {
        record[..5].to_vec()
    } else {
        let pt_len = ct_and_tag.len().checked_sub(16)? as u16;
        let mut v = Vec::with_capacity(13);
        v.extend_from_slice(&seq.to_be_bytes());
        v.extend_from_slice(&record[..3]);
        v.extend_from_slice(&pt_len.to_be_bytes());
        v
    };

    for (k_idx, key) in state.key_candidates.iter().enumerate() {
        let opened = match state.mode {
            TlsAeadMode::PrefixNonceAesGcm | TlsAeadMode::XorNonceAesGcm => {
                aes_gcm_open(key, &nonce, &aad, ct_and_tag)
            }
            TlsAeadMode::XorNonceChaCha20Poly1305 => {
                let Ok(k32) = <[u8; 32]>::try_from(key.as_slice()) else {
                    continue;
                };
                chacha20_poly1305_open(&k32, &nonce, &aad, ct_and_tag)
            }
        };
        let Some(mut pt) = opened else {
            continue;
        };

        let inner_type = if is_tls13 {
            let Some(pos) = pt.iter().rposition(|&b| b != 0) else {
                continue;
            };
            let it = pt[pos];
            pt.truncate(pos);
            it
        } else {
            outer_type
        };

        return Some(DecryptedTlsRecord {
            record_offset: offset,
            record_wire_len: wire_len,
            outer_type,
            inner_type,
            matched_seq: seq,
            key_candidate_index: k_idx,
            tls_version: state.tls_version,
            aead_algorithm: algorithm_name(state.mode, key.len()).to_string(),
            plaintext: pt,
        });
    }
    None
}

/// Scans a captured TLS byte stream (e.g., kernel `sk_buff` queue or `tls.Conn.rawInput`),
/// trying `seq` candidates inside `[seq_lo, seq_hi]`. Tracks sequence number advances across
/// consecutive records (including TLS 1.3 post-handshake `NewSessionTicket` inner_type=22).
pub fn decrypt_tls_stream(
    state: &TlsHalfConnState,
    stream: &[u8],
    seq_lo: u64,
    seq_hi: u64,
) -> Vec<DecryptedTlsRecord> {
    if state.key_candidates.is_empty() || stream.len() < 21 || seq_lo > seq_hi {
        return Vec::new();
    }
    let slice = &stream[..stream.len().min(MAX_STREAM_SCAN_BYTES)];
    let mut results = Vec::new();
    let mut trials = 0usize;

    let mut seq_order: Vec<u64> = Vec::with_capacity((seq_hi - seq_lo + 1) as usize);
    if state.seq >= seq_lo && state.seq <= seq_hi {
        seq_order.push(state.seq);
    }
    for s in seq_lo..=seq_hi {
        if s != state.seq {
            seq_order.push(s);
        }
    }

    let mut pos = 0usize;
    let mut next_expected_seq: Option<u64> = None;

    while pos + 5 <= slice.len() && trials < MAX_AEAD_TRIALS_PER_STREAM {
        let Some((rtype, _ver, rlen)) = valid_tls_record_header(&slice[pos..]) else {
            if next_expected_seq.is_some() {
                // Once synchronized, if trailing partial fragment occurs, stop advancing mid-junk unless another header exists.
                next_expected_seq = None;
            }
            pos += 1;
            continue;
        };
        let wire_len = 5 + rlen;
        if pos + wire_len > slice.len() {
            pos += 1;
            continue;
        }
        if state.tls_version == 0x0304 && rtype == 0x14 {
            // RFC 8446 Appendix D.4: ignore unencrypted ChangeCipherSpec in TLS 1.3.
            pos += wire_len;
            continue;
        }
        if state.tls_version == 0x0304 && rtype != 0x17 {
            pos += wire_len;
            continue;
        }

        let record = &slice[pos..pos + wire_len];
        let mut matched: Option<DecryptedTlsRecord> = None;
        if let Some(exp) = next_expected_seq {
            trials += 1;
            matched = decrypt_single_record_at_seq(state, record, pos, exp);
            if matched.is_none() {
                for &s in &seq_order {
                    if s == exp {
                        continue;
                    }
                    if trials >= MAX_AEAD_TRIALS_PER_STREAM {
                        break;
                    }
                    trials += 1;
                    if let Some(dec) = decrypt_single_record_at_seq(state, record, pos, s) {
                        matched = Some(dec);
                        break;
                    }
                }
            }
        } else {
            for &s in &seq_order {
                if trials >= MAX_AEAD_TRIALS_PER_STREAM {
                    break;
                }
                trials += 1;
                if let Some(dec) = decrypt_single_record_at_seq(state, record, pos, s) {
                    matched = Some(dec);
                    break;
                }
            }
        }

        if let Some(dec) = matched {
            next_expected_seq = Some(dec.matched_seq.saturating_add(1));
            pos += dec.record_wire_len;
            results.push(dec);
        } else {
            pos += 1;
        }
    }

    results
}

fn gf128_pow(mut base: u128, mut exp: usize) -> u128 {
    let mut res = 1u128 << 127; // NIST bit-reflected multiplicative identity
    while exp > 0 {
        if exp & 1 != 0 {
            res = gf128_mul(res, base);
        }
        exp >>= 1;
        if exp > 0 {
            base = gf128_mul(base, base);
        }
    }
    res
}

fn aes_gcm_ctr_decrypt(aes: &AesKey, j0: &[u8; 16], ct: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(ct.len());
    let mut ctr = 2u32;
    for chunk in ct.chunks(16) {
        let mut icb = *j0;
        icb[12..16].copy_from_slice(&ctr.to_be_bytes());
        ctr = ctr.wrapping_add(1);
        let ks = aes.encrypt_block(&icb);
        for (i, &b) in chunk.iter().enumerate() {
            out.push(b ^ ks[i]);
        }
    }
    out
}

/// Scans `buf` for framed TLS Application Data records (`0x17 0x03 0x01..0x03`).
pub fn carve_tls_ciphertext_records(buf: &[u8], max_records: usize) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    if buf.len() < 22 || max_records == 0 {
        return out;
    }
    let mut i = 0usize;
    while i + 22 <= buf.len() {
        if buf[i] == 0x17 && buf[i + 1] == 0x03 && (0x01..=0x03).contains(&buf[i + 2]) {
            let rec_len = u16::from_be_bytes([buf[i + 3], buf[i + 4]]) as usize;
            if (17..=16_640).contains(&rec_len) && i + 5 + rec_len <= buf.len() {
                out.push((i, 5 + rec_len));
                if out.len() >= max_records {
                    break;
                }
            }
        }
        i += 1;
    }
    out
}

/// Tests each framed TLS record in `stream` against every `seq` inside `[seq_lo, seq_hi]`
/// independently, recovering out-of-order or already-consumed historical records.
pub fn decrypt_tls_records_any_seq(
    state: &TlsHalfConnState,
    stream: &[u8],
    seq_lo: u64,
    seq_hi: u64,
) -> Vec<DecryptedTlsRecord> {
    if state.key_candidates.is_empty() || stream.len() < 22 || seq_lo > seq_hi {
        return Vec::new();
    }
    let slice = &stream[..stream.len().min(MAX_STREAM_SCAN_BYTES)];
    let candidates = carve_tls_ciphertext_records(slice, 128);
    let mut results = Vec::new();
    let mut trials = 0usize;
    let mut covered_until = 0usize;
    let mut next_hint: Option<u64> = None;

    for (off, wire_len) in candidates {
        if off < covered_until {
            continue;
        }
        if trials >= MAX_ANY_SEQ_TRIALS_PER_STREAM {
            break;
        }
        let rec = &slice[off..off + wire_len];
        let mut matched = None;
        if let Some(hint) = next_hint {
            if hint >= seq_lo && hint <= seq_hi {
                trials += 1;
                matched = decrypt_single_record_at_seq(state, rec, off, hint);
            }
        }
        if matched.is_none() {
            if state.seq >= seq_lo && state.seq <= seq_hi && next_hint != Some(state.seq) {
                trials += 1;
                matched = decrypt_single_record_at_seq(state, rec, off, state.seq);
            }
            if matched.is_none() {
                for s in seq_lo..=seq_hi {
                    if Some(s) == next_hint || s == state.seq {
                        continue;
                    }
                    if trials >= MAX_ANY_SEQ_TRIALS_PER_STREAM {
                        break;
                    }
                    trials += 1;
                    if let Some(dec) = decrypt_single_record_at_seq(state, rec, off, s) {
                        matched = Some(dec);
                        break;
                    }
                }
            }
        }
        if let Some(dec) = matched {
            covered_until = off + wire_len;
            next_hint = Some(dec.matched_seq.saturating_add(1));
            results.push(dec);
        }
    }
    results
}

/// Algebraically recovers `J_0 = AES_K^{-1}(GHASH(H, AAD, CT) XOR tag)` for an AES-128/256
/// key schedule without knowing exact TLS struct field offsets, requiring all 128 bits of
/// authentication (`[0,0,0,1]` counter suffix + nonce/salt neighborhood confirmation).
pub fn try_decrypt_aes_gcm_with_carved_key(
    key: &[u8],
    neighborhoods: &[Vec<u8>],
    record: &[u8],
    max_seq: u64,
) -> Option<DecryptedTlsRecord> {
    let (outer_type, wire_ver, rec_len) = valid_tls_record_header(record)?;
    if outer_type != 0x17
        || !(0x0301..=0x0303).contains(&wire_ver)
        || !(17..=16_640).contains(&rec_len)
        || record.len() < 5 + rec_len
    {
        return None;
    }
    let rec = &record[..5 + rec_len];
    let aes = AesKey::new(key)?;
    let h = aes.encrypt_zero_block();
    let alg = match key.len() {
        16 => "AES-128-GCM",
        24 => "AES-192-GCM",
        32 => "AES-256-GCM",
        _ => "AES-GCM",
    };

    // 1. Try TLS 1.3 (`XorNonceAesGcm`) via direct algebraic J_0 recovery.
    let ct13 = &rec[5..5 + rec_len - 16];
    let tag13 = &rec[5 + rec_len - 16..5 + rec_len];
    let mut s_blk = ghash(h, &rec[..5], ct13);
    for i in 0..16 {
        s_blk[i] ^= tag13[i];
    }
    let j0_13 = aes.decrypt_block(&s_blk);
    if j0_13[12..16] == [0, 0, 0, 1] {
        let max_delta = max_seq.min(u32::MAX as u64) as u32;
        let mut matched_delta: Option<u32> = None;
        'nb_tls13: for nb in neighborhoods {
            if nb.len() < 12 {
                continue;
            }
            for w in nb.windows(12) {
                if w[0..8] == j0_13[0..8] {
                    let delta = u32::from_be_bytes([
                        w[8] ^ j0_13[8],
                        w[9] ^ j0_13[9],
                        w[10] ^ j0_13[10],
                        w[11] ^ j0_13[11],
                    ]);
                    if delta <= max_delta {
                        matched_delta = Some(delta);
                        break 'nb_tls13;
                    }
                }
            }
        }
        if let Some(delta) = matched_delta {
            let mut pt = aes_gcm_ctr_decrypt(&aes, &j0_13, ct13);
            if let Some(pos) = pt.iter().rposition(|&b| b != 0) {
                let inner_type = pt[pos];
                if matches!(inner_type, 21..=23) {
                    pt.truncate(pos);
                    return Some(DecryptedTlsRecord {
                        record_offset: 0,
                        record_wire_len: 5 + rec_len,
                        outer_type,
                        inner_type,
                        matched_seq: delta as u64,
                        key_candidate_index: 0,
                        tls_version: 0x0304,
                        aead_algorithm: alg.to_string(),
                        plaintext: pt,
                    });
                }
            }
        }
    }

    // 2. Try TLS 1.2 (`PrefixNonceAesGcm`: 8-byte explicit nonce + 16-byte tag) via linear GHASH delta.
    if rec_len >= 24 {
        let explicit_nonce = &rec[5..13];
        let ct12 = &rec[13..5 + rec_len - 16];
        let tag12: [u8; 16] = rec[5 + rec_len - 16..5 + rec_len].try_into().ok()?;
        let pt_len_u16 = ct12.len() as u16;
        let mut aad0 = [0u8; 13];
        aad0[8..11].copy_from_slice(&rec[..3]);
        aad0[11..13].copy_from_slice(&pt_len_u16.to_be_bytes());

        let base_y = u128::from_be_bytes(ghash(h, &aad0, ct12)) ^ u128::from_be_bytes(tag12);
        let h_pow = gf128_pow(h, ct12.len().div_ceil(16) + 2);

        for seq in 0..=max_seq {
            let s_u128 = if seq == 0 {
                base_y
            } else {
                base_y ^ gf128_mul((seq as u128) << 64, h_pow)
            };
            let j0 = aes.decrypt_block(&s_u128.to_be_bytes());
            if j0[12..16] == [0, 0, 0, 1] && &j0[4..12] == explicit_nonce {
                let salt = &j0[..4];
                if neighborhoods
                    .iter()
                    .any(|nb| nb.windows(4).any(|w| w == salt))
                {
                    let pt = aes_gcm_ctr_decrypt(&aes, &j0, ct12);
                    return Some(DecryptedTlsRecord {
                        record_offset: 0,
                        record_wire_len: 5 + rec_len,
                        outer_type,
                        inner_type: outer_type,
                        matched_seq: seq,
                        key_candidate_index: 0,
                        tls_version: 0x0303,
                        aead_algorithm: alg.to_string(),
                        plaintext: pt,
                    });
                }
            }
        }
    }

    None
}

/// Attempts ChaCha20-Poly1305 decryption of a single TLS record using a carved `(key, nonce_sample)`
/// pair (`nonce_sample = base_iv XOR be96(s_mem)`). Verifies the 128-bit Poly1305 tag before
/// decrypting any payload bytes.
pub fn try_decrypt_chacha_with_candidate(
    cand: &CarvedChaChaCandidate,
    record: &[u8],
    max_seq: u64,
) -> Option<DecryptedTlsRecord> {
    let (outer_type, wire_ver, rec_len) = valid_tls_record_header(record)?;
    if outer_type != 0x17
        || !(0x0301..=0x0303).contains(&wire_ver)
        || !(16..=16_640).contains(&rec_len)
        || record.len() < 5 + rec_len
    {
        return None;
    }
    let rec = &record[..5 + rec_len];
    let payload = &rec[5..5 + rec_len];

    // 1. TLS 1.3 (`rec_len >= 17`): AAD is the 5-byte header, nonce = nonce_sample XOR be96(delta).
    if rec_len >= 17 {
        for delta in 0..=max_seq {
            let mut nonce = cand.nonce_sample;
            let db = delta.to_be_bytes();
            for i in 0..8 {
                nonce[4 + i] ^= db[i];
            }
            if let Some(mut pt) = chacha20_poly1305_open(&cand.key, &nonce, &rec[..5], payload) {
                if let Some(pos) = pt.iter().rposition(|&b| b != 0) {
                    let inner_type = pt[pos];
                    if matches!(inner_type, 21..=23) {
                        pt.truncate(pos);
                        return Some(DecryptedTlsRecord {
                            record_offset: 0,
                            record_wire_len: 5 + rec_len,
                            outer_type,
                            inner_type,
                            matched_seq: delta,
                            key_candidate_index: 0,
                            tls_version: 0x0304,
                            aead_algorithm: "ChaCha20-Poly1305".to_string(),
                            plaintext: pt,
                        });
                    }
                }
            }
        }
    }

    // 2. TLS 1.2 RFC 7905 fallback (`rec_len >= 16`, no explicit nonce on wire).
    let pt_len = (rec_len - 16) as u16;
    let s_mem_limit = if cand.basis.contains("fixed_base_iv") {
        0u64
    } else {
        8u64
    };
    let seq_limit = max_seq.min(32);
    for seq in 0..=seq_limit {
        let mut aad = Vec::with_capacity(13);
        aad.extend_from_slice(&seq.to_be_bytes());
        aad.extend_from_slice(&rec[..3]);
        aad.extend_from_slice(&pt_len.to_be_bytes());
        let mut tested_xor = [false; 64];
        for s_mem in 0..=s_mem_limit {
            let eff = s_mem ^ seq;
            if (eff as usize) < tested_xor.len() && tested_xor[eff as usize] {
                continue;
            }
            if (eff as usize) < tested_xor.len() {
                tested_xor[eff as usize] = true;
            }
            let mut nonce = cand.nonce_sample;
            let eb = eff.to_be_bytes();
            for i in 0..8 {
                nonce[4 + i] ^= eb[i];
            }
            if let Some(pt) = chacha20_poly1305_open(&cand.key, &nonce, &aad, payload) {
                return Some(DecryptedTlsRecord {
                    record_offset: 0,
                    record_wire_len: 5 + rec_len,
                    outer_type,
                    inner_type: outer_type,
                    matched_seq: seq,
                    key_candidate_index: 0,
                    tls_version: 0x0303,
                    aead_algorithm: "ChaCha20-Poly1305".to_string(),
                    plaintext: pt,
                });
            }
        }
    }

    None
}

/// Seals a TLS 1.3 AES-GCM application-data record (used by workspace integration tests).
pub fn seal_tls13_aes_gcm_record(
    key: &[u8],
    nonce_mask: &[u8; 12],
    seq: u64,
    plaintext: &[u8],
) -> Option<Vec<u8>> {
    let aes = AesKey::new(key)?;
    let h = aes.encrypt_zero_block();
    let mut inner = Vec::with_capacity(plaintext.len() + 1);
    inner.extend_from_slice(plaintext);
    inner.push(23);
    let wire_len = inner.len() + 16;
    let hdr = [
        0x17u8,
        0x03,
        0x03,
        (wire_len >> 8) as u8,
        (wire_len & 0xff) as u8,
    ];
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce_mask);
    let sb = seq.to_be_bytes();
    for i in 0..8 {
        j0[4 + i] ^= sb[i];
    }
    j0[15] = 1;
    let mut ct = Vec::with_capacity(inner.len() + 16);
    let mut ctr = 2u32;
    for chunk in inner.chunks(16) {
        let mut icb = j0;
        icb[12..16].copy_from_slice(&ctr.to_be_bytes());
        ctr = ctr.wrapping_add(1);
        let ks = aes.encrypt_block(&icb);
        for (i, &b) in chunk.iter().enumerate() {
            ct.push(b ^ ks[i]);
        }
    }
    let tag_mask = aes.encrypt_block(&j0);
    let mut tag = ghash(h, &hdr, &ct);
    for i in 0..16 {
        tag[i] ^= tag_mask[i];
    }
    let mut out = Vec::with_capacity(5 + wire_len);
    out.extend_from_slice(&hdr);
    out.extend_from_slice(&ct);
    out.extend_from_slice(&tag);
    Some(out)
}

/// Seal plaintext with AES-GCM (AES-128/192/256 depending on `key.len()`), returning `ciphertext || tag`.
pub fn seal_aes_gcm(key: &[u8], nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Option<Vec<u8>> {
    let aes = AesKey::new(key)?;
    let h = u128::from_be_bytes(aes.encrypt_block(&[0u8; 16]));
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;

    let mut ct = Vec::with_capacity(plaintext.len() + 16);
    let mut ctr = 2u32;
    for chunk in plaintext.chunks(16) {
        let mut icb = j0;
        icb[12..16].copy_from_slice(&ctr.to_be_bytes());
        ctr = ctr.wrapping_add(1);
        let ks = aes.encrypt_block(&icb);
        for (i, &b) in chunk.iter().enumerate() {
            ct.push(b ^ ks[i]);
        }
    }
    let tag_mask = aes.encrypt_block(&j0);
    let mut tag = ghash(h, aad, &ct);
    for i in 0..16 {
        tag[i] ^= tag_mask[i];
    }
    ct.extend_from_slice(&tag);
    Some(ct)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nist_aes_128_gcm_vector_and_tamper_reject() {
        // NIST SP 800-38D Test Case 3 (128-bit key, 96-bit IV, 256-bit PT)
        let key = hex::decode("feffe9928665731c6d6a8f9467308308").unwrap();
        let iv: [u8; 12] = hex::decode("cafebabefacedbaddecaf888")
            .unwrap()
            .try_into()
            .unwrap();
        let pt_expected = hex::decode(
            "d9313225f88406e5a55909c5aff5269a\
             86a7a9531534f7da2e4c303d8a318a72\
             1c3c0c95956809532fcf0e2449a6b525\
             b16aedf5aa0de657ba637b391aafd255",
        )
        .unwrap();
        let mut ct_tag = hex::decode(
            "42831ec2217774244b7221b784d0d49c\
             e3aa212f2c02a4e035c17e2329aca12e\
             21d514b25466931c7d8f6a5aac84aa05\
             1ba30b396a0aac973d58e091473f5985",
        )
        .unwrap();
        let tag = hex::decode("4d5c2af327cd64a62cf35abd2ba6fab4").unwrap();
        ct_tag.extend_from_slice(&tag);

        let pt = aes_gcm_open(&key, &iv, &[], &ct_tag).expect("NIST vector must decrypt");
        assert_eq!(pt, pt_expected);

        let mut tampered = ct_tag.clone();
        tampered[5] ^= 0x01;
        assert!(aes_gcm_open(&key, &iv, &[], &tampered).is_none());
    }

    #[test]
    fn nist_aes_256_gcm_with_aad_vector() {
        // NIST SP 800-38D Test Case 16 (256-bit key, 96-bit IV, 160-bit AAD)
        let key = hex::decode("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308")
            .unwrap();
        let iv: [u8; 12] = hex::decode("cafebabefacedbaddecaf888")
            .unwrap()
            .try_into()
            .unwrap();
        let aad = hex::decode("feedfacedeadbeeffeedfacedeadbeefabaddad2").unwrap();
        let pt_expected = hex::decode(
            "d9313225f88406e5a55909c5aff5269a\
             86a7a9531534f7da2e4c303d8a318a72\
             1c3c0c95956809532fcf0e2449a6b525\
             b16aedf5aa0de657ba637b39",
        )
        .unwrap();
        let mut ct_tag = hex::decode(
            "522dc1f099567d07f47f37a32a84427d\
             643a8cdcbfe5c0c97598a2bd2555d1aa\
             8cb08e48590dbb3da7b08b1056828838\
             c5f61e6393ba7a0abcc9f662",
        )
        .unwrap();
        let tag = hex::decode("76fc6ece0f4e1768cddf8853bb2d551b").unwrap();
        ct_tag.extend_from_slice(&tag);

        let pt = aes_gcm_open(&key, &iv, &aad, &ct_tag).expect("NIST AES-256 vector must decrypt");
        assert_eq!(pt, pt_expected);
    }

    #[test]
    fn rfc8439_chacha20_poly1305_vector_and_tamper_reject() {
        // RFC 8439 Section 2.8.2 Test Vector
        let key: [u8; 32] =
            hex::decode("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
                .unwrap()
                .try_into()
                .unwrap();
        let iv: [u8; 12] = hex::decode("070000004041424344454647")
            .unwrap()
            .try_into()
            .unwrap();
        let aad = hex::decode("50515253c0c1c2c3c4c5c6c7").unwrap();
        let pt_expected =
            b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let mut ct_tag = hex::decode(
            "d31a8d34648e60db7b86afbc53ef7ec2\
             a4aded51296e08fea9e2b5a736ee62d6\
             3dbea45e8ca9671282fafb69da92728b\
             1a71de0a9e060b2905d6a5b67ecd3b36\
             92ddbd7f2d778b8c9803aee328091b58\
             fab324e4fad675945585808b4831d7bc\
             3ff4def08e4b7a9de576d26586cec64b\
             6116",
        )
        .unwrap();
        let tag = hex::decode("1ae10b594f09e26a7e902ecbd0600691").unwrap();
        ct_tag.extend_from_slice(&tag);

        let pt =
            chacha20_poly1305_open(&key, &iv, &aad, &ct_tag).expect("RFC 8439 vector must decrypt");
        assert_eq!(pt, pt_expected);

        let mut tampered = ct_tag.clone();
        tampered[ct_tag.len() - 1] ^= 0x80;
        assert!(chacha20_poly1305_open(&key, &iv, &aad, &tampered).is_none());
    }

    fn seal_aes_gcm_for_test(
        key: &[u8],
        nonce: &[u8; 12],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Vec<u8> {
        let aes = AesKey::new(key).unwrap();
        let h = u128::from_be_bytes(aes.encrypt_block(&[0u8; 16]));
        let mut j0 = [0u8; 16];
        j0[..12].copy_from_slice(nonce);
        j0[15] = 1;

        let mut ct = Vec::with_capacity(plaintext.len() + 16);
        let mut ctr = 2u32;
        for chunk in plaintext.chunks(16) {
            let mut icb = j0;
            icb[12..16].copy_from_slice(&ctr.to_be_bytes());
            ctr = ctr.wrapping_add(1);
            let ks = aes.encrypt_block(&icb);
            for (i, &b) in chunk.iter().enumerate() {
                ct.push(b ^ ks[i]);
            }
        }
        let tag_mask = aes.encrypt_block(&j0);
        let mut tag = ghash(h, aad, &ct);
        for i in 0..16 {
            tag[i] ^= tag_mask[i];
        }
        ct.extend_from_slice(&tag);
        ct
    }

    fn seal_tls13_record(
        key: &[u8],
        nonce_mask: &[u8; 12],
        seq: u64,
        inner_type: u8,
        plaintext: &[u8],
        zero_pad: usize,
    ) -> Vec<u8> {
        let mut inner = Vec::with_capacity(plaintext.len() + 1 + zero_pad);
        inner.extend_from_slice(plaintext);
        inner.push(inner_type);
        inner.resize(inner.len() + zero_pad, 0);

        let wire_len = inner.len() + 16;
        let hdr = [
            0x17u8,
            0x03,
            0x03,
            (wire_len >> 8) as u8,
            (wire_len & 0xff) as u8,
        ];
        let mut nonce = *nonce_mask;
        let sb = seq.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= sb[i];
        }
        let ct_tag = seal_aes_gcm_for_test(key, &nonce, &hdr, &inner);
        let mut rec = Vec::with_capacity(5 + wire_len);
        rec.extend_from_slice(&hdr);
        rec.extend_from_slice(&ct_tag);
        rec
    }

    #[test]
    fn tls13_stream_handles_ticket_ccs_prefix_and_app_data() {
        let key = hex::decode("00112233445566778899aabbccddeeff").unwrap();
        let nonce_mask: [u8; 12] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        // Simulate word-swapped candidate first and real key second
        let mut swapped = Vec::with_capacity(16);
        for c in key.chunks_exact(4) {
            swapped.extend_from_slice(&[c[3], c[2], c[1], c[0]]);
        }

        let state = TlsHalfConnState {
            tls_version: 0x0304,
            cipher_suite: Some(0x1301),
            mode: TlsAeadMode::XorNonceAesGcm,
            key_candidates: vec![swapped, key.clone()],
            nonce_material: nonce_mask.to_vec(),
            seq: 0,
        };

        let mut stream = vec![0xaa, 0xbb, 0xcc]; // leftover prior fragment bytes
        stream.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]); // TLS 1.3 ChangeCipherSpec
        stream.extend_from_slice(&seal_tls13_record(
            &key,
            &nonce_mask,
            0,
            22,
            b"SESSION_TICKET_BLOB",
            3,
        ));
        stream.extend_from_slice(&seal_tls13_record(
            &key,
            &nonce_mask,
            1,
            23,
            b"GET /secret HTTP/1.1\r\nHost: internal\r\n\r\n",
            0,
        ));

        let recs = decrypt_tls_stream(&state, &stream, 0, 8);
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[0].inner_type, 22);
        assert_eq!(recs[0].matched_seq, 0);
        assert_eq!(recs[1].inner_type, 23);
        assert_eq!(recs[1].matched_seq, 1);
        assert_eq!(recs[1].key_candidate_index, 1);
        assert_eq!(recs[1].aead_algorithm, "AES-128-GCM");
        assert_eq!(
            recs[1].plaintext,
            b"GET /secret HTTP/1.1\r\nHost: internal\r\n\r\n"
        );
    }

    #[test]
    fn tls12_prefix_nonce_aes_gcm_record() {
        let key = hex::decode("0f1e2d3c4b5a69788796a5b4c3d2e1f0").unwrap();
        let prefix = [0x11u8, 0x22, 0x33, 0x44];
        let explicit = [0x01u8, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
        let mut full_nonce = [0u8; 12];
        full_nonce[..4].copy_from_slice(&prefix);
        full_nonce[4..12].copy_from_slice(&explicit);
        let seq = 3u64;
        let plaintext = b"{\"cmd\":\"ping\"}";
        let mut aad = Vec::with_capacity(13);
        aad.extend_from_slice(&seq.to_be_bytes());
        aad.extend_from_slice(&[0x17, 0x03, 0x03]);
        aad.extend_from_slice(&(plaintext.len() as u16).to_be_bytes());

        let ct_tag = seal_aes_gcm_for_test(&key, &full_nonce, &aad, plaintext);
        let wire_len = 8 + ct_tag.len();
        let mut rec = Vec::with_capacity(5 + wire_len);
        rec.extend_from_slice(&[
            0x17,
            0x03,
            0x03,
            (wire_len >> 8) as u8,
            (wire_len & 0xff) as u8,
        ]);
        rec.extend_from_slice(&explicit);
        rec.extend_from_slice(&ct_tag);

        let state = TlsHalfConnState {
            tls_version: 0x0303,
            cipher_suite: Some(0xc02f),
            mode: TlsAeadMode::PrefixNonceAesGcm,
            key_candidates: vec![key],
            nonce_material: prefix.to_vec(),
            seq: 2,
        };
        let recs = decrypt_tls_stream(&state, &rec, 0, 5);
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].matched_seq, 3);
        assert_eq!(recs[0].inner_type, 23);
        assert_eq!(recs[0].plaintext, plaintext);
    }

    fn seal_chacha_poly1305_for_test(
        key: &[u8; 32],
        nonce: &[u8; 12],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Vec<u8> {
        let blk0 = chacha20_block(key, 0, nonce);
        let mut otk = [0u8; 32];
        otk.copy_from_slice(&blk0[..32]);
        let mut ct = Vec::with_capacity(plaintext.len() + 16);
        let mut counter = 1u32;
        for chunk in plaintext.chunks(64) {
            let ks = chacha20_block(key, counter, nonce);
            counter = counter.wrapping_add(1);
            for (i, &b) in chunk.iter().enumerate() {
                ct.push(b ^ ks[i]);
            }
        }
        let tag = poly1305_mac(&otk, aad, &ct);
        ct.extend_from_slice(&tag);
        ct
    }

    #[test]
    fn aes_decrypt_block_and_schedule_scanner_be_and_le_roundtrip() {
        let k128 = hex::decode("00112233445566778899aabbccddeeff").unwrap();
        let k256 = hex::decode("feffe9928665731c6d6a8f946730830811223344556677889900aabbccddeeff")
            .unwrap();
        let blk = *b"0123456789abcdef";

        let a128 = AesKey::new(&k128).unwrap();
        assert_eq!(a128.decrypt_block(&a128.encrypt_block(&blk)), blk);
        let a256 = AesKey::new(&k256).unwrap();
        assert_eq!(a256.decrypt_block(&a256.encrypt_block(&blk)), blk);

        // Serialize AES-128 BE, AES-256 BE, and AES-256 LE word-swapped into a noisy buffer.
        let mut buf = vec![0x5au8; 512];
        for (i, &w) in a128.rk[..44].iter().enumerate() {
            let off = 20 + i * 4;
            buf[off..off + 4].copy_from_slice(&w.to_be_bytes());
        }
        for (i, &w) in a256.rk[..60].iter().enumerate() {
            let off = 240 + i * 4;
            buf[off..off + 4].copy_from_slice(&w.to_le_bytes());
        }

        let hits = scan_aes_key_schedules(&buf);
        assert!(hits
            .iter()
            .any(|h| h.offset == 20 && h.key == k128 && !h.word_swapped));
        assert!(hits
            .iter()
            .any(|h| h.offset == 240 && h.key == k256 && h.word_swapped));
    }

    #[test]
    fn carved_j0_aes_gcm_decrypts_tls13_and_tls12_with_tamper_reject() {
        let key = hex::decode("102030405060708090a0b0c0d0e0f000112233445566778899aabbccddeeff00")
            .unwrap();
        let base_iv = [0xa1u8, 0xb2, 0xc3, 0xd4, 0x05, 0x06, 0x07, 0x08, 0, 0, 0, 9];
        // Simulate OpenSSL 3 storing `last_nonce = base_iv XOR 5` in PROV_GCM_CTX
        let mut stored_iv = base_iv;
        stored_iv[11] ^= 5;
        let mut nb = vec![0x77u8; 128];
        nb[40..52].copy_from_slice(&stored_iv);
        let neighborhoods = vec![nb];

        // TLS 1.3 historical record at seq=1 while in-memory nonce reflects seq=5
        let rec13 = seal_tls13_record(&key, &base_iv, 1, 23, b"py-openssl-aes256-secret-1101", 2);
        let dec13 = try_decrypt_aes_gcm_with_carved_key(&key, &neighborhoods, &rec13, 64)
            .expect("TLS 1.3 J0 recovery must decrypt");
        assert_eq!(dec13.tls_version, 0x0304);
        assert_eq!(dec13.aead_algorithm, "AES-256-GCM");
        assert_eq!(dec13.plaintext, b"py-openssl-aes256-secret-1101");

        let mut bad13 = rec13.clone();
        bad13[12] ^= 1;
        assert!(try_decrypt_aes_gcm_with_carved_key(&key, &neighborhoods, &bad13, 64).is_none());

        // TLS 1.2 record at seq=7 with 4-byte salt inside neighborhood
        let explicit = [0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let mut full_nonce = [0u8; 12];
        full_nonce[..4].copy_from_slice(&base_iv[..4]);
        full_nonce[4..12].copy_from_slice(&explicit);
        let pt12 = b"GET /tls12-carved HTTP/1.1\r\n\r\n";
        let mut aad12 = Vec::with_capacity(13);
        aad12.extend_from_slice(&7u64.to_be_bytes());
        aad12.extend_from_slice(&[0x17, 0x03, 0x03]);
        aad12.extend_from_slice(&(pt12.len() as u16).to_be_bytes());
        let ct12 = seal_aes_gcm_for_test(&key, &full_nonce, &aad12, pt12);
        let wire_len12 = 8 + ct12.len();
        let mut rec12 = vec![
            0x17,
            0x03,
            0x03,
            (wire_len12 >> 8) as u8,
            (wire_len12 & 0xff) as u8,
        ];
        rec12.extend_from_slice(&explicit);
        rec12.extend_from_slice(&ct12);

        let dec12 = try_decrypt_aes_gcm_with_carved_key(&key, &neighborhoods, &rec12, 32)
            .expect("TLS 1.2 linear GHASH J0 recovery must decrypt");
        assert_eq!(dec12.tls_version, 0x0303);
        assert_eq!(dec12.matched_seq, 7);
        assert_eq!(dec12.plaintext, pt12);
    }

    #[test]
    fn carved_chacha_and_any_seq_handle_out_of_order_records() {
        let key: [u8; 32] =
            hex::decode("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
                .unwrap()
                .try_into()
                .unwrap();
        let base_iv = [0x10u8, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0, 0, 0, 0];
        let mut sample = base_iv;
        sample[11] ^= 4; // OpenSSL XORed last seq = 4

        let inner = b"py-openssl-chacha-secret-1102\x17";
        let mut nonce2 = base_iv;
        nonce2[11] ^= 2;
        let wire_len = inner.len() + 16;
        let hdr = [
            0x17u8,
            0x03,
            0x03,
            (wire_len >> 8) as u8,
            (wire_len & 0xff) as u8,
        ];
        let ct = seal_chacha_poly1305_for_test(&key, &nonce2, &hdr, inner);
        let mut rec = hdr.to_vec();
        rec.extend_from_slice(&ct);

        let cand = CarvedChaChaCandidate {
            key,
            nonce_sample: sample,
            basis: "openssl_chacha_candidate".to_string(),
        };
        let dec = try_decrypt_chacha_with_candidate(&cand, &rec, 16)
            .expect("Carved ChaCha candidate must decrypt TLS 1.3 record");
        assert_eq!(dec.plaintext, b"py-openssl-chacha-secret-1102");

        // Also test decrypt_tls_records_any_seq on non-monotonic historical records (seq 5 followed by seq 1)
        let mut aes_stream = seal_tls13_record(&key, &base_iv, 5, 23, b"rec-five", 0);
        aes_stream.extend_from_slice(&seal_tls13_record(&key, &base_iv, 1, 23, b"rec-one", 0));
        let st = TlsHalfConnState {
            tls_version: 0x0304,
            cipher_suite: Some(0x1302),
            mode: TlsAeadMode::XorNonceAesGcm,
            key_candidates: vec![key.to_vec()],
            nonce_material: base_iv.to_vec(),
            seq: 6,
        };
        let any_recs = decrypt_tls_records_any_seq(&st, &aes_stream, 0, 10);
        assert_eq!(any_recs.len(), 2);
        assert_eq!(any_recs[0].matched_seq, 5);
        assert_eq!(any_recs[1].matched_seq, 1);
    }

    #[test]
    fn round_key_backward_inversion_aes128_aes192_aes256_and_dec_schedule() {
        let k128 = hex::decode("00112233445566778899aabbccddeeff").unwrap();
        let k192 = hex::decode("00112233445566778899aabbccddeeff0123456789abcdef").unwrap();
        let k256 = hex::decode("feffe9928665731c6d6a8f946730830811223344556677889900aabbccddeeff")
            .unwrap();

        // 1. Invert AES-128 from last round key only (words 40..44)
        let a128 = AesKey::new(&k128).unwrap();
        assert_eq!(
            invert_aes_round_words_to_master_key(&a128.rk[40..44], 40, 4).as_deref(),
            Some(k128.as_slice())
        );

        // 2. Invert AES-192 from final 6 words (words 46..52)
        let a192 = AesKey::new(&k192).unwrap();
        assert_eq!(
            invert_aes_round_words_to_master_key(&a192.rk[46..52], 46, 6).as_deref(),
            Some(k192.as_slice())
        );

        // 3. Invert AES-256 from final 8 words (words 52..60)
        let a256 = AesKey::new(&k256).unwrap();
        assert_eq!(
            invert_aes_round_words_to_master_key(&a256.rk[52..60], 52, 8).as_deref(),
            Some(k256.as_slice())
        );

        // 4. Scanner recovers master key even when W[0..8] was wiped in memory!
        let mut wiped_buf = vec![0u8; 300];
        for (i, &w) in a256.rk[..60].iter().enumerate() {
            let off = 16 + i * 4;
            wiped_buf[off..off + 4].copy_from_slice(&w.to_be_bytes());
        }
        for b in &mut wiped_buf[16..16 + 32] {
            *b = 0;
        }
        let hits = scan_aes_key_schedules(&wiped_buf);
        assert!(
            hits.iter().any(|h| h.offset == 16 && h.key == k256),
            "Scanner must invert wiped-head AES-256 round keys back to master key"
        );

        // 5. Equivalent Inverse Cipher (`dec` schedule with InvMixColumns on interior rounds)
        // Construct `dec` from `a256` where InvMixColumns is inverse of forward `mix_columns_word`
        let inv_mix_word = |w: u32| -> u32 {
            let [a0, a1, a2, a3] = w.to_be_bytes();
            let mul = |x: u8, c: u8| gf256_mul(x, c);
            let r0 = mul(a0, 14) ^ mul(a1, 11) ^ mul(a2, 13) ^ mul(a3, 9);
            let r1 = mul(a0, 9) ^ mul(a1, 14) ^ mul(a2, 11) ^ mul(a3, 13);
            let r2 = mul(a0, 13) ^ mul(a1, 9) ^ mul(a2, 14) ^ mul(a3, 11);
            let r3 = mul(a0, 11) ^ mul(a1, 13) ^ mul(a2, 9) ^ mul(a3, 14);
            u32::from_be_bytes([r0, r1, r2, r3])
        };
        let mut dec256 = [0u32; 60];
        for r in 0..=14 {
            let enc_r = 14 - r;
            for c in 0..4 {
                let w = a256.rk[enc_r * 4 + c];
                dec256[r * 4 + c] = if r == 0 || r == 14 {
                    w
                } else {
                    inv_mix_word(w)
                };
            }
        }
        assert_eq!(
            invert_aes_dec_schedule_to_master_key(&dec256, 8).as_deref(),
            Some(k256.as_slice())
        );

        let mut dec_buf = vec![0u8; 300];
        for (i, &w) in dec256.iter().enumerate() {
            let off = 24 + i * 4;
            dec_buf[off..off + 4].copy_from_slice(&w.to_be_bytes());
        }
        let dec_hits = scan_aes_key_schedules(&dec_buf);
        assert!(dec_hits.iter().any(|h| h.offset == 24 && h.key == k256));

        // 6. AES-192 schedule scan
        let mut buf192 = vec![0u8; 256];
        for (i, &w) in a192.rk[..52].iter().enumerate() {
            let off = 12 + i * 4;
            buf192[off..off + 4].copy_from_slice(&w.to_be_bytes());
        }
        let hits192 = scan_aes_key_schedules(&buf192);
        assert!(hits192.iter().any(|h| h.offset == 12 && h.key == k192));
    }

    #[test]
    fn non_tls_aead_blob_decryption_verifies_tag() {
        let key = hex::decode("6eb54675234690b002dc9c5d07b6b8d980b7d239d0f8e3d9e3cb30108c835a98")
            .unwrap();
        let nonce: [u8; 12] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let pt = b"2026-11-18 auth failed for root from 10.0.0.9\n";
        let ct_tag = seal_aes_gcm_for_test(&key, &nonce, &[], pt);
        let mut blob = nonce.to_vec();
        blob.extend_from_slice(&ct_tag);

        let dec = try_decrypt_aead_blob_with_key(&key, SymmetricCipherKind::Aes256Gcm, &blob)
            .expect("valid AES-256-GCM nonce||ct||tag must decrypt");
        assert!(dec.tag_verified);
        assert_eq!(dec.layout, "nonce12_ct_tag16");
        assert_eq!(dec.plaintext, pt);

        // Tampered byte must reject
        let mut bad = blob.clone();
        bad[15] ^= 0x01;
        assert!(
            try_decrypt_aead_blob_with_key(&key, SymmetricCipherKind::Aes256Gcm, &bad).is_none()
        );
    }

    #[test]
    fn symmetric_aes_cbc_ctr_chacha20_and_openssl_salted_decrypt_and_reject_noise() {
        let key256 =
            hex::decode("6eb54675234690b002dc9c5d07b6b8d980b7d239d0f8e3d9e3cb30108c835a98")
                .unwrap();
        let iv16: [u8; 16] = [
            0x10, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
            0xff, 0x01,
        ];
        let pt = b"CONFIDENTIAL_DB_DUMP_USER=admin;SECRET=prod-token-99182\n";

        // 1. AES-256-CBC with PKCS#7 padding (`iv[16] || ct` and paired IV)
        let aes = AesKey::new(&key256).unwrap();
        let pad_len = 16 - (pt.len() % 16);
        let mut padded = pt.to_vec();
        padded.resize(pt.len() + pad_len, pad_len as u8);
        let mut cbc_ct = Vec::new();
        let mut prev = iv16;
        for blk in padded.chunks_exact(16) {
            let mut x = [0u8; 16];
            for i in 0..16 {
                x[i] = blk[i] ^ prev[i];
            }
            let enc = aes.encrypt_block(&x);
            cbc_ct.extend_from_slice(&enc);
            prev = enc;
        }
        let mut iv_cbc_blob = iv16.to_vec();
        iv_cbc_blob.extend_from_slice(&cbc_ct);

        let dec_cbc_paired =
            try_decrypt_symmetric_blob(&key256, &[iv16], &[], &cbc_ct).expect("paired AES-CBC");
        assert_eq!(dec_cbc_paired.cipher, "AES-256-CBC");
        assert_eq!(dec_cbc_paired.plaintext, pt);

        let dec_cbc_prepended =
            try_decrypt_symmetric_blob(&key256, &[], &[], &iv_cbc_blob).expect("iv16 AES-CBC");
        assert_eq!(dec_cbc_prepended.layout, "iv16_ct_cbc");
        assert_eq!(dec_cbc_prepended.plaintext, pt);

        // 2. AES-256-CTR (`iv[16] || ct`)
        let ctr_ct = aes_ctr_xcrypt(&key256, &iv16, pt).unwrap();
        let mut iv_ctr_blob = iv16.to_vec();
        iv_ctr_blob.extend_from_slice(&ctr_ct);
        let dec_ctr =
            try_decrypt_symmetric_blob(&key256, &[], &[], &iv_ctr_blob).expect("iv16 AES-CTR");
        assert_eq!(dec_ctr.cipher, "AES-256-CTR");
        assert_eq!(dec_ctr.plaintext, pt);

        // 3. Raw ChaCha20 (`nonce[12] || ct`)
        let nonce12: [u8; 12] = [
            0x91, 0x82, 0x73, 0x64, 0x55, 0x46, 0x37, 0x28, 0x19, 0xaa, 0xbb, 0xcc,
        ];
        let k32: [u8; 32] = key256.clone().try_into().unwrap();
        let cc_ct = chacha20_stream_xcrypt(&k32, 0, &nonce12, pt);
        let mut cc_blob = nonce12.to_vec();
        cc_blob.extend_from_slice(&cc_ct);
        let dec_cc =
            try_decrypt_symmetric_blob(&key256, &[], &[], &cc_blob).expect("ChaCha20 stream");
        assert_eq!(dec_cc.cipher, "ChaCha20");
        assert_eq!(dec_cc.plaintext, pt);

        // 4. OpenSSL `Salted__` + PBKDF2-HMAC-SHA256
        let pass = "ransom-passphrase-2026";
        let salt: [u8; 8] = [0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0];
        let dk = pbkdf2_hmac_sha256(pass.as_bytes(), &salt, 10_000, 48);
        let o_aes = AesKey::new(&dk[..32]).unwrap();
        let mut o_ct = Vec::new();
        let mut o_prev: [u8; 16] = dk[32..48].try_into().unwrap();
        for blk in padded.chunks_exact(16) {
            let mut x = [0u8; 16];
            for i in 0..16 {
                x[i] = blk[i] ^ o_prev[i];
            }
            let enc = o_aes.encrypt_block(&x);
            o_ct.extend_from_slice(&enc);
            o_prev = enc;
        }
        let mut salted = b"Salted__".to_vec();
        salted.extend_from_slice(&salt);
        salted.extend_from_slice(&o_ct);
        let (dec_salted, derived_k) = try_decrypt_openssl_salted_blob(&[pass.to_string()], &salted)
            .expect("OpenSSL Salted__ must decrypt");
        assert_eq!(dec_salted.layout, "openssl_salted_pbkdf2_sha256");
        assert_eq!(dec_salted.plaintext, pt);
        assert_eq!(derived_k, dk[..32]);

        // 5. Universal ciphers: XChaCha20-Poly1305, XSalsa20-Poly1305, Fernet, AES-CFB, AES-OFB, AES-ECB, Salsa20
        // XChaCha20-Poly1305 (`nonce[24] || ct || tag[16]`)
        let xnonce: [u8; 24] = [
            1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
        ];
        let subk_xc = hchacha20(&k32, xnonce[..16].try_into().unwrap());
        let mut subn_xc = [0u8; 12];
        subn_xc[4..12].copy_from_slice(&xnonce[16..24]);
        let xc_ct = seal_chacha_poly1305_for_test(&subk_xc, &subn_xc, &[], pt);
        let mut xc_blob = xnonce.to_vec();
        xc_blob.extend_from_slice(&xc_ct);
        let dec_xc = try_decrypt_aead_blob_with_key(
            &key256,
            SymmetricCipherKind::XChaCha20Poly1305,
            &xc_blob,
        )
        .expect("XChaCha20-Poly1305 must decrypt");
        assert!(dec_xc.tag_verified);
        assert_eq!(dec_xc.plaintext, pt);

        // XSalsa20-Poly1305 (`secretbox`: `nonce[24] || tag[16] || ct`)
        let subk_xs = hsalsa20(&k32, xnonce[..16].try_into().unwrap());
        let blk0 = salsa20_block(&subk_xs, xnonce[16..24].try_into().unwrap(), 0);
        let otk_xs: [u8; 32] = blk0[..32].try_into().unwrap();
        let xs_ct = xsalsa20_stream_xcrypt_body_after_blk0(
            &subk_xs,
            &blk0,
            xnonce[16..24].try_into().unwrap(),
            pt,
        );
        let xs_tag = poly1305_mac_nacl_raw(&otk_xs, &xs_ct);
        let mut xs_blob = xnonce.to_vec();
        xs_blob.extend_from_slice(&xs_tag);
        xs_blob.extend_from_slice(&xs_ct);
        let dec_xs = try_decrypt_aead_blob_with_key(
            &key256,
            SymmetricCipherKind::XSalsa20Poly1305,
            &xs_blob,
        )
        .expect("XSalsa20-Poly1305 secretbox must decrypt");
        assert!(dec_xs.tag_verified);
        assert_eq!(dec_xs.plaintext, pt);

        // Fernet (`0x80 || ts[8] || iv[16] || aes128_cbc(pt) || hmac_sha256[32]`)
        let fernet_aes = AesKey::new(&key256[16..32]).unwrap();
        let mut f_ct = Vec::new();
        let mut f_prev = iv16;
        for blk in padded.chunks_exact(16) {
            let mut x = [0u8; 16];
            for i in 0..16 {
                x[i] = blk[i] ^ f_prev[i];
            }
            let enc = fernet_aes.encrypt_block(&x);
            f_ct.extend_from_slice(&enc);
            f_prev = enc;
        }
        let mut f_tok = vec![0x80u8];
        f_tok.extend_from_slice(&1_700_000_000u64.to_be_bytes());
        f_tok.extend_from_slice(&iv16);
        f_tok.extend_from_slice(&f_ct);
        let f_mac = hmac_sha256(&key256[..16], &f_tok);
        f_tok.extend_from_slice(&f_mac);
        let dec_fernet =
            try_decrypt_aead_blob_with_key(&key256, SymmetricCipherKind::Fernet, &f_tok)
                .expect("Fernet token must verify HMAC and decrypt");
        assert!(dec_fernet.tag_verified);
        assert_eq!(dec_fernet.plaintext, pt);

        // AES-256-CFB, AES-256-OFB, AES-256-ECB
        let mut cfb_ct = Vec::new();
        let mut cfb_prev = iv16;
        for ch in pt.chunks(16) {
            let ks = aes.encrypt_block(&cfb_prev);
            let mut cblk = Vec::with_capacity(ch.len());
            for (i, &b) in ch.iter().enumerate() {
                cblk.push(b ^ ks[i]);
            }
            if cblk.len() == 16 {
                cfb_prev.copy_from_slice(&cblk);
            }
            cfb_ct.extend_from_slice(&cblk);
        }
        let mut cfb_blob = iv16.to_vec();
        cfb_blob.extend_from_slice(&cfb_ct);
        let dec_cfb =
            try_decrypt_symmetric_blob(&key256, &[], &[], &cfb_blob).expect("AES-256-CFB");
        assert_eq!(dec_cfb.cipher, "AES-256-CFB");
        assert_eq!(dec_cfb.plaintext, pt);

        let ofb_ct = aes_ofb_xcrypt(&key256, &iv16, pt).unwrap();
        let mut ofb_blob = iv16.to_vec();
        ofb_blob.extend_from_slice(&ofb_ct);
        let dec_ofb =
            try_decrypt_symmetric_blob(&key256, &[], &[], &ofb_blob).expect("AES-256-OFB");
        assert_eq!(dec_ofb.cipher, "AES-256-OFB");
        assert_eq!(dec_ofb.plaintext, pt);

        let mut ecb_ct = Vec::new();
        for blk in padded.chunks_exact(16) {
            ecb_ct.extend_from_slice(&aes.encrypt_block(blk.try_into().unwrap()));
        }
        let dec_ecb = try_decrypt_symmetric_blob(&key256, &[], &[], &ecb_ct).expect("AES-256-ECB");
        assert_eq!(dec_ecb.cipher, "AES-256-ECB");
        assert_eq!(dec_ecb.plaintext, pt);

        // Salsa20 stream (`nonce[8] || ct`)
        let nonce8: [u8; 8] = [0x91, 0x82, 0x73, 0x64, 0x55, 0x46, 0x37, 0x28];
        let s20_ct = salsa20_stream_xcrypt(&k32, 0, &nonce8, pt);
        let mut s20_blob = nonce8.to_vec();
        s20_blob.extend_from_slice(&s20_ct);
        let dec_s20 =
            try_decrypt_symmetric_blob(&key256, &[], &[], &s20_blob).expect("Salsa20 stream");
        assert_eq!(dec_s20.cipher, "Salsa20");
        assert_eq!(dec_s20.plaintext, pt);

        // 6. Wrong key must fail cleanly on all paths
        let wrong = vec![0x42u8; 32];
        assert!(try_decrypt_symmetric_blob(&wrong, &[iv16], &[], &iv_cbc_blob).is_none());
        assert!(try_decrypt_openssl_salted_blob(&["wrong".to_string()], &salted).is_none());
    }

    fn xsalsa20_stream_xcrypt_body_after_blk0(
        subkey: &[u8; 32],
        blk0: &[u8; 64],
        nonce8: &[u8; 8],
        data: &[u8],
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len());
        let first = data.len().min(32);
        for i in 0..first {
            out.push(data[i] ^ blk0[32 + i]);
        }
        if data.len() > 32 {
            out.extend_from_slice(&salsa20_stream_xcrypt(subkey, 1, nonce8, &data[32..]));
        }
        out
    }

    #[test]
    fn scan_aes_key_schedules_recovers_tail_only_aes256_schedule() {
        let key256 =
            hex::decode("88544eb379e606aa3b3bf383fcb8526c9ee44f2c940c5d2935425e3d86f302a7")
                .unwrap();
        let aes256 = AesKey::new(&key256).unwrap();

        // Both BE and LE word-swapped with W[0..44] overwritten (only W[44..60] intact)
        for le in [false, true] {
            let mut buf = vec![0xaa; 256];
            for (idx, &w) in aes256.rk.iter().enumerate() {
                let bytes = if le { w.to_le_bytes() } else { w.to_be_bytes() };
                buf[16 + idx * 4..16 + idx * 4 + 4].copy_from_slice(&bytes);
            }
            // Clobber W[0..44] leaving only tail W[44..60]
            for b in &mut buf[16..16 + 44 * 4] {
                *b = 0;
            }
            let hits = scan_aes_key_schedules(&buf);
            assert!(
                hits.iter()
                    .any(|h| h.offset == 16 && h.key == key256 && h.word_swapped == le),
                "expected tail-only AES-256 recovery (le={le}), got {hits:?}"
            );
        }

        // AES-128 BE tail-only W[28..44]
        let key128 = hex::decode("00112233445566778899aabbccddeeff").unwrap();
        let aes128 = AesKey::new(&key128).unwrap();
        let mut buf128 = vec![0u8; 200];
        for (idx, &w) in aes128.rk[..44].iter().enumerate() {
            if idx >= 28 {
                buf128[8 + idx * 4..8 + idx * 4 + 4].copy_from_slice(&w.to_be_bytes());
            }
        }
        let hits128 = scan_aes_key_schedules(&buf128);
        assert!(
            hits128.iter().any(|h| h.offset == 8 && h.key == key128),
            "expected tail-only AES-128 recovery, got {hits128:?}"
        );
    }

    #[test]
    fn shoup_8bit_ghash_matches_reference_bitwise_ghash() {
        let key = hex::decode("feffe9928665731c6d6a8f9467308308").unwrap();
        let prep = AesGcmPreparedKey::new(&key).unwrap();
        let aes = AesKey::new(&key).unwrap();
        let h = u128::from_be_bytes(aes.encrypt_block(&[0u8; 16]));

        // Single-bit and edge values
        let mut edge_vals = vec![
            0u128,
            u128::MAX,
            1u128,
            1u128 << 127,
            0x0123_4567_89ab_cdef_fedc_ba98_7654_3210,
        ];
        for bit in 0..128 {
            edge_vals.push(1u128 << bit);
        }
        let mut state = 0x9e37_79b9_7f4a_7c15_6c62_272e_07bb_0142u128;
        for _ in 0..1000 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            edge_vals.push(state);
        }
        for y in edge_vals {
            assert_eq!(prep.mul_h(y), gf128_mul(y, h), "mismatch for y={y:#034x}");
        }

        // Full multi-block GHASH with partial trailing AAD and CT
        let aad: Vec<u8> = (0u8..37).collect();
        let ct: Vec<u8> = (0u8..119).map(|x| x.wrapping_mul(31)).collect();
        assert_eq!(prep.ghash(&aad, &ct), ghash(h, &aad, &ct));
    }
}
