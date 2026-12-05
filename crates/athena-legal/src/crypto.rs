//! Zero-dependency, `#![forbid(unsafe_code)]` cryptographic helpers shared by
//! `athena-legal` and `athena-mcp`: FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256,
//! constant-time equality, BLAKE3 hex digest, hex codec, and RFC 4648 Base64.

const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

const SHA256_IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

fn sha256_compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
        w[i] = u32::from_be_bytes(*chunk);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

/// Computes the FIPS 180-4 SHA-256 digest of `data`.
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut state = SHA256_IV;
    let (blocks, rem) = data.as_chunks::<64>();
    for block in blocks {
        sha256_compress(&mut state, block);
    }

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut pad = [0u8; 128];
    pad[..rem.len()].copy_from_slice(rem);
    pad[rem.len()] = 0x80;

    let total_len = if rem.len() + 1 + 8 <= 64 { 64 } else { 128 };
    pad[total_len - 8..total_len].copy_from_slice(&bit_len.to_be_bytes());

    let mut first = [0u8; 64];
    first.copy_from_slice(&pad[..64]);
    sha256_compress(&mut state, &first);
    if total_len == 128 {
        let mut second = [0u8; 64];
        second.copy_from_slice(&pad[64..128]);
        sha256_compress(&mut state, &second);
    }

    let mut out = [0u8; 32];
    for (idx, word) in state.iter().enumerate() {
        out[idx * 4..(idx + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Computes RFC 2104 HMAC-SHA256(key, message).
#[must_use]
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut block_key = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256(key);
        block_key[..32].copy_from_slice(&hashed);
    } else {
        block_key[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= block_key[i];
        opad[i] ^= block_key[i];
    }

    let mut inner_buf = Vec::with_capacity(64 + message.len());
    inner_buf.extend_from_slice(&ipad);
    inner_buf.extend_from_slice(message);
    let inner_hash = sha256(&inner_buf);

    let mut outer_buf = [0u8; 96];
    outer_buf[..64].copy_from_slice(&opad);
    outer_buf[64..].copy_from_slice(&inner_hash);
    sha256(&outer_buf)
}

/// Constant-time equality over arbitrary byte slices using fixed-length BLAKE3 comparison
/// plus full-slice XOR when lengths match, eliminating length-oracle early exits.
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let ha = blake3::hash(a);
    let hb = blake3::hash(b);
    let mut diff = u8::from(a.len() != b.len());
    for (x, y) in ha.as_bytes().iter().zip(hb.as_bytes().iter()) {
        diff |= x ^ y;
    }
    if a.len() == b.len() {
        for (x, y) in a.iter().zip(b.iter()) {
            diff |= x ^ y;
        }
    }
    diff == 0
}

/// Computes lowercase hex BLAKE3 digest of `data`.
#[must_use]
pub fn blake3_hex(data: &[u8]) -> String {
    blake3::hash(data).to_hex().to_string()
}

/// Encodes bytes as lowercase hexadecimal.
#[must_use]
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decodes an even-length ASCII hexadecimal string into raw bytes.
pub fn hex_decode(input: &str) -> Option<Vec<u8>> {
    let raw = input.as_bytes();
    if !raw.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(raw.len() / 2);
    for pair in raw.as_chunks::<2>().0 {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

const B64_STD_TABLE: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_URL_TABLE: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn base64_encode_with(data: &[u8], table: &[u8; 64], pad: bool) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    let (chunks, rem) = data.as_chunks::<3>();
    for chunk in chunks {
        let n = ((chunk[0] as u32) << 16) | ((chunk[1] as u32) << 8) | (chunk[2] as u32);
        out.push(table[((n >> 18) & 0x3f) as usize] as char);
        out.push(table[((n >> 12) & 0x3f) as usize] as char);
        out.push(table[((n >> 6) & 0x3f) as usize] as char);
        out.push(table[(n & 0x3f) as usize] as char);
    }
    match rem {
        [a] => {
            let n = (*a as u32) << 16;
            out.push(table[((n >> 18) & 0x3f) as usize] as char);
            out.push(table[((n >> 12) & 0x3f) as usize] as char);
            if pad {
                out.push('=');
                out.push('=');
            }
        }
        [a, b] => {
            let n = ((*a as u32) << 16) | ((*b as u32) << 8);
            out.push(table[((n >> 18) & 0x3f) as usize] as char);
            out.push(table[((n >> 12) & 0x3f) as usize] as char);
            out.push(table[((n >> 6) & 0x3f) as usize] as char);
            if pad {
                out.push('=');
            }
        }
        _ => {}
    }
    out
}

/// Encodes bytes using standard RFC 4648 Base64 with `=` padding.
#[must_use]
pub fn base64_encode_std(data: &[u8]) -> String {
    base64_encode_with(data, B64_STD_TABLE, true)
}

/// Encodes bytes using RFC 4648 Base64url without padding.
#[must_use]
pub fn base64_encode_url_nopad(data: &[u8]) -> String {
    base64_encode_with(data, B64_URL_TABLE, false)
}

/// Decodes standard RFC 4648 Base64 (padded).
pub fn base64_decode_std(input: &str) -> Option<Vec<u8>> {
    base64_decode_with(input, false)
}

/// Decodes RFC 4648 Base64url without padding.
pub fn base64_decode_url_nopad(input: &str) -> Option<Vec<u8>> {
    base64_decode_with(input, true)
}

fn base64_decode_with(input: &str, url_safe: bool) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.is_empty() {
        return Some(Vec::new());
    }
    let (core, pad_len) = if url_safe {
        if bytes.contains(&b'=') {
            return None;
        }
        (bytes, 0usize)
    } else {
        if !bytes.len().is_multiple_of(4) {
            return None;
        }
        let mut pads = 0usize;
        if bytes.ends_with(b"==") {
            pads = 2;
        } else if bytes.ends_with(b"=") {
            pads = 1;
        }
        (&bytes[..bytes.len() - pads], pads)
    };

    if core.len() % 4 == 1 {
        return None;
    }

    let mut out = Vec::with_capacity((core.len() * 3) / 4);
    let mut vals = Vec::with_capacity(core.len());
    for &b in core {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' if !url_safe => 62,
            b'/' if !url_safe => 63,
            b'-' if url_safe => 62,
            b'_' if url_safe => 63,
            _ => return None,
        };
        vals.push(v);
    }

    let (chunks, rem) = vals.as_chunks::<4>();
    for ch in chunks {
        let n = ((ch[0] as u32) << 18)
            | ((ch[1] as u32) << 12)
            | ((ch[2] as u32) << 6)
            | (ch[3] as u32);
        out.push((n >> 16) as u8);
        out.push((n >> 8) as u8);
        out.push(n as u8);
    }
    match rem {
        [] => {
            if pad_len != 0 {
                return None;
            }
        }
        [a, b] => {
            if !url_safe && pad_len != 2 {
                return None;
            }
            if (b & 0x0f) != 0 {
                return None;
            }
            let n = ((*a as u32) << 18) | ((*b as u32) << 12);
            out.push((n >> 16) as u8);
        }
        [a, b, c] => {
            if !url_safe && pad_len != 1 {
                return None;
            }
            if (c & 0x03) != 0 {
                return None;
            }
            let n = ((*a as u32) << 18) | ((*b as u32) << 12) | ((*c as u32) << 6);
            out.push((n >> 16) as u8);
            out.push((n >> 8) as u8);
        }
        _ => return None,
    }
    Some(out)
}
