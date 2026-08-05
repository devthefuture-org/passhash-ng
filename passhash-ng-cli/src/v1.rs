use base64::engine::general_purpose::STANDARD_NO_PAD;
use base64::Engine;
use hmac::{Hmac, Mac};
use sha1::Sha1;

type HmacSha1 = Hmac<Sha1>;

// v1 MUST match the browser v1 behavior in
// [`PassHashCommon.generateHashWord()`](../../Password%20Hasher%20NG_fichiers/passhash-common.js:59)
//
// Important: browser v1 uses a JS SHA1 implementation with chrsz=8, i.e. only the low 8 bits
// of each UTF-16 code unit are used. To match that, strings go through UTF-16 code units
// (charCodeAt semantics, including surrogate pairs for astral chars), keeping the low byte.

fn to_js_8bit_bytes(s: &str) -> Vec<u8> {
    // Emulate: (str.charCodeAt(i) & 0xFF) over UTF-16 code units
    s.encode_utf16().map(|u| (u & 0xFF) as u8).collect()
}

fn b64_hmac_sha1_js8(key: &str, data: &str) -> String {
    let key_bytes = to_js_8bit_bytes(key);
    let data_bytes = to_js_8bit_bytes(data);

    let mut mac = HmacSha1::new_from_slice(&key_bytes).expect("HMAC can take key of any size");
    mac.update(&data_bytes);
    let out = mac.finalize().into_bytes();
    // The browser's binb2b64 runs with b64pad="": 27 chars for a 20-byte digest, no '='.
    // Padding would shift the checksum seed (sum of char codes) and move every injection.
    STANDARD_NO_PAD.encode(out)
}

fn inject_special_character(
    s_input: &str,
    offset: usize,
    reserved: usize,
    seed: i32,
    len_out: usize,
    c_start: u8,
    c_num: u8,
) -> String {
    let bytes = s_input.as_bytes();
    let pos0 = (seed.rem_euclid(len_out as i32)) as usize;
    let pos = (pos0 + offset) % len_out;

    // Check if qualified character already present (ignore reserved block).
    // saturating_sub matches the JS loop, which silently skips when
    // len_out < reserved (`i < lenOut - reserved` is false for negatives).
    for i in 0..len_out.saturating_sub(reserved) {
        let i2 = (pos0 + reserved + i) % len_out;
        let c = bytes[i2];
        if c >= c_start && c < c_start + c_num {
            return s_input.to_string();
        }
    }

    let mut out = bytes.to_vec();
    let inject = (((seed + bytes[pos] as i32).rem_euclid(c_num as i32)) as u8) + c_start;
    out[pos] = inject;
    String::from_utf8(out).expect("v1 working string is ASCII")
}

fn remove_special_characters(s_input: &str, seed: i32, len_out: usize) -> String {
    let mut out: Vec<u8> = Vec::with_capacity(s_input.len());
    let bytes = s_input.as_bytes();
    let mut i = 0usize;
    while i < len_out {
        // find first non [a-z0-9] (case-insensitive)
        let mut j: Option<usize> = None;
        for k in i..bytes.len() {
            let c = bytes[k];
            let is_alnum = (c >= b'0' && c <= b'9')
                || (c >= b'a' && c <= b'z')
                || (c >= b'A' && c <= b'Z');
            if !is_alnum {
                j = Some(k - i);
                break;
            }
        }
        let Some(j) = j else { break };
        if j > 0 {
            out.extend_from_slice(&bytes[i..i + j]);
        }
        // Replace with A-Z
        let rep = ((seed + i as i32).rem_euclid(26) as u8) + b'A';
        out.push(rep);
        i += j + 1;
    }
    if i < bytes.len() {
        out.extend_from_slice(&bytes[i..]);
    }
    String::from_utf8(out).expect("v1 working string is ASCII")
}

fn convert_to_digits(s_input: &str, seed: i32, len_out: usize) -> String {
    let mut out: Vec<u8> = Vec::with_capacity(s_input.len());
    let bytes = s_input.as_bytes();
    let mut i = 0usize;
    while i < len_out {
        // find first non digit
        let mut j: Option<usize> = None;
        for k in i..bytes.len() {
            let c = bytes[k];
            let is_digit = c >= b'0' && c <= b'9';
            if !is_digit {
                j = Some(k - i);
                break;
            }
        }
        let Some(j) = j else { break };
        if j > 0 {
            out.extend_from_slice(&bytes[i..i + j]);
        }
        let rep = ((seed + bytes[i] as i32).rem_euclid(10) as u8) + b'0';
        out.push(rep);
        i += j + 1;
    }
    if i < bytes.len() {
        out.extend_from_slice(&bytes[i..]);
    }
    String::from_utf8(out).expect("v1 working string is ASCII")
}

pub fn generate_hashword(
    site_tag: &str,
    master_key: &str,
    hashword_size: usize,
    require_digit: bool,
    require_punctuation: bool,
    require_mixed_case: bool,
    restrict_special: bool,
    restrict_digits: bool,
) -> String {
    let mut s = b64_hmac_sha1_js8(master_key, site_tag);

    let mut sum: i32 = 0;
    for b in s.as_bytes() {
        sum += *b as i32;
    }

    if restrict_digits {
        s = convert_to_digits(&s, sum, hashword_size);
    } else {
        if require_digit {
            s = inject_special_character(&s, 0, 4, sum, hashword_size, b'0', 10);
        }
        if require_punctuation && !restrict_special {
            s = inject_special_character(&s, 1, 4, sum, hashword_size, 33u8, 15u8);
        }
        if require_mixed_case {
            s = inject_special_character(&s, 2, 4, sum, hashword_size, b'A', 26);
            s = inject_special_character(&s, 3, 4, sum, hashword_size, b'a', 26);
        }
        if restrict_special {
            s = remove_special_characters(&s, sum, hashword_size);
        }
    }

    s.chars().take(hashword_size).collect()
}

