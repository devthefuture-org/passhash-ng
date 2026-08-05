use anyhow::{bail, Result};
use pbkdf2::pbkdf2_hmac;
use sha2::Sha256;

const PUNCT: &str = "!\"#$%&'()*+,-./:;=?@[]^_{}~";
const BASE62: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const DIGITS: &str = "0123456789";

fn flags_string(
    require_digit: bool,
    require_punct: bool,
    require_mixed_case: bool,
    restrict_special: bool,
    digits_only: bool,
) -> String {
    let mut s = String::new();
    if require_digit {
        s.push('d');
    }
    // Restrictions override requirements
    if require_punct && !restrict_special && !digits_only {
        s.push('p');
    }
    if require_mixed_case && !digits_only {
        s.push('m');
    }
    if restrict_special {
        s.push('r');
    }
    if digits_only {
        s.push('g');
    }
    s
}

fn alphabet(restrict_special: bool, digits_only: bool) -> String {
    if digits_only {
        return DIGITS.to_string();
    }
    let mut a = String::from(BASE62);
    if !restrict_special {
        a.push_str(PUNCT);
    }
    a
}

fn rejection_sample(bytes: &[u8], alphabet: &[u8], needed: usize, out: &mut Vec<u8>) {
    let n = alphabet.len();
    let limit = (256 / n) * n; // floor(256/n)*n
    for &b in bytes {
        if out.len() >= needed {
            break;
        }
        if (b as usize) >= limit {
            continue;
        }
        out.push(alphabet[(b as usize) % n]);
    }
}

fn derive_block(master_key: &[u8], salt: &[u8], iters: u32, out_len: usize) -> Vec<u8> {
    let mut out = vec![0u8; out_len];
    pbkdf2_hmac::<Sha256>(master_key, salt, iters, &mut out);
    out
}

fn pos_from_byte(b: u8, len: usize) -> usize {
    (b as usize) % len
}

pub fn generate_hashword(
    site_tag: &str,
    master_key: &str,
    len: usize,
    require_digit: bool,
    mut require_punct: bool,
    mut require_mixed_case: bool,
    restrict_special: bool,
    digits_only: bool,
    pbkdf2_iters: u32,
) -> Result<String> {
    if len == 0 {
        bail!("len must be > 0");
    }
    if pbkdf2_iters < 10_000 {
        bail!("pbkdf2-iters too low");
    }

    // Restrictions override requirements
    if digits_only {
        require_punct = false;
        require_mixed_case = false;
    }
    if restrict_special {
        require_punct = false;
    }

    let flags = flags_string(
        require_digit,
        require_punct,
        require_mixed_case,
        restrict_special,
        digits_only,
    );
    let salt_base = format!("passhash-ng:v2\n{}\nlen={}{}", site_tag, len, flags);

    let master_bytes = master_key.as_bytes();
    let alpha = alphabet(restrict_special, digits_only);
    let alpha_bytes = alpha.as_bytes();

    // Generate output via PBKDF2-derived blocks + rejection sampling.
    let mut out: Vec<u8> = Vec::with_capacity(len);
    for ctr in 0u32..=50 {
        if out.len() >= len {
            break;
        }
        let salt = format!("{}\nctr={}", salt_base, ctr);
        let block = derive_block(master_bytes, salt.as_bytes(), pbkdf2_iters, 64);
        rejection_sample(&block, alpha_bytes, len, &mut out);
    }
    if out.len() < len {
        bail!("failed to generate enough characters");
    }

    // Requirement enforcement: deterministic replacements if needed.
    let mut needs_digit = require_digit && !out.iter().any(|c| c.is_ascii_digit());
    let mut needs_punct = require_punct && !restrict_special && !digits_only
        && !out.iter().any(|c| !c.is_ascii_alphanumeric());
    let mut needs_upper = require_mixed_case && !digits_only && !out.iter().any(|c| c.is_ascii_uppercase());
    let mut needs_lower = require_mixed_case && !digits_only && !out.iter().any(|c| c.is_ascii_lowercase());

    if needs_digit || needs_punct || needs_upper || needs_lower {
        let fix_salt = format!("{}\nfix", salt_base);
        let fix = derive_block(master_bytes, fix_salt.as_bytes(), pbkdf2_iters, 32);
        let mut idx = 0usize;

        let mut next_byte = |fix: &[u8], idx: &mut usize| {
            let b = fix[*idx % fix.len()];
            *idx += 1;
            b
        };

        let mut pick_pos = |fix: &[u8], idx: &mut usize| {
            let b = next_byte(fix, idx);
            pos_from_byte(b, len)
        };

        let mut pick_from = |set: &[u8], fix: &[u8], idx: &mut usize| {
            let b = next_byte(fix, idx);
            set[(b as usize) % set.len()]
        };

        if needs_digit {
            let p = pick_pos(&fix, &mut idx);
            out[p] = pick_from(DIGITS.as_bytes(), &fix, &mut idx);
        }
        if needs_punct {
            let p = pick_pos(&fix, &mut idx);
            out[p] = pick_from(PUNCT.as_bytes(), &fix, &mut idx);
        }
        if needs_upper {
            let p = pick_pos(&fix, &mut idx);
            out[p] = pick_from(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ", &fix, &mut idx);
        }
        if needs_lower {
            let p = pick_pos(&fix, &mut idx);
            out[p] = pick_from(b"abcdefghijklmnopqrstuvwxyz", &fix, &mut idx);
        }
    }

    let s = String::from_utf8(out[..len].to_vec())?;
    Ok(s)
}
