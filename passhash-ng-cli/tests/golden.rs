use passhash_ng::{v1, v2};

#[test]
fn v1_browser_crosschecked_vectors() {
    // The browser is the v1 reference. Vectors derived from the actual web JS
    // (passhash-sha1.js + passhash-common.js) via scripts/derive-v1-vectors.js.
    // (site, master, len, digit, punct, mixed, restrict_special, digits_only, expect)
    let cases: &[(&str, &str, usize, bool, bool, bool, bool, bool, &str)] = &[
        // Base hash already contains a digit: the presence-scan must skip injection
        ("example.com", "test-master-key", 16, true, true, true, false, false, "LUSoGtOYF8Ob*cpo"),
        // No requirements: raw truncated b64 (27 chars, no padding)
        ("example.com", "test-master-key", 16, false, false, false, false, false, "LUSoGtOYF8Obtcpo"),
        ("example.com", "test-master-key", 16, true, true, true, true, false, "LUSoGtOYF8Obtcpo"),
        ("example.com", "test-master-key", 16, true, true, true, false, true, "9864492238919254"),
        ("example.com", "test-master-key", 8, true, true, true, false, false, "LUS4*taY"),
        ("example.com", "test-master-key", 26, true, true, true, false, false, "/USoGtOYF8Obtcpo9t6dRPzsx/"),
        ("example.com:1", "test-master-key", 16, true, true, true, false, false, "7S+lvKCPFhz1n2f7"),
        ("wikipedia.org", "correct horse battery staple", 16, true, true, true, false, false, "z+u2rWfEJeEhykL4"),
        // Latin-1 range chars (charCodeAt low byte == code point low byte)
        ("café.fr", "pässwörd", 16, true, true, true, false, false, "j6V1BCGvDOD(SJp3"),
        // Astral plane: charCodeAt sees UTF-16 surrogate pairs
        ("weird:tag", "pässwörd-\u{1F512}-東京", 22, true, false, true, false, false, "225H8iQzZMPEC5KFEjqyLT"),
    ];
    for (site, master, len, d, p, m, r, g, expect) in cases {
        let out = v1::generate_hashword(site, master, *len, *d, *p, *m, *r, *g);
        assert_eq!(&out, expect, "v1 mismatch for site={site} master={master} len={len}");
    }
}

#[test]
fn v1_small_lengths_match_browser() {
    // len < reserved(4) skips the injection presence-scan in JS (the loop
    // condition is false for negatives); Rust must not underflow there.
    // The len=2 shape is exactly what --hint derives. Web-derived vectors.
    let tiny: &[(usize, &str)] = &[(1, "c"), (2, "uD"), (3, "Xd'"), (27, "LUSoGtOYF8Obtcpo9t6dRPzsx/c")];
    for (len, expect) in tiny {
        let out = v1::generate_hashword("example.com", "test-master-key", *len, true, true, true, false, false);
        assert_eq!(&out, expect, "v1 mismatch at len={len}");
    }
    // Hint construction (key as both site and master), as index.js/main.rs do.
    let hints: &[(&str, &str)] = &[("test-master-key", "gN"), ("x", "aW"), ("pässwörd", "qC")];
    for (key, expect) in hints {
        let out = v1::generate_hashword(key, key, 2, true, false, true, false, false);
        assert_eq!(&out, expect, "v1 hint mismatch for key={key}");
    }
}

#[test]
fn v2_deterministic() {
    let out1 = v2::generate_hashword(
        "example.com",
        "test-master-key",
        16,
        true,
        true,
        true,
        false,
        false,
        10_000,
    )
    .unwrap();
    let out2 = v2::generate_hashword(
        "example.com",
        "test-master-key",
        16,
        true,
        true,
        true,
        false,
        false,
        10_000,
    )
    .unwrap();
    assert_eq!(out1, out2);
}

#[test]
fn v2_known_vectors_small_iters() {
    // Generated with ./passhash-ng (v2) using low iterations for fast tests.
    // These are regression vectors for the Rust v2 reference spec.
    let out1 = v2::generate_hashword(
        "example.com",
        "test-master-key",
        16,
        true,
        true,
        true,
        false,
        false,
        10_000,
    )
    .unwrap();
    assert_eq!(out1, "kzZ0L-m+bO-fB.RY");

    let out2 = v2::generate_hashword(
        "example.com",
        "test-master-key",
        16,
        true,
        true,
        true,
        true,
        false,
        10_000,
    )
    .unwrap();
    assert_eq!(out2, "ZruFoUvjirO67qWH");

    let out3 = v2::generate_hashword(
        "example.com",
        "test-master-key",
        16,
        true,
        true,
        true,
        false,
        true,
        10_000,
    )
    .unwrap();
    // digits-only overrides other requirements
    assert_eq!(out3, "2844668096901063");

    let out4 = v2::generate_hashword(
        "weird:tag",
        "pässwörd-🔒-東京",
        22,
        true,
        // NOTE: CLI defaults require_punct=true; keep this false to lock the vector.
        false,
        true,
        false,
        false,
        12_000,
    )
    .unwrap();
    assert_eq!(out4, "7oj{T1j9FGw'C.3RJn+'?T");
}

#[test]
fn v2_restrict_overrides_requirements() {
    // digits-only should override mixed-case and punctuation requirements.
    let out = v2::generate_hashword(
        "example.com",
        "test-master-key",
        16,
        true,  // require digit
        true,  // require punct (should be ignored)
        true,  // require mixed case (should be ignored)
        false, // restrict special
        true,  // digits-only
        10_000,
    )
    .unwrap();
    assert!(out.chars().all(|c| c.is_ascii_digit()));
}
