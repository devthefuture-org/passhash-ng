use passhash_ng::{v1, v2};

#[test]
fn v1_basic_vector() {
    // This is a sanity vector (not taken from the JS implementation).
    // Once we add JS-crosschecked vectors, keep this as a regression test.
    let out = v1::generate_hashword(
        "example.com",
        "test-master-key",
        16,
        true,
        true,
        true,
        false,
        false,
    );
    assert_eq!(out.len(), 16);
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
