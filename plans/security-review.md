# Security review: deterministic password generation from a seed (PassHash NG HTML)

## Scope and threat model

Assumption (your worst-case): attacker knows the full algorithm and option flags, and can obtain many derived passwords for many site tags; the **only** secret is the master key/seed.

This review covers:

* The cryptographic construction and what leaking derived passwords implies.
* Weak points in this specific HTML/JS implementation (browser risks, side-channels, footguns).
* A migration path to a more robust v2 design while keeping backward compatibility.

## What the current algorithm actually does (v1)

In [`Password Hasher NG_fichiers/passhash-common.js`](../Password%20Hasher%20NG_fichiers/passhash-common.js), the core is:

1. Compute `s = b64_hmac_sha1(masterKey, siteTag)`.
2. Compute `sum = Σ charCode(s[i])`.
3. Optionally mutate `s` to satisfy policy constraints (digit/punctuation/mixedcase) by overwriting characters at deterministic positions derived from `sum`, or to remove specials / restrict to digits.
4. Return `s.substr(0, hashWordSize)`.

The HMAC-SHA1 implementation is in [`Password Hasher NG_fichiers/passhash-sha1.js`](../Password%20Hasher%20NG_fichiers/passhash-sha1.js).

The UI logic is in [`Password Hasher NG_fichiers/index.js`](../Password%20Hasher%20NG_fichiers/index.js).

## Core security property (what a leaked derived password means)

### If HMAC behaves like a PRF, the best generic attack is still guessing the master key

With full algorithm disclosure, the attacker can test a candidate master key `K'` by computing the derived password for one or more known `(siteTag, options)` tuples and comparing.

Knowing *many* derived passwords does not magically allow “solving for K” in a shortcut way for a properly designed PRF-based scheme; it mainly gives the attacker many independent checks to confirm guesses.

So the key question becomes:

> How expensive is one password guess?

In v1 it’s extremely cheap (one HMAC-SHA1 plus some string munging), so the effective security is dominated by **human master-key entropy**. If the master key is memorized like a typical password, offline guessing is the main risk.

### Practical consequence

Even under the “derived password leak” scenario, the scheme is only as strong as:

* the master key’s entropy **and**
* how slow/memory-hard each guess is.

v1 is fast → it amplifies the importance of using a truly high-entropy master key (random, long, stored in your brain is unrealistic).

## Cryptographic and design weaknesses in v1

### 1) No key stretching / memory hardness (primary weakness)

The construction is essentially a fast PRF:

* HMAC-SHA1 is designed to be fast.
* There are no iterations, no memory cost, no rate limiting (because attacker is offline).

Result: if the master key is something like 8–14 human characters, GPU/ASIC cracking becomes very feasible.

**This is the main reason v1 is not robust under your worst-case assumption.**

### 2) SHA-1 choice (secondary, but still a modernization issue)

* HMAC-SHA1 is not “broken” in the same way as raw SHA-1 collisions, but it is legacy.
* It also tends to trigger audits/policy bans.

Moving to HMAC-SHA-256 (or better: a modern KDF then HKDF/HMAC-SHA-256) is recommended.

### 3) Non-ASCII handling silently drops high bytes (entropy loss + surprises)

In [`passhash-sha1.js`](../Password%20Hasher%20NG_fichiers/passhash-sha1.js), `chrsz = 8` and the conversion function states:

> characters >255 have their hi-byte silently ignored.

If a user uses Unicode in the master key or sitetag (e.g., accented letters, emoji), distinct inputs can map to the same internal bytes.

Security impact:

* Reduces effective entropy of the master key.
* Creates cross-platform/user confusion (“same visible key” but different normalization) depending on input method.

### 4) Policy-mangling introduces bias and reduces effective search space

The mutation steps (inject digit/punctuation/mixedcase, or remove specials, or digits-only) overwrite characters in the first `hashWordSize` bytes.

This has two implications:

* Output distribution is not uniform over the allowed alphabet.
* Some option combos drastically reduce the search space (e.g., digits-only yields ~log2(10^N)).

This is not usually the *main* risk vs offline master-key guessing, but it is a real downgrade, especially for short lengths.

### 5) Very short output sizes are offered

The UI offers sizes down to 4. For online guessing, 4–8 characters is fragile regardless of how it’s derived.

### 6) “Hint” leaks information about the master key (avoid)

[`index.js`](../Password%20Hasher%20NG_fichiers/index.js) computes a 2-character hint derived from the master key itself.

Even though it’s only 2 characters, it is an **extra verifier** for offline cracking: a candidate master key must match both (a) a known derived password for some siteTag and (b) this hint, reducing brute-force cost by a factor roughly equal to the hint’s alphabet size.

Also: because the hint uses `hashWordSize = 2` with mutation logic originally written for longer strings, it is easy to end up with surprising behavior.

### 7) Browser/implementation risks (not crypto, but real)

* Clipboard: auto-copy on focus is risky; clipboard contents can be read by other apps and sometimes by webpages under certain conditions.
* Unmask toggle reveals the master key on screen.
* Third-party code: [`notyf.js`](../Password%20Hasher%20NG_fichiers/notyf.js) uses `innerHTML` for messages; messages are currently static, but any future dynamic content could become XSS.
* External request: the favicon in the HTML points to a remote URL, causing a network request in some contexts (privacy leak, and a supply-chain surface if the app becomes hosted).

## Answer to your robustness question

Under worst-case disclosure, **leaked derived passwords do not give a known cryptanalytic shortcut to “find the seed”** beyond brute-force *if* the master key is high entropy and the PRF is sound.

However, in practice v1 is **not robust** because it makes each guess cheap. That turns the problem into “can the attacker guess your master key quickly,” and for typical human-chosen keys the answer is often yes.

So: the construction is conceptually OK (PRF keyed by master key + per-site input), but the parameters/engineering make it weak against offline guessing.

## Recommended v2 construction (drop-in concept)

Goals:

* Make each offline guess expensive (time + ideally memory).
* Keep deterministic per-site output.
* Keep uniformity over the allowed alphabet (avoid bias).
* Support versioning for backward compatibility.

Suggested design:

1. Normalize inputs:
   * `siteTagNorm = canonical(siteTag)`
   * `masterKeyBytes = UTF-8(masterKey)`
2. Derive a per-site key with a slow KDF:
   * Browser-friendly baseline: PBKDF2-HMAC-SHA-256 with high iteration count.
   * Stronger: Argon2id (WASM) if acceptable.
   * Salt: `passhash-ng:v2 || siteTagNorm` (and optionally username).
3. Expand to enough bytes using HKDF or HMAC-CTR.
4. Map bytes to characters using rejection sampling over the allowed alphabet.
5. Enforce requirements by construction (e.g., guarantee at least one digit by reserving positions, but choose them uniformly from the derived stream).

Versioning:

* Keep v1 exactly as-is for existing passwords.
* Add v2 as an explicit algorithm selector OR embed version in the sitetag (e.g., `example.com:v2`).

## Concrete changes for this repo (high level)

* Replace custom SHA-1 implementation with WebCrypto-based PBKDF2/HMAC-SHA-256.
* Remove the on-screen hint or make it purely local (no additional verifier derived from the master key).
* Make clipboard copying explicit (button) and stop auto-copy-on-focus.
* Remove remote favicon; serve all assets locally.
* Consider a CSP meta tag to prevent loading remote scripts when hosted.

## Minimal test plan

* Determinism: same inputs → same output across browsers.
* Versioning: v1 outputs unchanged.
* Policy constraints: for each option set, output satisfies requirements and only contains allowed characters.
* Unicode: test non-ASCII master key and sitetag; ensure UTF-8 encoding is used and stable.

