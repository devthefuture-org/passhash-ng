# Rust CLI + Linux binary plan (passhash-ng)

## Goals

* Provide a Linux CLI to generate deterministic site passwords offline.
* Ship as a fully static `x86_64-unknown-linux-musl` binary.
* Optional Debian package (`.deb`) that installs the static binary into `/usr/bin/passhash-ng`.
* Support both:
  * `v1` legacy compatibility matching browser v1 exactly.
  * `v2` reference implementation (Rust becomes the spec) using PBKDF2-HMAC-SHA-256.
* Secure UX: master key is never accepted via argv; accept via prompt (no-echo) or stdin.

## CLI UX (proposed)

Command name: `passhash-ng`

Examples:

* Prompt master key:
  * `passhash-ng --site example.com --algo v2 --len 16 --require-digit --require-mixed-case`
* Pipe master key:
  * `printf %s "$MASTER" | passhash-ng --site example.com --algo v2 --len 16 --stdin`
* Script-friendly output:
  * `passhash-ng --site example.com --algo v2 --len 16 --no-newline`

Flags:

* `--site <tag>` (required)
* `--algo v1|v2` (default `v2`)
* Policy/formatting flags mirroring the browser:
  * `--len <N>` (default 16)
  * `--require-digit`
  * `--require-punct`
  * `--require-mixed-case`
  * `--restrict-special`
  * `--digits-only`
* Input:
  * `--stdin` read master key from stdin (single line or full stream trimmed)
  * default: prompt with no-echo
* Output:
  * `--no-newline`
  * `--hint` optionally print 2-character hint to stderr (so stdout remains scriptable)

Security behaviors:

* Refuse `--master` / `--key` argv style to prevent shell history / process list leakage.
* Zeroize buffers holding master key and derived intermediate keys (best-effort).

## v2 reference spec (Rust)

Inputs:

* `master_key`: UTF-8 bytes of the entered string (no normalization beyond UTF-8 encoding).
* `site_tag`: UTF-8 bytes of the entered string (no domain parsing by default).
* `options`: `len`, requirement flags, restriction flags.

KDF:

* PBKDF2-HMAC-SHA-256
* Iterations: configurable with `--pbkdf2-iters`, default = 210000
* Derived material: used as a deterministic byte stream.

Salt format (explicit and versioned):

* Base string:
  * `passhash-ng:v2\n{site_tag}\nlen={len}{flags}`
* Where `{flags}` is the concatenation (in this exact order) of:
  * `d` if require-digit
  * `p` if require-punct
  * `m` if require-mixed-case
  * `r` if restrict-special
  * `g` if digits-only

Alphabet:

* If digits-only (`g`): `0123456789`
* Else base62: `ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789`
* If NOT restrict-special (`r` is false): append punctuation set:
  * `!"#$%&'()*+,-./:;=?@[]^_{}~`

Mapping bytes -> characters:

* Use rejection sampling to avoid modulo bias:
  * let `n = alphabet.len()`
  * let `limit = floor(256/n) * n`
  * accept byte `b` only if `b < limit`, output `alphabet[b % n]`

Stream expansion:

* Derive blocks with PBKDF2 where salt is `salt_base || "\nctr=" || counter`.
* Concatenate accepted chars until `len` reached.

Requirement enforcement:

* If requirements are not satisfied after initial generation, deterministically replace characters at positions derived from an additional PBKDF2 block `salt_base || "\nfix"`.
* Replacement character sets:
  * digit: `0123456789`
  * punct: same punctuation set as above
  * upper: `A-Z`
  * lower: `a-z`

Rationale:

* PBKDF2 slows offline master-key guessing.
* Rejection sampling avoids output bias.
* Versioned salt makes future migrations explicit.

## v1 compatibility mode (Rust)

Implement exactly the behavior of:

* [`PassHashCommon.generateHashWord()`](../Password%20Hasher%20NG_fichiers/passhash-common.js:59)
* Legacy HMAC-SHA1 result handling and injection logic.

Notes:

* v1 uses base64 output from HMAC and then does deterministic character injection/removal.
* v1’s non-ASCII behavior in JS effectively truncates to 8-bit chars; Rust must emulate this for exact matching.

## Packaging

* Build target: `x86_64-unknown-linux-musl`.
* Dependencies (expected): `clap` (CLI), `rpassword` (no-echo prompt), `zeroize`, `pbkdf2`, `sha2`, `hmac`, plus `base64` for v1.
* `.deb`:
  * Use `cargo-deb` (or manual `dpkg-deb`) to install `passhash-ng` to `/usr/bin`.
  * Include `README` and man page if desired.

## Alignment back to browser

After Rust v2 is implemented and test vectors are created, update browser v2 to match the Rust spec by adjusting:

* [`Password Hasher NG_fichiers/passhash-v2.js`](../Password%20Hasher%20NG_fichiers/passhash-v2.js:1)

## Acceptance checks

* `passhash-ng --algo v1 ...` matches browser v1 outputs for a set of test vectors.
* `passhash-ng --algo v2 ...` matches browser v2 outputs after alignment.
* Static binary runs on a minimal container/VM without libc deps.
* `.deb` installs and `passhash-ng --help` works.

