# PassHash NG v2 test plan (minimal)

## Determinism

For each test vector below, verify that repeated runs produce identical outputs:

* Same browser session.
* After reload.
* Across two browsers (e.g., Firefox + Chromium).

## Backward compatibility

* With `Algorithm = v1 legacy`, outputs must match the previous release for the same inputs/options.

## Option correctness

For v2:

* `requireDigit` ⇒ output contains at least one `[0-9]`.
* `requirePunctuation` with `restrictSpecial=false` ⇒ output contains at least one non-alphanumeric.
* `requireMixedCase` ⇒ output contains at least one `[A-Z]` and at least one `[a-z]`.
* `restrictSpecial` ⇒ output matches `^[A-Za-z0-9]+$`.
* `digits only` ⇒ output matches `^[0-9]+$`.

## Unicode handling

Test that Unicode master keys and sitetags work and are stable (UTF-8 encoding):

* masterKey: `pāsswörd-🔒-東京`
* siteTag: `exämple.com`

## Performance sanity

Confirm that v2 generation completes in a human-acceptable time on your target devices.
If too slow/fast, adjust `PassHashV2.PBKDF2_ITERATIONS` accordingly.

