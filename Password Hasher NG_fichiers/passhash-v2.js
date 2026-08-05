// PassHash v2: PBKDF2-HMAC-SHA-256 (WebCrypto) + unbiased alphabet mapping.
//
// Design goals:
// - Deterministic per (masterKey, siteTag, options)
// - Slow offline guessing via PBKDF2 iterations
// - UTF-8 input handling (no silent high-byte truncation)
// - Uniform character distribution via rejection sampling
//
// NOTE: This is intentionally separate from the legacy v1 code to keep backward compatibility.

var PassHashV2 = {
  // Reasonable interactive default. Consider making this user-configurable.
  // Chosen to be noticeable but not painful on a typical desktop.
  PBKDF2_ITERATIONS: 210000,

  _te: (typeof TextEncoder !== 'undefined') ? new TextEncoder() : null,

  _utf8: function (s) {
    if (!PassHashV2._te) {
      // Very old browsers only; this app already targets modern ones.
      throw new Error('TextEncoder not available; cannot safely encode UTF-8');
    }
    return PassHashV2._te.encode(s);
  },

  _concatBytes: function (a, b) {
    var out = new Uint8Array(a.length + b.length);
    out.set(a, 0);
    out.set(b, a.length);
    return out;
  },

  _pbkdf2: async function (masterKey, saltBytes, iterations, outBits) {
    var keyMaterial = await crypto.subtle.importKey(
      'raw',
      PassHashV2._utf8(masterKey),
      { name: 'PBKDF2' },
      false,
      ['deriveBits']
    );

    return await crypto.subtle.deriveBits(
      {
        name: 'PBKDF2',
        hash: 'SHA-256',
        salt: saltBytes,
        iterations: iterations
      },
      keyMaterial,
      outBits
    );
  },

  _alphabetFromOptions: function (restrictSpecial, restrictDigits) {
    if (restrictDigits) {
      return '0123456789';
    }

    // Base62 by default
    var alpha = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
    if (!restrictSpecial) {
      // Similar to legacy injection punctuation range, but explicitly listed.
      // Keep this conservative to avoid common site rejections.
      alpha += '!"#$%&\'()*+,-./:;=?@[]^_{}~';
    }
    return alpha;
  },

  _flagsFromOptions: function (requireDigit, requirePunctuation, requireMixedCase, restrictSpecial, restrictDigits) {
    // Align with Rust v2 spec: flags are concatenated (in this order) without separators.
    // Restrictions override requirements.
    var flags = '';
    if (requireDigit) flags += 'd';
    if (requirePunctuation && !restrictSpecial && !restrictDigits) flags += 'p';
    if (requireMixedCase && !restrictDigits) flags += 'm';
    if (restrictSpecial) flags += 'r';
    if (restrictDigits) flags += 'g';
    return flags;
  },

  _rejectionSample: function (bytes, alphabet, neededChars) {
    // Unbiased mapping: accept byte values < floor(256/len)*len
    var n = alphabet.length;
    var limit = Math.floor(256 / n) * n;
    var out = '';
    for (var i = 0; i < bytes.length && out.length < neededChars; i++) {
      var v = bytes[i];
      if (v >= limit) continue;
      out += alphabet.charAt(v % n);
    }
    return out;
  },

  // Generate a v2 hashword.
  // Returns a Promise<string>.
  generateHashWord: async function (
    siteTag,
    masterKey,
    hashWordSize,
    requireDigit,
    requirePunctuation,
    requireMixedCase,
    restrictSpecial,
    restrictDigits
  ) {
    if (!crypto || !crypto.subtle) {
      throw new Error('WebCrypto not available');
    }

    // Restrictions override requirements (align with CLI spec)
    if (restrictDigits) {
      requirePunctuation = false;
      requireMixedCase = false;
    }
    if (restrictSpecial) {
      requirePunctuation = false;
    }

    // Salt format aligned to Rust v2 spec:
    // passhash-ng:v2\n{siteTag}\nlen={len}{flags}
    var flags = PassHashV2._flagsFromOptions(requireDigit, requirePunctuation, requireMixedCase, restrictSpecial, restrictDigits);
    var saltStr = 'passhash-ng:v2\n' + siteTag + '\nlen=' + hashWordSize + flags;
    var saltBytes = PassHashV2._utf8(saltStr);

    // We may need more than hashWordSize bytes because rejection sampling can skip bytes.
    // Derive 64 bytes (512 bits) per block and extend by repeating with a counter.
    var alphabet = PassHashV2._alphabetFromOptions(restrictSpecial, restrictDigits);

    // Build output incrementally from derived blocks.
    var out = '';
    var counter = 0;
    while (out.length < hashWordSize) {
      var saltWithCtr = PassHashV2._concatBytes(saltBytes, PassHashV2._utf8('\nctr=' + counter));
      var bits = await PassHashV2._pbkdf2(masterKey, saltWithCtr, PassHashV2.PBKDF2_ITERATIONS, 512);
      var bytes = new Uint8Array(bits);
      out += PassHashV2._rejectionSample(bytes, alphabet, hashWordSize - out.length);
      counter++;
      if (counter > 50) {
        throw new Error('Failed to generate enough characters (unexpected)');
      }
    }

    // Enforce requirements by post-processing (deterministic) if requested.
    // We do this with a deterministic “replace at position” derived from extra bytes.
    // This is not perfectly uniform but is good enough and avoids failing policies.
    var needsDigit = requireDigit && !/[0-9]/.test(out);
    var needsPunct = requirePunctuation && !restrictSpecial && !restrictDigits && !/[^A-Za-z0-9]/.test(out);
    var needsUpper = requireMixedCase && !restrictDigits && !/[A-Z]/.test(out);
    var needsLower = requireMixedCase && !restrictDigits && !/[a-z]/.test(out);

    if (needsDigit || needsPunct || needsUpper || needsLower) {
      // Derive a small extra block for deterministic positions/choices
      var fixSalt = PassHashV2._concatBytes(saltBytes, PassHashV2._utf8('\nfix'));
      var fixBits = await PassHashV2._pbkdf2(masterKey, fixSalt, PassHashV2.PBKDF2_ITERATIONS, 256);
      var fix = new Uint8Array(fixBits);
      var arr = out.split('');
      var idx = 0;

      function pickPos() {
        var p = fix[idx++ % fix.length] % hashWordSize;
        return p;
      }
      function pickFrom(chars) {
        var c = chars.charAt(fix[idx++ % fix.length] % chars.length);
        return c;
      }

      if (needsDigit) {
        arr[pickPos()] = pickFrom('0123456789');
      }
      if (needsPunct) {
        // Use same punctuation set as in alphabet (subset), but ensure it's non-alnum.
        arr[pickPos()] = pickFrom('!"#$%&\'()*+,-./:;=?@[]^_{}~');
      }
      if (needsUpper) {
        arr[pickPos()] = pickFrom('ABCDEFGHIJKLMNOPQRSTUVWXYZ');
      }
      if (needsLower) {
        arr[pickPos()] = pickFrom('abcdefghijklmnopqrstuvwxyz');
      }
      out = arr.join('');
    }

    return out.substr(0, hashWordSize);
  }
};
