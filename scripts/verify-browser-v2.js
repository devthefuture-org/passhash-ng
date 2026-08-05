// Verifies that the browser implementation (Password Hasher NG_fichiers/passhash-v2.js)
// matches the Rust v2 reference vectors.
//
// Run: node scripts/verify-browser-v2.js

const fs = require('fs');
const path = require('path');
const vm = require('vm');

globalThis.crypto = require('crypto').webcrypto;
globalThis.TextEncoder = require('util').TextEncoder;

const v2Path = path.join(__dirname, '..', 'Password Hasher NG_fichiers', 'passhash-v2.js');
const code = fs.readFileSync(v2Path, 'utf8');
vm.runInThisContext(code, { filename: v2Path });

if (!globalThis.PassHashV2) {
  throw new Error('PassHashV2 not found after loading passhash-v2.js');
}

const cases = [
  {
    name: 'CASE1',
    expected: 'kzZ0L-m+bO-fB.RY',
    args: ['example.com', 'test-master-key', 16, true, true, true, false, false],
    iters: 10000,
  },
  {
    name: 'CASE2',
    expected: 'ZruFoUvjirO67qWH',
    args: ['example.com', 'test-master-key', 16, true, true, true, true, false],
    iters: 10000,
  },
  {
    name: 'CASE3',
    expected: '2844668096901063',
    args: ['example.com', 'test-master-key', 16, true, true, true, false, true],
    iters: 10000,
  },
  {
    name: 'CASE4',
    expected: "7oj{T1j9FGw'C.3RJn+'?T",
    // requirePunct=false is important for this vector.
    args: ['weird:tag', 'pässwörd-🔒-東京', 22, true, false, true, false, false],
    iters: 12000,
  },
];

(async function main() {
  for (const c of cases) {
    PassHashV2.PBKDF2_ITERATIONS = c.iters;
    const got = await PassHashV2.generateHashWord(...c.args);
    if (got !== c.expected) {
      throw new Error(`${c.name} mismatch: got=${JSON.stringify(got)} expected=${JSON.stringify(c.expected)}`);
    }
    process.stdout.write(`${c.name}: OK\n`);
  }
})();

