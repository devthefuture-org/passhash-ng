// Derive v1 golden vectors from the browser implementation (the v1 reference):
// runs the actual web JS (passhash-sha1.js + passhash-common.js) in a VM.
// Usage: node scripts/derive-v1-vectors.js   (from passhash-ng-cli/)
// Output: one JSON object per case, to embed in tests/golden.rs.

const fs = require('fs');
const path = require('path');
const vm = require('vm');

const webDir = path.join(__dirname, '..', '..', 'Password Hasher NG_fichiers');
const ctx = {};
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(path.join(webDir, 'passhash-sha1.js'), 'utf8'), ctx);
vm.runInContext(fs.readFileSync(path.join(webDir, 'passhash-common.js'), 'utf8'), ctx);

const cases = [
  // Base hash already contains a digit: the injection presence-scan must skip it
  { site: 'example.com', master: 'test-master-key', len: 16, d: true,  p: true,  m: true,  r: false, g: false },
  { site: 'example.com', master: 'test-master-key', len: 16, d: false, p: false, m: false, r: false, g: false },
  { site: 'example.com', master: 'test-master-key', len: 16, d: true,  p: true,  m: true,  r: true,  g: false },
  { site: 'example.com', master: 'test-master-key', len: 16, d: true,  p: true,  m: true,  r: false, g: true  },
  { site: 'example.com', master: 'test-master-key', len: 8,  d: true,  p: true,  m: true,  r: false, g: false },
  { site: 'example.com', master: 'test-master-key', len: 26, d: true,  p: true,  m: true,  r: false, g: false },
  { site: 'example.com:1', master: 'test-master-key', len: 16, d: true, p: true, m: true, r: false, g: false },
  { site: 'wikipedia.org', master: 'correct horse battery staple', len: 16, d: true, p: true, m: true, r: false, g: false },
  // Latin-1 range (charCodeAt low byte == code point low byte)
  { site: 'café.fr', master: 'pässwörd', len: 16, d: true, p: true, m: true, r: false, g: false },
  // Astral plane: charCodeAt sees UTF-16 surrogate pairs
  { site: 'weird:tag', master: 'pässwörd-\u{1F512}-東京', len: 22, d: true, p: false, m: true, r: false, g: false },
];

for (const c of cases) {
  const out = ctx.PassHashCommon.generateHashWord(c.site, c.master, c.len, c.d, c.p, c.m, c.r, c.g);
  console.log(JSON.stringify({ ...c, expect: out }));
}
