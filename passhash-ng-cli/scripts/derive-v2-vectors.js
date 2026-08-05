// Derive v2 vectors by invoking the built CLI binary.
// Usage: node scripts/derive-v2-vectors.js

const { execFileSync } = require('child_process');

function runCase({ site, master, len, d, p, m, r, g, iters }) {
  const args = [
    '--site', site,
    '--stdin',
    '--algo', 'v2',
    '--len', String(len),
    '--pbkdf2-iters', String(iters),
  ];
  if (d) args.push('--require-digit');
  if (p) args.push('--require-punct');
  if (m) args.push('--require-mixed-case');
  if (r) args.push('--restrict-special');
  if (g) args.push('--digits-only');

  const out = execFileSync('./passhash-ng', args, { cwd: require('path').join(__dirname, '..', '..'), input: Buffer.from(master, 'utf8') })
    .toString('utf8')
    .trim();
  return out;
}

const cases = [
  { site: 'example.com', master: 'test-master-key', len: 16, d: true, p: true, m: true, r: false, g: false, iters: 10000 },
  { site: 'example.com', master: 'test-master-key', len: 16, d: true, p: true, m: true, r: true,  g: false, iters: 10000 },
  { site: 'example.com', master: 'test-master-key', len: 16, d: true, p: true, m: true, r: false, g: true,  iters: 10000 },
  { site: 'weird:tag',   master: 'pässwörd-🔒-東京', len: 22, d: true, p: false, m: true, r: false, g: false, iters: 12000 },
];

for (let i = 0; i < cases.length; i++) {
  const out = runCase(cases[i]);
  console.log(`CASE${i + 1}: ${out}`);
}
