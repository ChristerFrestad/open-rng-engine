// Wave 3 design (df-design-v3-wave3.md, design only): the 12 overlaps rows are arithmetic on the stated rules, and the
// calibration layout equals the evidence layout for every row (the L-R5-1 lesson). No statistic code is tested here.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const doc = readFileSync('verification/df-design-v3-wave3.md', 'utf8');
const K = JSON.parse(readFileSync('verification/k-tests-v1.1.json', 'utf8'));
const list = Array.isArray(K) ? K : (K.entries ?? K.tests);
const IDS = list.filter((e) => e.statistic === 'overlaps' && e.primitive !== 'weightedPick').map((e) => e.id);
const F52 = Array.from({ length: 52 }, (_, i) => BigInt(i + 1)).reduce((a, b) => a * b, 1n);
const rOf = (id) => { const e = list.find((x) => x.id === id); return e.primitive === 'shuffle' ? F52 : BigInt(e.parameters.r); };
const isPrime = (p) => { for (let q = 2; q * q <= p; q++) if (p % q === 0) return false; return p >= 2; };
const N = 10 ** 9, LAMBDA_MIN = 100;
// the rules as stated in §2
const choose = (r) => {
  let d = 0; for (let p = 2; p * p <= 5e5; p++) if (isPrime(p) && r % BigInt(p) === 0n) d = p;
  let t = 2; while (d ** (t + 1) <= 1e5) t += 1;
  return { d, t, k: d ** t, k1: d ** (t - 1), df: d ** t - d ** (t - 1) };
};
const layout = (r, n) => { const L = choose(r); if (n / L.k < LAMBDA_MIN) throw new Error('not dense'); return L; };
const rows = (head) => { const at = doc.split('\n').findIndex((l) => l.startsWith(head)); return doc.split('\n').slice(at + 2).filter((l, i, a) => a.slice(0, i + 1).every((x) => x.startsWith('|'))).map((l) => l.split('|').slice(1, -1).map((c) => c.trim())); };

test('wave 3 design: exactly the 12 k-tests overlaps ids (weightedPick is wave 4)', () => {
  assert.equal(IDS.length, 12);
  const got = rows('| Entry | r | d | t |').map((c) => c[0]);
  assert.deepEqual(got.map((x) => (x.startsWith('shuffle/') ? x : `randomInt/${x}`)).sort(), [...IDS].sort());
});
test('wave 3 design: (d, t, k, df, lambda, n_cal) follow the rules; layout at n_cal equals layout at 1e9', () => {
  for (const c of rows('| Entry | r | d | t |')) {
    const id = c[0].startsWith('shuffle/') ? c[0] : `randomInt/${c[0]}`; const r = rOf(id); const L = choose(r);
    assert.ok(isPrime(L.d) && r % BigInt(L.d) === 0n, `${id}: d prime divisor`);
    assert.deepEqual(c.slice(2, 6).map(Number), [L.d, L.t, L.k, L.df], id);
    const ncal = Math.max(1e7, LAMBDA_MIN * L.k);
    assert.equal(Number(c[7]), ncal, `${id} n_cal`);
    assert.equal(c[6], (N / L.k).toFixed(1)); assert.equal(c[8], (ncal / L.k).toFixed(1));
    assert.deepEqual(layout(r, ncal), layout(r, N), `${id}: same layout`); assert.equal(c[9], 'yes');
    assert.throws(() => layout(r, LAMBDA_MIN * L.k - 1), /not dense/, 'a sparse n is refused, never re-laid out');
  }
});
test('wave 3 design: power table df columns and the cost total', () => {
  const pr = rows('| Entry | df | lambda80 |');
  assert.equal(pr.length, 12);
  for (const c of pr) { const id = c[0].startsWith('shuffle/') ? c[0] : `randomInt/${c[0]}`; const L = choose(rOf(id)); assert.equal(Number(c[1]), L.df); assert.equal(Number(c[4]), L.k - 1); }
  assert.match(doc, /\*\*about 2\.7 core-h\*\*/);
  assert.match(doc, /del psi2_t = \(d\^t S_t - d\^\(t-1\) S_\{t-1\}\) \/ n/);
});
