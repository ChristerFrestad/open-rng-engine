// Wave-3 statistic (CoS 03:07 rulings on WAVE3-CHECK-RESULT 2dd28661): pins the (d, t) table, the layout equality at
// n_cal and EVIDENCE_N, exact categories, the circular identity, the NIST §2.11 example, the exact null mean, and red
// streams. No calibration, no df-table entry.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import * as S from '../verification/statistic/wave3-statistic.mjs';
import { DF_TABLE } from '../verification/harness/df-table.mjs';

const K = JSON.parse(readFileSync('verification/k-tests-v1.1.json', 'utf8'));
const list = Array.isArray(K) ? K : (K.entries ?? K.tests);
const doc = readFileSync('verification/df-design-v3-wave3.md', 'utf8');
const designRows = (() => { const L = doc.split('\n'); const at = L.findIndex((l) => l.startsWith('| Entry | r | d | t |')); const out = []; for (let i = at + 2; L[i]?.startsWith('|'); i++) out.push(L[i].split('|').slice(1, -1).map((c) => c.trim())); return out; })();
const fullId = (x) => (x.startsWith('shuffle/') ? x : `randomInt/${x}`);
const TWO_POWER = ['randomInt/overlaps/min-0-max-4294967296', 'randomInt/overlaps/min-0-max-281474976710656'];

test('wave 3: the 12 k-tests overlaps entries (weightedPick is wave 4), all 12 are in DF_TABLE since round 14 (WAVE3_DF)', () => {
  const ids = list.filter((e) => e.statistic === 'overlaps' && e.primitive !== 'weightedPick').map((e) => e.id).sort();
  assert.deepEqual(S.ENTRIES.map((e) => e.id).sort(), ids);
  for (const e of S.ENTRIES) assert.equal(Object.hasOwn(DF_TABLE, e.id), true, e.id);
  for (const e of S.ENTRIES) if (e.src === 'int') { const k = list.find((x) => x.id === e.id); assert.equal(e.r, Number(k.parameters.r), e.id); }
});
test('wave 3 rulings: d = 256, t = 2 on [0,2^32) and [0,2^48); every other row keeps its design (d, t); d need not be prime', () => {
  assert.equal(designRows.length, 12);
  for (const c of designRows) {
    const e = S.entry(fullId(c[0])); const L = S.layout(e);
    if (TWO_POWER.includes(e.id)) { assert.deepEqual([L.d, L.t, L.k, L.df], [256, 2, 65536, 65280], e.id); assert.equal(Number(c[2]), 2, 'design had d = 2'); }
    else assert.deepEqual([L.d, L.t, L.k, L.df], c.slice(2, 6).map(Number), `${e.id}: design (d, t) kept`);
  }
  const composite = S.ENTRIES.filter((e) => { for (let q = 2; q * q <= e.d; q++) if (e.d % q === 0) return true; return false; });
  assert.deepEqual(composite.map((e) => e.id).sort(), [...TWO_POWER].sort(), 'only the ruled rows are composite');
  const src = readFileSync('verification/statistic/wave3-statistic.mjs', 'utf8');
  assert.doesNotMatch(src, /isPrime|prime divisor/, 'no primality condition in the code');
});
test('wave 3: layout(n_cal) = layout(EVIDENCE_N) for all 12; lambda >= 100 at both; a sparse n is refused, never re-laid out', () => {
  for (const e of S.ENTRIES) {
    const L = S.layout(e); const nc = S.nCal(e);
    assert.equal(nc, Math.max(1e7, 100 * L.k));
    assert.deepEqual(S.assertDense(e, nc), S.assertDense(e, S.EVIDENCE_N), e.id);
    assert.ok(nc / L.k >= 100 && S.EVIDENCE_N / L.k >= 100);
    assert.throws(() => S.assertDense(e, 100 * L.k - 1), /not dense/);
  }
  const lam = (id) => S.EVIDENCE_N / S.layout(S.entry(id)).k;
  assert.equal(lam(TWO_POWER[0]).toFixed(1), '15258.8'); assert.equal((S.nCal(S.entry(TWO_POWER[1])) / 65536).toFixed(1), '152.6');
});
test('wave 3: randomInt categories are exactly floor((v - min) d / r), at every boundary', () => {
  for (const e of S.ENTRIES.filter((x) => x.src === 'int')) {
    const r = BigInt(e.r), d = BigInt(e.d); const w = e.r / e.d;
    const vals = e.r <= 100 ? Array.from({ length: e.r }, (_, i) => i) : [0, 1, e.r - 1, ...Array.from({ length: Math.min(e.d, 300) }, (_, j) => [j * w - 1, j * w, j * w + 1]).flat(), ...Array.from({ length: 200 }, (_, j) => Math.floor((e.r - 1) * ((j * 0.618034) % 1)))];
    for (const x of vals.filter((v) => v >= 0 && v < e.r)) assert.equal(S.category(e, e.min + x), Number((BigInt(x) * d) / r), `${e.id} x=${x}`);
    assert.throws(() => S.category(e, e.min - 1), RangeError); assert.throws(() => S.category(e, e.min + e.r), RangeError);
  }
  assert.equal(S.category(S.entry(TWO_POWER[0]), 0xab000000), 0xab, 'top byte of a 32-bit value');
  assert.equal(S.category(S.entry(TWO_POWER[1]), 0xcd0000000000 + 12345), 0xcd, 'top byte of a 48-bit value');
});
// unrank a BigInt rank in [0, 52!) to a permutation (Lehmer code, most significant digit first)
const F = (() => { const f = [1n]; for (let i = 1n; i <= 52n; i++) f.push(f.at(-1) * i); return f; })();
const unrank = (rank) => { const left = Array.from({ length: 52 }, (_, i) => i); const p = []; for (let i = 0; i < 52; i++) { const f = F[51 - i]; const q = Number(rank / f); rank %= f; p.push(left.splice(q, 1)[0]); } return p; };
test('wave 3: Lehmer-52 category floor(rank 47 / 52!) is exact at all 46 boundaries and on random ranks', () => {
  const e = S.entry('shuffle/overlaps/lehmer-52');
  for (let j = 1n; j < 47n; j++) {
    const b = (j * S.LEHMER_R + 46n) / 47n; // ceil(j 52!/47): the first rank of category j
    assert.equal(S.category(e, unrank(b)), Number(j)); assert.equal(S.category(e, unrank(b - 1n)), Number(j - 1n));
  }
  let x = 12345678901234567890n;
  for (let i = 0; i < 300; i++) { x = (x * 6364136223846793005n + 1442695040888963407n) % S.LEHMER_R; assert.equal(S.category(e, unrank(x)), Number((x * 47n) / S.LEHMER_R)); }
  assert.equal(S.category(e, unrank(0n)), 0); assert.equal(S.category(e, unrank(S.LEHMER_R - 1n)), 46);
  assert.throws(() => S.lehmerTop([0, 0, ...Array.from({ length: 50 }, (_, i) => i + 2)], 47), /permutation/);
});
const run = (d, t, cs) => { const a = new S.Overlaps({ id: 'fixture', d, t }); for (const c of cs) a.pushCategory(c); return a.result(); };
test('wave 3: the circular identity (nu_{t-1} = the circular (t-1)-tuple counts) and n tuples from n outcomes', () => {
  let x = 7; const cs = Array.from({ length: 997 }, () => { x = (x * 1103515245 + 12345) % 2147483648; return x % 5; });
  const a = new S.Overlaps({ id: 'fixture', d: 5, t: 3 }); for (const c of cs) a.pushCategory(c); a.finish();
  const direct = (t) => { const m = new Float64Array(5 ** t); for (let i = 0; i < cs.length; i++) { let w = 0; for (let j = 0; j < t; j++) w = w * 5 + cs[(i + j) % cs.length]; m[w] += 1; } return m; };
  assert.deepEqual([...a.nu], [...direct(3)]); assert.deepEqual([...a.marginal()], [...direct(2)]);
  assert.equal(a.nu.reduce((s, v) => s + v, 0), 997);
});
test('wave 3: NIST SP 800-22 §2.11 example: psi2_3 = 2.8, psi2_2 = 1.2, del = 1.6, P-value1 = 0.808792', () => {
  const r = run(2, 3, '0011011101'.split('').map(Number));
  const n = 10n; assert.equal(Number(8n * r.S_t - n * n) / 10, 2.8); assert.equal(Number(4n * r.S_t1 - n * n) / 10, 1.2);
  assert.equal(r.del, 1.6); assert.equal(r.df, 4); assert.equal(r.p.toFixed(6), '0.808792');
});
test('wave 3: the exact null mean of del psi2_t is df (full enumeration; composite d too)', () => {
  for (const [d, t, n] of [[2, 3, 10], [3, 2, 6], [4, 2, 5], [2, 4, 9]]) {
    let sum = 0n; const total = d ** n;
    for (let s = 0; s < total; s++) { const cs = []; let y = s; for (let i = 0; i < n; i++) { cs.push(y % d); y = Math.floor(y / d); } sum += run(d, t, cs).numer; }
    assert.equal(sum, BigInt(total) * BigInt(n) * BigInt(d ** t - d ** (t - 1)), `d=${d} t=${t} n=${n}: E[n del] = n df`);
  }
});
test('wave 3: red streams (constant, period 2, sticky) give p < alpha; a reference-like stream does not', () => {
  const alpha = 0.01 / 157; const e = S.entry('randomInt/overlaps/min-1-max-38'); const n = S.nCal(e) / 10; // fixture n (lambda 19.7: fixture only)
  const go = (f) => { const a = new S.Overlaps(e); for (let i = 0; i < n; i++) a.push(f(i)); return a.result(); };
  assert.ok(go(() => 5).p < alpha); assert.ok(go((i) => 1 + (i % 2)).p < alpha);
  let x = 1n; const lcg = () => { x = (x * 6364136223846793005n + 1442695040888963407n) & 0xffffffffffffffffn; return Number(x >> 33n); };
  let prev = 1; assert.ok(go(() => { if (lcg() % 10 < 3) return prev; prev = 1 + (lcg() % 37); return prev; }).p < alpha, 'sticky');
  const ok = go(() => 1 + (lcg() % 37)); assert.ok(ok.p > 1e-6, `p ${ok.p}`); assert.ok(Math.abs(ok.del - ok.df) < 10 * Math.sqrt(2 * ok.df));
  assert.throws(() => S.overlaps(e, 100, () => 1), /not dense/);
});
test('wave 3: limitations and rulings are written into the design note (L-W3-1 amended, L-W3-5 lag-1)', () => {
  assert.match(doc, /## 8\. CoS rulings 03:07/);
  assert.match(doc, /L-W3-5/); assert.match(doc, /wave-2 serial/);
});
