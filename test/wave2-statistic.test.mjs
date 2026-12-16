// THE wave-2 statistic (CoS 22:32: design accepted with fixes): exact laws vs the accepted tables, the brute-force
// enumeration fixtures (Quant item 3), exact categories on v - min, and the Lehmer category as the most significant digit.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as S from '../verification/statistic/wave2-statistic.mjs';
import { lehmerRank, factorial } from '../verification/harness/df-table.mjs';

const byId = (id) => S.ENTRIES.find((e) => e.id === id);
const minE = (l, M) => { let m = Infinity; for (const p of l.cells) m = Math.min(m, p * M); return m; };

test('wave 2: 26 entries (runs x 13, serial x 13), all df-null in the K list; DF_TABLE = lumped df at EVIDENCE_M (CoS 01:09)', async () => {
  const { loadKTests } = await import('../verification/harness/check.mjs');
  const { DF_TABLE } = await import('../verification/harness/df-table.mjs');
  const k = new Map(loadKTests().map((t) => [t.id, t]));
  assert.equal(S.ENTRIES.length, 26);
  for (const e of S.ENTRIES) { assert.ok(k.has(e.id), e.id); assert.equal(k.get(e.id).df, null, e.id); assert.equal(DF_TABLE[e.id], S.lumpExact(S.lawExact(e), S.EVIDENCE_M).cells.length - 1, e.id); }
  for (const e of S.ENTRIES.filter((x) => x.src === 'int')) assert.equal(e.r, k.get(e.id).parameters.r, e.id);
});

// Accepted tables at M = 5e8 (df-design-v3-wave2 §1/§2, Quant-CONFIRMED): [cells, min E to 2 dp].
const RUNS = { 'min-0-max-2': [2, 125000000], 'min-1-max-7': [6, 10716.74], 'min-1-max-38': [10, 36.22], 'min-1-max-53': [10, 54.72], 'min-0-max-100': [11, 7.08],
  'min-0-max-2147483649': [11, 12.53], 'min-0-max-4294967296': [11, 12.53], 'min-0-max-38': [10, 37.65], 'min-0-max-54': [10, 56.75], 'min-0-max-4294967297': [11, 12.53],
  'min-0-max-281474976710656': [11, 12.53] };
test('wave 2 runs: lumped cells, df and min E at M = 5e8 equal the accepted table', () => {
  const rows = [...Object.entries(RUNS).map(([l, v]) => [`randomInt/runs/${l}`, v]), ['shuffle/runs/lehmer-52', [11, 12.53]], ['weightedPick/runs/weights-1-3-6', [3, 9000000]]];
  for (const [id, [cells, mE]] of rows) {
    const l = S.lumpExact(S.lawExact(byId(id)), S.EVIDENCE_M);
    assert.equal(l.cells.length, cells, id); assert.equal(minE(l, S.EVIDENCE_M).toFixed(2), mE.toFixed(2), id);
  }
});
test('wave 2 serial: d^2 equiprobable cells (weightedPick 3x3 p_i p_j), no lumping, df = cells - 1', () => {
  const D = { 'min-0-max-2': 2, 'min-1-max-7': 6, 'min-1-max-38': 37, 'min-1-max-53': 52, 'min-0-max-100': 100, 'min-0-max-2147483649': 3, 'min-0-max-4294967296': 64,
    'min-0-max-38': 38, 'min-0-max-54': 54, 'min-0-max-4294967297': 641, 'min-0-max-281474976710656': 64 };
  for (const [l, d] of Object.entries(D)) {
    const e = byId(`randomInt/serial-correlation/${l}`); assert.equal(e.d, d);
    const lu = S.lumpExact(S.lawExact(e), S.EVIDENCE_M);
    assert.equal(lu.cells.length, d * d, l);
  }
  assert.equal(S.lumpExact(S.lawExact(byId('shuffle/serial-correlation/lehmer-52')), S.EVIDENCE_M).cells.length, 2704);
  const w = S.lawExact(byId('weightedPick/serial-correlation/weights-1-3-6'));
  assert.deepEqual(w.num, [1n, 3n, 6n, 3n, 9n, 18n, 6n, 18n, 36n]); assert.equal(w.den, 100n);
  assert.equal(S.lumpExact(w, S.EVIDENCE_M).cells.length, 9);
});

test('wave 2 runs law: P(L>=k) = C(r,k)/r^k; weightedPick 27/100 and 9/500 (fix 1); pmf 73/100, 63/250, 9/500', () => {
  const wp = byId('weightedPick/runs/weights-1-3-6');
  const [n2, d2] = S.runsTail(wp, 2); assert.equal(n2 * 100n, 27n * d2);
  const [n3, d3] = S.runsTail(wp, 3); assert.equal(n3 * 500n, 9n * d3);
  assert.equal(S.runsTail(wp, 4)[0], 0n);
  const L = S.lawExact(wp); assert.equal(L.num.length, 3);
  assert.equal(L.num[0] * 100n, 73n * L.den); assert.equal(L.num[1] * 250n, 63n * L.den); assert.equal(L.num[2] * 500n, 9n * L.den);
  const r4 = S.lawExact(byId('randomInt/runs/min-0-max-2')); assert.deepEqual([r4.num[0] * 4n / r4.den, r4.num[1] * 4n / r4.den], [3n, 1n]);
  const leh = byId('shuffle/runs/lehmer-52'); const [a, b] = S.runsTail(leh, 3);
  assert.ok(a * 6n < b && (b - a * 6n) * 10n ** 60n < b, 'P(L>=3) within 1e-60 of 1/3! and below it');
});

// Quant item 3: all r^8 sequences, r in {2,3,4}: first-run length frequencies equal the exact law (r^8 · P exactly).
test('wave 2 runs fixture: brute force over all r^8 sequences (r = 2, 3, 4) equals the exact law', () => {
  for (const r of [2, 3, 4]) {
    const e = { id: `fx-r${r}`, kind: 'runs', src: 'int', min: 0, r };
    const law = S.lawExact(e); assert.equal(law.num.length, r, 'K = r for small r');
    const cnt = new Array(r).fill(0n); const N = r ** 8;
    for (let s = 0; s < N; s++) {
      const seq = []; let x = s; for (let i = 0; i < 8; i++) { seq.push(x % r); x = Math.floor(x / r); }
      let i = 0; const o = S.observe(e, () => seq[i++]); cnt[o.k] += 1n;
      assert.equal(o.outcomes, o.L + 1);
    }
    for (let k = 0; k < r; k++) assert.equal(cnt[k] * law.den, law.num[k] * BigInt(N), `r ${r} L ${k + 1}`);
  }
  // r = 4 values (Quant): 5/8, 5/16, 15/256, 1/256
  const l4 = S.lawExact({ id: 'fx-r4', kind: 'runs', src: 'int', min: 0, r: 4 });
  assert.deepEqual(l4.num.map((x) => (x * 256n) / l4.den), [160n, 80n, 15n, 1n]);
});
test('wave 2 runs fixture: weightedPick exact over all 3^5 weighted sequences gives 73/100, 63/250, 9/500', () => {
  const e = byId('weightedPick/runs/weights-1-3-6'); const w = [1n, 3n, 6n];
  const acc = [0n, 0n, 0n];
  for (let s = 0; s < 243; s++) {
    const seq = []; let x = s, wt = 1n; for (let i = 0; i < 5; i++) { seq.push(x % 3); wt *= w[x % 3]; x = Math.floor(x / 3); }
    let i = 0; const o = S.observe(e, () => seq[i++]); acc[o.k] += wt;
  }
  const T = 10n ** 5n;
  assert.equal(acc[0] * 100n, 73n * T); assert.equal(acc[1] * 250n, 63n * T); assert.equal(acc[2] * 500n, 9n * T);
});
test('wave 2 runs: strict increase (a tie ends the run), breaker discarded, next run starts after it', () => {
  const e = byId('randomInt/runs/min-0-max-100'); const seq = [3, 5, 5, 7, 1, 2, 9, 0, 4]; let i = 0; const nx = () => seq[i++];
  assert.deepEqual([S.observe(e, nx).L, i], [2, 3]); // 3<5, tie 5 breaks
  assert.deepEqual([S.observe(e, nx).L, i], [1, 5]); // 7 then 1 breaks
  assert.deepEqual([S.observe(e, nx).L, i], [2, 8]); // 2<9, 0 breaks
  const big = byId('randomInt/runs/min-0-max-281474976710656'); let j = 0; const b = [2n ** 47n, 2n ** 47n + 1n, 5n]; assert.equal(S.observe(big, () => b[j++]).L, 2, 'BigInt values');
});
test('wave 2 runs on shuffles compare in Lehmer-rank (lexicographic) order', () => {
  const id = Array.from({ length: 52 }, (_, i) => i); const swap = (p, a, b) => { const q = [...p]; [q[a], q[b]] = [q[b], q[a]]; return q; };
  const ps = [id, swap(id, 50, 51), swap(id, 0, 1), [...id].reverse()];
  for (let a = 0; a < ps.length; a++) for (let b = 0; b < ps.length; b++) assert.equal(S.cmpPerm(ps[a], ps[b]), Math.sign(Number(lehmerRank(ps[a]) - lehmerRank(ps[b]))));
  const e = byId('shuffle/runs/lehmer-52'); const seq = [...ps, id]; let i = 0; assert.equal(S.observe(e, () => seq[i++]).L, 4); assert.equal(i, 5);
});

test('wave 2 serial category: exact on v - min (code note), boundaries of every randomInt config', () => {
  for (const e of S.ENTRIES.filter((x) => x.kind === 'serial' && x.src === 'int')) {
    const w = e.r / e.d; assert.ok(Number.isSafeInteger(w));
    for (const [x, c] of [[0, 0], [w - 1, 0], [w, 1], [e.r - w - 1, e.d - 2], [e.r - w, e.d - 1], [e.r - 1, e.d - 1]]) if (x >= 0) assert.equal(S.category(e, e.min + x), c, `${e.id} x ${x}`);
    assert.throws(() => S.category(e, e.min - 1)); assert.throws(() => S.category(e, e.min + e.r));
  }
  const e7 = byId('randomInt/serial-correlation/min-1-max-7'); assert.deepEqual([1, 2, 6].map((v) => S.category(e7, v)), [0, 1, 5], 'min 1: category of v - min');
  const e = byId('randomInt/serial-correlation/min-0-max-4294967297');
  for (let c = 0; c < 641; c += 37) { assert.equal(S.category(e, c * 6700417), c); if (c) assert.equal(S.category(e, c * 6700417 - 1), c - 1); }
});
test('wave 2 serial Lehmer category = floor(rank·52/52!) = the MOST significant Lehmer digit = card 0 (code note)', () => {
  const F52 = factorial(52); let seed = 12345; const rnd = (n) => { seed = (seed * 1103515245 + 12345) % 2147483648; return seed % n; };
  const e = byId('shuffle/serial-correlation/lehmer-52');
  for (let t = 0; t < 300; t++) {
    const p = Array.from({ length: 52 }, (_, i) => i); for (let i = 51; i > 0; i--) { const j = rnd(i + 1); [p[i], p[j]] = [p[j], p[i]]; }
    const viaRank = Number((lehmerRank(p) * 52n) / F52);
    assert.equal(S.category(e, p), viaRank); assert.equal(viaRank, p[0]);
  }
  const lsd = [...Array(52).keys()]; [lsd[50], lsd[51]] = [lsd[51], lsd[50]]; // least significant digit change only
  assert.equal(S.category(e, lsd), 0, 'a least-significant-digit change does not move the category');
});
test('wave 2 serial: pair cell = cat(X_2i)·d + cat(X_2i+1), exactly 2 outcomes; weightedPick index range checked', () => {
  const e = byId('randomInt/serial-correlation/min-1-max-7'); const s = [6, 1, 3, 4]; let i = 0;
  assert.deepEqual(S.observe(e, () => s[i++]), { k: 5 * 6 + 0, outcomes: 2 });
  assert.deepEqual(S.observe(e, () => s[i++]), { k: 2 * 6 + 3, outcomes: 2 });
  const w = byId('weightedPick/serial-correlation/weights-1-3-6'); assert.throws(() => S.category(w, 3));
  const h = S.histogram(e, 3, (() => { let n = 0; return () => 1 + (n++ % 6); })()); assert.equal(h.outcomes, 6); assert.equal(h.h.length, 36);
});
