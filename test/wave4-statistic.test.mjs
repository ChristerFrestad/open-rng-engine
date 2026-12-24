// Wave-4 statistic (CoS 03:20 on WAVE4-CHECK-RESULT c517b38d): pins the three entries, the exact laws (brute force),
// the layout FIXED at M_cal and reused at the evidence M, the block-collision duplicates form (u = 6, b = 60) and red
// streams. b = 60 by CoS 04:12 (Q-W4-5). No calibration, no df-table entry.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import * as S from '../verification/statistic/wave4-statistic.mjs';
import * as W1 from '../verification/statistic/wave1-statistic.mjs';
import { DF_TABLE } from '../verification/harness/df-table.mjs';

const K = JSON.parse(readFileSync('verification/k-tests-v1.1.json', 'utf8'));
const list = Array.isArray(K) ? K : (K.entries ?? K.tests);
const doc = readFileSync('verification/df-design-v3-wave4.md', 'utf8');
const [CO, DU, OV] = S.ENTRIES;
const P = [1n, 3n, 6n];

test('wave 4: exactly the 3 weightedPick coupon/duplicates/overlaps df-null entries, all in DF_TABLE since round 14 (WAVE4_DF); ruled parameters', () => {
  const ids = list.filter((e) => e.primitive === 'weightedPick' && e.df === null && ['coupon-collector', 'duplicates', 'overlaps'].includes(e.id.split('/')[1])).map((e) => e.id).sort();
  for (const id of ids) assert.equal(Object.hasOwn(DF_TABLE, id), true, id);
  assert.deepEqual(S.ENTRIES.map((e) => e.id).sort(), ids);
  assert.deepEqual([DU.u, DU.b, OV.t], [6, 60, 6]);
  assert.deepEqual(S.ENTRIES.map((e) => [e.M, e.M_cal]), [[333333334, 1e7], [2777778, 1e6], [166666667, 1e7]]);
  for (const e of S.ENTRIES) assert.ok(S.minOutcomes(e) >= 1e9 && S.minOutcomes(e) < 1e9 + 200, e.id);
  // b = 60 (Q-W4-5) is above the wave-1 floor lambda = C(b,2) sum q^2 >= 4 (smallest b = 30)
  const sq = S.urnWeights(6).reduce((a, w) => a + w * w, 0n); assert.equal(sq, 46n ** 6n); // sum w^2 over 10^12
  const lam = (b) => (BigInt(b * (b - 1) / 2) * sq * 1000n) / 10n ** 12n; assert.ok(lam(60) >= 4000n && lam(30) >= 4000n && lam(29) < 4000n); assert.equal(DU.M, Math.ceil(1e9 / 360));
});
test('wave 4: the layout is fixed at M_cal (wave-1 exact lumping) and reused at the evidence M; M < M_cal is refused', () => {
  const want = { [CO.id]: [115, 114], [DU.id]: [25, 24], [OV.id]: [729, 728] };
  for (const e of S.ENTRIES) {
    const L = S.layout(e); assert.deepEqual([L.cells.length, S.df(e)], want[e.id], e.id);
    assert.deepEqual(L, W1.lumpExact(S.lawExact(e), e.M_cal));
    assert.equal(S.layoutAt(e, e.M), L, 'the same object at the evidence M'); assert.equal(S.layoutAt(e, e.M_cal), L);
    for (const M of [e.M_cal, e.M]) for (const n of L.cellNum) assert.ok(BigInt(M) * n >= 5n * L.den, `${e.id}: E >= 5 at ${M}`);
    assert.throws(() => S.layoutAt(e, e.M_cal - 1), /refused/);
  }
  // coupon: the design's 3..116, >= 117 (§4), and re-lumping at M would differ (149 cells): the layout is not re-lumped
  const Lc = S.layout(CO); assert.equal(Lc.map[0], 0); assert.equal(Lc.map[113], 113); assert.equal(Lc.map[114], 114); assert.equal(Lc.map.at(-1), 114);
  assert.equal(W1.lumpExact(S.lawExact(CO), CO.M).cells.length, 149);
  assert.match(doc, /\| coupon-collector \| 3\.\.116, >=117 \| 115 \| 114 \|/);
});
test('wave 4 coupon: exact law equals brute force over all 3^L weighted sequences (L = 9); E[T] = 1381/126', () => {
  const law = S.lawExact(CO); const L = 9; const cnt = new Array(L + 1).fill(0n);
  for (let s = 0; s < 3 ** L; s++) { let w = 1n, seen = 0, y = s, T = 0; for (let i = 0; i < L; i++) { const c = y % 3; y = Math.floor(y / 3); w *= P[c]; if (!T) { seen |= 1 << c; if (seen === 7) T = i + 1; } } if (T) cnt[T] += w; }
  // P(T = k) for k <= L: the sum over length-L sequences with first completion at k equals 10^(L-k) x (exact cell) x 10^k / 10^L
  for (let k = 3; k <= L; k++) assert.equal(cnt[k] * (law.den / 10n ** BigInt(L)), law.num[k - 3], `T = ${k}`);
  let m = 0n; for (let i = 0; i < law.num.length - 1; i++) m += BigInt(i + 3) * law.num[i];
  assert.ok(Math.abs(Number((m * 10n ** 9n) / law.den) / 1e9 - 1381 / 126) < 1e-9);
});
test('wave 4 duplicates: the exact block law equals brute force (u = 2, b = 5: all 9^5 sequences; u = 1, b = 4), and E[D] is exact', () => {
  for (const [u, b] of [[2, 5], [1, 4], [2, 3]]) {
    const law = S.dupLaw(u, b); const ws = S.urnWeights(u); const m = ws.length; const cnt = new Array(b).fill(0n);
    for (let s = 0; s < m ** b; s++) { let w = 1n, y = s; const seen = new Set(); for (let i = 0; i < b; i++) { const x = y % m; y = Math.floor(y / m); w *= ws[x]; seen.add(x); } cnt[b - seen.size] += w; }
    assert.deepEqual(law.num, cnt, `u=${u} b=${b}`); assert.equal(law.den, 10n ** BigInt(u * b));
  }
  const law = S.lawExact(DU); const D10 = 10n ** 6n; const b = 60;
  let ed = 0n; law.num.forEach((x, c) => { ed += BigInt(b - c) * x; });
  let want = 0n; for (const w of S.urnWeights(6)) want += D10 ** BigInt(b) - (D10 - w) ** BigInt(b); // sum_U (1 - (1-q)^b) x 10^(6b)
  assert.equal(ed, want);
  assert.ok(law.num[0] > 0n && law.num.at(-1) > 0n, "C = 0 (all distinct) and C = b - 1 (one urn) both possible");
});
test('wave 4 overlaps: 729 exact cells q = prod w / 10^6, none lumped', () => {
  const law = S.lawExact(OV); assert.equal(law.num.length, 729); assert.equal(law.den, 10n ** 6n);
  assert.equal(law.num[0], 1n); assert.equal(law.num[728], 6n ** 6n); assert.equal(S.layout(OV).cells.length, 729);
});
test('wave 4: observations read the stated number of picks; constant and period streams are red, a weighted LCG stream is not', () => {
  let x = 99n; const u01 = () => { x = (x * 6364136223846793005n + 1442695040888963407n) & 0xffffffffffffffffn; return Number(x >> 11n) / 2 ** 53; };
  const wp = () => { const r = u01() * 10; return r < 1 ? 0 : r < 4 ? 1 : 2; };
  const alpha = 0.01 / 157;
  for (const e of S.ENTRIES) {
    const M = e.M_cal / 10; const L = S.layout(e); // fixture M (below M_cal): the Pearson is computed directly on the pinned layout
    const go = (f) => { const { h, outcomes } = S.histogram(e, M, f); return { ...W1.pearson(h, L, M), outcomes }; };
    const ok = go(wp); assert.ok(ok.p > 1e-6, `${e.id}: p ${ok.p}`);
    let i = 0; assert.ok(go(() => [0, 1, 2][i++ % 3]).p < alpha, `${e.id}: cyclic 0,1,2 is red`);
    if (e.kind !== 'coupon') assert.ok(go(() => 2).p < alpha, `${e.id}: constant is red`);
  }
  const one = S.observe(DU, () => 0); assert.deepEqual(one, { k: 59, outcomes: 360 });
  assert.deepEqual(S.observe(OV, (() => { let i = 0; return () => [2, 0, 0, 0, 0, 0][i++]; })()), { k: 2, outcomes: 6 });
  assert.throws(() => S.observe(OV, () => 3), RangeError);
  assert.throws(() => S.statistic(CO, 100, wp), /refused/);
});
test('wave 4: the design note records the rulings, the corrected D-W sentence and L-W4-4', () => {
  assert.match(doc, /## 10\. CoS rulings 03:20/); assert.match(doc, /\*\*b = 60\*\*/); assert.match(doc, /CORRECTED 03:20/); assert.match(doc, /L-W4-4/);
  assert.doesNotMatch(doc, /For unequal urns that block law has no tractable exact form/);
});
