// Wave 4 design (df-design-v3-wave4.md, design only): the exact weightedPick laws in BigInt, the layout pinned at M_cal
// and its equality with the evidence layout (the L-R5-1 lesson), and the table rows. No statistic code is tested here.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { DF_TABLE } from '../verification/harness/df-table.mjs';

const doc = readFileSync('verification/df-design-v3-wave4.md', 'utf8');
const K = JSON.parse(readFileSync('verification/k-tests-v1.1.json', 'utf8'));
const list = Array.isArray(K) ? K : (K.entries ?? K.tests);
const W = [1n, 3n, 6n];
const subsets = [[], [0], [1], [2], [0, 1], [0, 2], [1, 2], [0, 1, 2]];
// exact laws as { num: BigInt[] (cells k = lo..lo+num.length-1), tail: BigInt, den: BigInt }
function couponLaw(Kmax) {
  const den = 10n ** BigInt(Kmax);
  const cdf = (k) => subsets.reduce((a, S) => a + (S.length % 2 ? -1n : 1n) * (10n - S.reduce((s, i) => s + W[i], 0n)) ** BigInt(k) * 10n ** BigInt(Kmax - k), 0n);
  const c = Array.from({ length: Kmax + 1 }, (_, k) => cdf(k));
  return { lo: 3, num: c.slice(3).map((x, i) => x - c[i + 2]), tail: den - c[Kmax], den };
}
const fact = (n) => { let f = 1n; for (let i = 2n; i <= BigInt(n); i++) f *= i; return f; };
const binom = (n, k) => fact(n) / (fact(k) * fact(n - k));
function dupLaw(u, Kmax) {
  const cls = []; for (let a = 0; a <= u; a++) for (let b = 0; a + b <= u; b++) cls.push([3n ** BigInt(b) * 6n ** BigInt(u - a - b), Number(fact(u) / (fact(a) * fact(b) * fact(u - a - b)))]);
  let poly = [1n, ...Array(Kmax).fill(0n)];
  for (const [w, m] of cls) {
    const f = []; for (let i = 0; i <= Math.min(m, Kmax); i++) f.push(binom(m, i) * w ** BigInt(i));
    const nw = Array(Kmax + 1).fill(0n);
    for (let i = 0; i <= Kmax; i++) { if (!poly[i]) continue; for (let j = 0; j < f.length && i + j <= Kmax; j++) nw[i + j] += poly[i] * f[j]; }
    poly = nw;
  }
  const D = 10n ** BigInt(u); const den = D ** BigInt(Kmax);
  const surv = poly.map((e, k) => fact(k) * e * D ** BigInt(Kmax - k)); // P(T > k) * den
  return { lo: 2, num: surv.slice(1, Kmax).map((s, i) => s - surv[i + 2]), tail: surv[Kmax], den, surv };
}
// upper-tail lumping until every expected count >= 5 at M: kept cells count (exact: M num >= 5 den)
function lump(L, M) { const m = BigInt(M); let n = L.num.length; let t = L.tail; while (n && (m * t < 5n * L.den || m * L.num[n - 1] < 5n * L.den)) { n -= 1; t += L.num[n]; } return { n, tail: t }; }
const minE = (L, lay, M) => Math.min(...[...L.num.slice(0, lay.n), lay.tail].map((x) => Number((BigInt(M) * x * 10000n) / L.den) / 10000));
const row = (id) => doc.split('\n').find((l) => l.startsWith(`| ${id} |`)).split('|').slice(1, -1).map((c) => c.trim());

test('wave 4 design: exactly the 3 weightedPick coupon/duplicates/overlaps df-null entries (all in DF_TABLE since round 14)', () => {
  const ids = list.filter((e) => e.primitive === 'weightedPick' && e.df === null && ['coupon-collector', 'duplicates', 'overlaps'].includes(e.id.split('/')[1])).map((e) => e.id).sort();
  for (const id of ids) assert.equal(Object.hasOwn(DF_TABLE, id), true, id);
  assert.deepEqual(ids, ['weightedPick/coupon-collector/weights-1-3-6', 'weightedPick/duplicates/weights-1-3-6', 'weightedPick/overlaps/weights-1-3-6']);
  for (const id of ids) assert.ok(doc.includes(id), id);
});
test('coupon: exact law (sums to 1, E[T] = 10.9603 from FGT92 13b), layout pinned at M_cal = 1e7 is the evidence layout', () => {
  const L = couponLaw(400);
  assert.equal(L.num.reduce((a, b) => a + b, 0n) + L.tail, L.den);
  assert.equal(L.num[0] * 1000n / L.den, 108n, 'P(T = 3) = 3! p0 p1 p2 = 0.108');
  // E[T] by inclusion-exclusion = sum_{S != {}} (-1)^(|S|+1) / p_S, exactly 10.96031746...
  const mean = subsets.slice(1).reduce((a, S) => a + (S.length % 2 ? 1 : -1) * 10 / Number(S.reduce((s, i) => s + W[i], 0n)), 0);
  assert.equal(mean.toFixed(4), '10.9603');
  const c = row('coupon-collector'); const Mcal = Number(c[4]), Mev = Number(c[6]);
  assert.equal(Mev, Math.ceil(1e9 / 3));
  const lay = lump(L, Mcal);
  assert.deepEqual([c[1], Number(c[2]), Number(c[3])], [`3..${2 + lay.n}, >=${3 + lay.n}`, lay.n + 1, lay.n]);
  assert.equal(minE(L, lay, Mcal).toFixed(2), c[5]); assert.equal(minE(L, lay, Mev).toFixed(2), c[7]);
  assert.ok(minE(L, lay, Mev) >= 5, 'the pinned layout is valid at the evidence M');
  // option A: the layout lumped at M and its M_min (the next smaller M changes it)
  assert.equal(lump(L, Mev).n + 1, Number(c[8])); const mm = Number(c[9]);
  assert.equal(lump(L, mm).n, lump(L, Mev).n); assert.notEqual(lump(L, mm - 1).n, lump(L, Mev).n);
});
test('duplicates (u = 6): exact first-duplicate law P(T > k) = k! e_k(q), layout pinned at M_cal = 1e6 is the evidence layout', () => {
  const L = dupLaw(6, 120);
  assert.equal(L.surv[0], L.den); assert.equal(L.surv[1], L.den, 'one urn is always distinct');
  assert.equal(L.num.reduce((a, b) => a + b, 0n) + L.tail, L.den);
  assert.equal(L.num[0], 46n ** 6n * 10n ** (6n * 120n - 12n), 'P(T = 2) = sum q^2 = 0.46^6');
  // u = 1: FGT92 Cor. 3.3 example, E(B) = 1 + 1!(a+b+c) + 2!(ab+bc+ca) + 3!abc with (a, b, c) = (.1, .3, .6)
  const L1 = dupLaw(1, 4); const E1 = L1.surv.reduce((a, s) => a + s, 0n);
  assert.equal(E1 * 1000n / L1.den, BigInt(Math.round((1 + 1 + 2 * (0.03 + 0.18 + 0.06) + 6 * 0.018) * 1000)));
  const c = row('duplicates (u = 6)'); const Mcal = Number(c[4]), Mev = Number(c[6]);
  assert.equal(Mev, Math.ceil(1e9 / 12));
  const lay = lump(L, Mcal);
  assert.deepEqual([c[1], Number(c[2]), Number(c[3])], [`2..${1 + lay.n}, >=${2 + lay.n}`, lay.n + 1, lay.n]);
  assert.equal(minE(L, lay, Mcal).toFixed(2), c[5]); assert.equal(minE(L, lay, Mev).toFixed(2), c[7]);
  assert.ok(minE(L, lay, Mev) >= 5);
  assert.equal(lump(L, Mev).n + 1, Number(c[8])); const mm = Number(c[9]);
  assert.equal(lump(L, mm).n, lump(L, Mev).n); assert.notEqual(lump(L, mm - 1).n, lump(L, Mev).n);
});
test('overlaps (t = 6): 729 exact cells, none lumped at M_cal or M, so the layouts are equal', () => {
  const c = row('overlaps (t = 6)'); const Mcal = Number(c[4]), Mev = Number(c[6]);
  assert.equal(Mev, Math.ceil(1e9 / 6)); assert.ok(Mev * 6 >= 1e9);
  let sum = 0n, min = null; for (let x = 0; x < 729; x++) { let p = 1n, y = x; for (let i = 0; i < 6; i++) { p *= W[y % 3]; y = Math.floor(y / 3); } sum += p; if (min === null || p < min) min = p; }
  assert.equal(sum, 10n ** 6n); assert.equal(min, 1n);
  assert.equal(Number(c[2]), 729); assert.equal(Number(c[3]), 728);
  assert.equal((Mcal * 1e-6).toFixed(2), c[5]); assert.equal((Mev * 1e-6).toFixed(2), c[7]);
  assert.ok(Mcal * 1e-6 >= 5 && Mev * 1e-7 * 7 / 6 < 100, 't = 6 is the largest t with min expected >= 100 at M');
});
test('wave 4 design: cost total and the pinned-layout rule are stated', () => {
  assert.match(doc, /\*\*Total\s+about 3\.8 core-h\*\*/);
  assert.match(doc, /the cell layout is PINNED at M_LAYOUT = M_cal/);
});
