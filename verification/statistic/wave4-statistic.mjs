// THE wave-4 statistic (rule 8 wave 4: weightedPick coupon-collector, duplicates, overlaps; weights 1, 3, 6 of T = 10),
// design verification/df-design-v3-wave4.md (Quant check WAVE4-CHECK-RESULT c517b38d) as ruled by CoS 03:20:
//   Q-W4-1 accepted: the cell layout is FIXED at M_cal (wave-1 §6.1 lumping, exact, at M_cal) and reused at the
//          evidence M; never re-lumped. Q-W4-2: u = 6. Q-W4-3: overlaps = the EBC non-overlapping fallback (L-W4-1).
//   D-W: block collisions (the wave-1 statistic) with the exact occupancy law at a fixed 10^9 picks, chosen by the
//        CoS 03:20 rule because first-duplicate's ~7.2e9 picks add more than 2% to the T-K window (benchmark in
//        CONTROL-REQUEST-8). Power recorded as limitation L-W4-4 in the design note.
// All laws are exact (BigInt over a power of 10). It never draws: outcomes (index 0/1/2) are injected by next().
import * as W1 from './wave1-statistic.mjs';

export const STATISTIC_ID = 'open-rng-engine/wave4-statistic/v1';
export const WEIGHTS = Object.freeze([1, 3, 6]); export const T = 10;
export const N_PICKS = 1e9; // R-DF-1 (a)
const W = WEIGHTS.map(BigInt);
export const U = 6; // Q-W4-2
export const B_DUP = 60; // block size, CoS 04:12 Q-W4-5: b = 60 (MDD80 1.33e-3 vs 1.50e-3 at b = 30, the lambda >= 4 floor; same 1e9 picks)
export const T_OVL = 6;
export const ENTRIES = Object.freeze([
  Object.freeze({ id: 'weightedPick/coupon-collector/weights-1-3-6', kind: 'coupon', M: Math.ceil(N_PICKS / 3), M_cal: 1e7 }),
  Object.freeze({ id: 'weightedPick/duplicates/weights-1-3-6', kind: 'dup', u: U, b: B_DUP, M: Math.ceil(N_PICKS / (U * B_DUP)), M_cal: 1e6 }),
  Object.freeze({ id: 'weightedPick/overlaps/weights-1-3-6', kind: 'tuple', t: T_OVL, M: Math.ceil(N_PICKS / T_OVL), M_cal: 1e7 }),
]);
export const entry = (id) => { const e = ENTRIES.find((x) => x.id === id); if (!e) throw new Error(`not a wave-4 entry: ${id}`); return e; };
export const minOutcomes = (e) => e.M * (e.kind === 'coupon' ? 3 : e.kind === 'dup' ? e.u * e.b : e.t);

// ---------------- exact laws { num: BigInt[], den } (the last cell of coupon is the exact tail) ----------------
const SUBSETS = [[], [0], [1], [2], [0, 1], [0, 2], [1, 2], [0, 1, 2]];
export const COUPON_K = 400; // cells T = 3..COUPON_K-1 exact, last cell T >= COUPON_K (P(T >= 400) < 0.9^399)
export function couponLaw(K = COUPON_K) {
  const den = 10n ** BigInt(K);
  const cdf = (k) => SUBSETS.reduce((a, S) => a + (S.length % 2 ? -1n : 1n) * (10n - S.reduce((s, i) => s + W[i], 0n)) ** BigInt(k) * 10n ** BigInt(K - k), 0n);
  const c = Array.from({ length: K }, (_, k) => cdf(k)); // c[k] = den P(T <= k)
  const num = []; for (let k = 3; k < K; k++) num.push(c[k] - c[k - 1]);
  num.push(den - c[K - 1]);
  return { k0: 3, num, den };
}
// urn weights: an urn is u picks, weight prod w (over 10^u); 3^u urns; classes by (n1, n3, n6) multiplicity
export function urnWeights(u) { const out = []; for (let x = 0; x < 3 ** u; x++) { let w = 1n, y = x; for (let i = 0; i < u; i++) { w *= W[y % 3]; y = Math.floor(y / 3); } out.push(w); } return out; }
// Block collisions C = b - D, D = distinct urns among b i.i.d. urns with probabilities q_U = w_U / 10^u:
//   P(D = j) = b! [x^b y^j] prod_U (1 + y (e^{q_U x} - 1))   (Quant D-W, WAVE4-CHECK-RESULT; brute force u = 2, b = 5)
// computed exactly as an EGF product: in units of 10^(-u n), the n-th EGF coefficient of e^{q x} - 1 is w^n (n >= 1),
// and EGFs multiply by the binomial convolution h_n = sum_k C(n, k) f_k g_{n-k}. Result: integers over 10^(u b).
export function dupLaw(u = U, b = B_DUP) {
  const ws = urnWeights(u); const byW = new Map(); for (const w of ws) byW.set(w, (byW.get(w) ?? 0) + 1);
  const C = [[1n]]; for (let n = 1; n <= b; n++) { const r = [1n]; for (let k = 1; k < n; k++) r.push(C[n - 1][k - 1] + C[n - 1][k]); r.push(1n); C.push(r); }
  // H[n][j]: n = EGF degree 0..b, j = urns hit 0..b
  let H = Array.from({ length: b + 1 }, (_, n) => { const a = new Array(b + 1).fill(0n); if (n === 0) a[0] = 1n; return a; });
  for (const [w, mult] of byW) {
    const pw = [1n]; for (let n = 1; n <= b; n++) pw.push(pw[n - 1] * w);
    for (let m = 0; m < mult; m++) {
      const X = Array.from({ length: b + 1 }, (_, n) => H[n].slice()); // the k = 0 term (urn not hit)
      for (let n = 1; n <= b; n++) for (let k = 1; k <= n; k++) { const f = C[n][k] * pw[k]; const g = H[n - k]; const x = X[n]; for (let j = 1; j <= b; j++) if (g[j - 1] !== 0n) x[j] += f * g[j - 1]; }
      H = X;
    }
  }
  const den = 10n ** BigInt(u * b);
  const num = []; for (let c = 0; c < b; c++) num.push(H[b][b - c]); // C = c  <=>  D = b - c (D >= 1)
  return { k0: 0, num, den };
}
export function tupleLaw(t = T_OVL) { return { k0: 0, num: urnWeights(t).map((w, x) => w).slice(), den: 10n ** BigInt(t) }; } // index = sum c_i 3^i (first pick least significant)
const lawCache = new Map();
export function lawExact(e) {
  if (!lawCache.has(e.id)) {
    const L = e.kind === 'coupon' ? couponLaw() : e.kind === 'dup' ? dupLaw(e.u, e.b) : tupleLaw(e.t);
    let s = 0n; for (const x of L.num) { if (x < 0n) throw new Error(`${e.id}: negative law term`); s += x; }
    if (s !== L.den) throw new Error(`${e.id}: law does not sum to 1`);
    lawCache.set(e.id, Object.freeze(L));
  }
  return lawCache.get(e.id);
}
// ---------------- the layout, FIXED at M_cal (Q-W4-1) ----------------
const layoutCache = new Map();
export function layout(e) { if (!layoutCache.has(e.id)) layoutCache.set(e.id, Object.freeze(W1.lumpExact(lawExact(e), e.M_cal))); return layoutCache.get(e.id); }
export const df = (e) => layout(e).cells.length - 1;
// The pinned layout at an observation count M: M >= M_cal (then every expected count is >= 5 M/M_cal); else refused.
export function layoutAt(e, M) { if (!(Number.isSafeInteger(M) && M >= e.M_cal)) throw new RangeError(`${e.id}: M = ${M} < M_cal = ${e.M_cal}: refused (the layout is fixed at M_cal, never re-lumped)`); return layout(e); }

// ---------------- observations ----------------
const pick = (v) => { const i = typeof v === 'bigint' ? Number(v) : v; if (!(i === 0 || i === 1 || i === 2)) throw new RangeError('weightedPick index'); return i; };
// returns { k: raw law cell index, outcomes }
export function observe(e, next) {
  if (e.kind === 'coupon') { let seen = 0, t = 0; while (seen !== 7) { seen |= 1 << pick(next()); t += 1; } return { k: Math.min(t, COUPON_K) - 3, outcomes: t }; }
  if (e.kind === 'tuple') { let x = 0, m = 1; for (let i = 0; i < e.t; i++) { x += pick(next()) * m; m *= 3; } return { k: x, outcomes: e.t }; }
  const hit = new Uint8Array(3 ** e.u); let distinct = 0;
  for (let j = 0; j < e.b; j++) { let x = 0, m = 1; for (let i = 0; i < e.u; i++) { x += pick(next()) * m; m *= 3; } if (!hit[x]) { hit[x] = 1; distinct += 1; } }
  return { k: e.b - distinct, outcomes: e.u * e.b };
}
export function histogram(e, M, next) {
  const h = new Float64Array(lawExact(e).num.length); let outcomes = 0;
  for (let o = 0; o < M; o++) { const r = observe(e, next); h[r.k] += 1; outcomes += r.outcomes; }
  return { h, outcomes };
}
export function statistic(e, M, next) { const L = layoutAt(e, M); const { h, outcomes } = histogram(e, M, next); return { ...W1.pearson(h, L, M), outcomes }; }
