// THE wave-3 statistic (rule 8 wave 3: overlaps x 12, randomInt x 11 and shuffle Lehmer-52), design
// verification/df-design-v3-wave3.md (Quant check WAVE3-CHECK-RESULT 2dd28661: CONFIRMED) as ruled by CoS 03:07:
// Q-W3-1 the prime-alphabet condition is dropped (no cited source requires it: LS07 §4.2.1, TU-G Prop. 3, NIST §3.11
// state the result for any d); L-W3-1 the rows [0,2^32) and [0,2^48) use d = 256 (the top byte), t = 2; Q-W3-2 every
// other row keeps its design (d, t). Good's first difference on CIRCULAR overlapping t-tuples (AC, Pearson X^2):
//   c_i = cat(X_i) = floor(X_i d / r) exactly (d | r, so P(c = j) = 1/d); c_n..c_{n+t-2} := c_0..c_{t-2};
//   nu_t = counts of the n circular t-tuples, nu_{t-1} = its marginal over the last symbol (the circular identity);
//   del psi2_t = (d^t S_t - d^(t-1) S_{t-1}) / n exactly (S = sum of squared counts, BigInt); df = d^t - d^(t-1);
//   p = chi2(df) upper tail (the wave-1 gammaQ). No lumping, ever: the layout is (d, t), a function of the entry alone.
// It never draws: the caller injects public-call outcomes through push(). No df-table entry and no calibration here.
import * as W1 from './wave1-statistic.mjs';

export const STATISTIC_ID = 'open-rng-engine/wave3-statistic/v1';
export const EVIDENCE_N = 1e9; // R-DF-1 (a): exactly n = 10^9 outcomes, n circular tuples
export const LAMBDA_MIN = 100; // assertDense (Q-W3-3, CONFIRMED)
export const N_CAL_MIN = 1e7;
const T32 = 2 ** 32;
// [label, min, max, d, t]: the design table of df-design-v3-wave3 §2, except the two 2-power rows (L-W3-1 ruling).
const RI = [
  ['min-0-max-2', 0, 2, 2, 16], ['min-1-max-7', 1, 7, 3, 10], ['min-1-max-38', 1, 38, 37, 3], ['min-1-max-53', 1, 53, 13, 4],
  ['min-0-max-100', 0, 100, 5, 7], ['min-0-max-2147483649', 0, 2 ** 31 + 1, 3, 10], ['min-0-max-4294967296', 0, T32, 256, 2],
  ['min-0-max-38', 0, 38, 19, 3], ['min-0-max-54', 0, 54, 3, 10], ['min-0-max-4294967297', 0, T32 + 1, 641, 2],
  ['min-0-max-281474976710656', 0, 2 ** 48, 256, 2],
];
const FACT = (() => { const f = [1n]; for (let i = 1n; i <= 52n; i++) f.push(f.at(-1) * i); return f; })();
export const LEHMER_R = FACT[52];
export const ENTRIES = [];
for (const [lab, min, max, d, t] of RI) ENTRIES.push({ id: `randomInt/overlaps/${lab}`, src: 'int', min, r: max - min, d, t });
ENTRIES.push({ id: 'shuffle/overlaps/lehmer-52', src: 'lehmer', r: 'lehmer', d: 47, t: 2 });
Object.freeze(ENTRIES.forEach((e) => Object.freeze(e)) ?? ENTRIES);
for (const e of ENTRIES) {
  const r = e.src === 'lehmer' ? LEHMER_R : BigInt(e.r);
  if (r % BigInt(e.d) !== 0n) throw new Error(`${e.id}: d does not divide r`); // exact categories (C1); d need not be prime
  if (!(Number.isSafeInteger(e.t) && e.t >= 2)) throw new Error(`${e.id}: t`);
}
export const entry = (id) => { const e = ENTRIES.find((x) => x.id === id); if (!e) throw new Error(`not a wave-3 entry: ${id}`); return e; };

// The layout depends on the entry only (L-R5-1 lesson): never on n.
export function layout(e) { const k = e.d ** e.t, k1 = e.d ** (e.t - 1); return Object.freeze({ d: e.d, t: e.t, k, k1, df: k - k1 }); }
export const nCal = (e) => Math.max(N_CAL_MIN, LAMBDA_MIN * layout(e).k);
export function assertDense(e, n) {
  const L = layout(e);
  if (!(Number.isSafeInteger(n) && n >= e.t && n / L.k >= LAMBDA_MIN)) throw new RangeError(`${e.id}: n = ${n} is not dense (lambda = n/k < ${LAMBDA_MIN}, k = ${L.k}); refused, never re-laid out`);
  return L;
}

// ---------------- categories, exact ----------------
const card = (p, i) => (Array.isArray(p) || ArrayBuffer.isView(p) ? p[i] : p.card(i));
const pc = (x) => { x -= (x >>> 1) & 0x55555555; x = (x & 0x33333333) + ((x >>> 2) & 0x33333333); return (((x + (x >>> 4)) & 0x0f0f0f0f) * 0x01010101) >>> 24; };
const PFX = []; { let q = 1; for (let i = 0; i < 52; i++) { q *= 52 - i; PFX.push(q); } }
export const lehmerStats = { fallbacks: 0 };
// floor(rank d / 52!) of a permutation of 0..51 (Lehmer rank, most significant digit first). A 10-card float prefix
// gives y with y <= d·rank/52! < y + d/PFX[9] + rounding; when y is within 1e-9 of an integer the exact BigInt rank decides.
export function lehmerTop(perm, d) {
  let lo = 0x3ffffff, hi = 0x3ffffff, y = 0; const dig = [];
  const digit = (v) => { if (!(Number.isInteger(v) && v >= 0 && v < 52)) throw new RangeError('card'); const bit = v < 26 ? lo & (1 << v) : hi & (1 << (v - 26)); if (!bit) throw new RangeError('not a permutation'); const di = v < 26 ? pc(lo & ((1 << v) - 1)) : pc(lo) + pc(hi & ((1 << (v - 26)) - 1)); if (v < 26) lo &= ~(1 << v); else hi &= ~(1 << (v - 26)); return di; };
  for (let i = 0; i < 10; i++) { const di = digit(card(perm, i)); dig.push(di); y += (di * d) / PFX[i]; }
  const f = y - Math.floor(y);
  if (f > 1e-9 && f < 1 - 1e-9) return Math.floor(y);
  lehmerStats.fallbacks += 1;
  for (let i = 10; i < 52; i++) dig.push(digit(card(perm, i)));
  let rank = 0n; for (let i = 0; i < 52; i++) rank += BigInt(dig[i]) * FACT[51 - i];
  return Number((rank * BigInt(d)) / LEHMER_R);
}
const num = (v) => (typeof v === 'bigint' ? Number(v) : v);
// randomInt: floor((v - min) d / r) = floor(x / w), w = r/d (exact integer), corrected for float division.
export function category(e, v) {
  if (e.src === 'lehmer') return lehmerTop(v, e.d);
  const x = num(v) - e.min; const w = e.r / e.d;
  if (!Number.isSafeInteger(x) || x < 0 || x >= e.r) throw new RangeError(`${e.id}: value outside [min, max)`);
  let q = Math.floor(x / w); if (q * w > x) q -= 1; else if ((q + 1) * w <= x) q += 1;
  return q;
}

// ---------------- the accumulator: rolling circular t-tuple counts ----------------
export class Overlaps {
  constructor(e) {
    this.e = e; this.L = layout(e); this.nu = new Float64Array(this.L.k); // counts <= n <= 1e9: exact in a double
    this.head = []; this.w = 0; this.n = 0; this.done = false;
  }
  // one category c in [0, d)
  pushCategory(c) {
    if (this.done) throw new Error('finished');
    if (!(Number.isInteger(c) && c >= 0 && c < this.L.d)) throw new RangeError('category');
    if (this.head.length < this.L.t - 1) this.head.push(c);
    this.w = (this.w * this.L.d + c) % this.L.k; this.n += 1;
    if (this.n >= this.L.t) this.nu[this.w] += 1; // the tuple starting at n - t
  }
  push(v) { this.pushCategory(category(this.e, v)); }
  // circular closure: the last t - 1 tuples wrap onto c_0..c_{t-2}; then n tuples in all
  finish() {
    if (this.done) return this; if (this.n < this.L.t) throw new RangeError('n < t');
    for (const c of this.head) { this.w = (this.w * this.L.d + c) % this.L.k; this.nu[this.w] += 1; }
    this.done = true; return this;
  }
  // nu_{t-1}[x] = sum_a nu_t[x d + a] (the circular identity: equal to the circular (t-1)-tuple counts)
  marginal() { const { d, k1 } = this.L; const m = new Float64Array(k1); for (let x = 0; x < k1; x++) { let s = 0; for (let a = 0; a < d; a++) s += this.nu[x * d + a]; m[x] = s; } return m; }
  result() {
    if (!this.done) this.finish();
    const { d, t, k, k1, df } = this.L; const n = this.n;
    const sq = (arr) => { let s = 0n; for (let i = 0; i < arr.length; i++) { const c = BigInt(arr[i]); s += c * c; } return s; };
    const St = sq(this.nu), St1 = sq(this.marginal());
    const numer = BigInt(k) * St - BigInt(k1) * St1; // = n · del psi2_t, exact
    const del = Number(numer) / n;
    return { n, d, t, k, df, S_t: St, S_t1: St1, numer, del, p: W1.chi2sf(del, df) };
  }
}
// The whole statistic over n outcomes from next(); n must be dense for the entry (assertDense).
export function overlaps(e, n, next) { assertDense(e, n); const a = new Overlaps(e); for (let i = 0; i < n; i++) a.push(next()); return a.result(); }
