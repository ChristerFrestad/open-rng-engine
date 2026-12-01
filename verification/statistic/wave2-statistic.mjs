// THE wave-2 statistic (rule 8 wave 2: runs R2 x 13, serial lag-1 pairs x 13), design verification/df-design-v3-wave2.md
// ACCEPTED with fixes (CoS 22:32, WAVE2-CHECK-RESULT bccb51f1). Exact BigInt laws; lumping, Pearson and the chi2 tail are
// the wave-1 module's (imported, not changed). Outcomes are injected by next(): randomInt value (Number or BigInt),
// shuffle permutation (array or { card(i) }), weightedPick index 0/1/2. Observations stop at M (Q-W2-1): the runs
// outcome count is random and returned.
import * as W1 from './wave1-statistic.mjs';

export const STATISTIC_ID = 'open-rng-engine/wave2-statistic/v1';
const T32 = 2 ** 32;
// [label, min, max, d] (d = the wave-1 coupon d: d = r for r <= 100; 3, 64, 641, 64 for the large ranges).
const RI = [
  ['min-0-max-2', 0, 2, 2], ['min-1-max-7', 1, 7, 6], ['min-1-max-38', 1, 38, 37], ['min-1-max-53', 1, 53, 52], ['min-0-max-100', 0, 100, 100],
  ['min-0-max-2147483649', 0, 2 ** 31 + 1, 3], ['min-0-max-4294967296', 0, T32, 64], ['min-0-max-38', 0, 38, 38], ['min-0-max-54', 0, 54, 54],
  ['min-0-max-4294967297', 0, T32 + 1, 641], ['min-0-max-281474976710656', 0, 2 ** 48, 64],
];
const FACT = (() => { const f = [1n]; for (let i = 1n; i <= 52n; i++) f.push(f.at(-1) * i); return f; })();
export const LEHMER_R = FACT[52];
const WP = Object.freeze({ weights: Object.freeze([1, 3, 6]), T: 10 });
export const ENTRIES = [];
for (const [lab, min, max] of RI) ENTRIES.push({ id: `randomInt/runs/${lab}`, kind: 'runs', src: 'int', min, r: max - min });
ENTRIES.push({ id: 'shuffle/runs/lehmer-52', kind: 'runs', src: 'lehmer', r: 'lehmer' });
ENTRIES.push({ id: 'weightedPick/runs/weights-1-3-6', kind: 'runs', src: 'wp', r: 3, ...WP });
for (const [lab, min, max, d] of RI) ENTRIES.push({ id: `randomInt/serial-correlation/${lab}`, kind: 'serial', src: 'int', min, r: max - min, d });
ENTRIES.push({ id: 'shuffle/serial-correlation/lehmer-52', kind: 'serial', src: 'lehmer', r: 'lehmer', d: 52 });
ENTRIES.push({ id: 'weightedPick/serial-correlation/weights-1-3-6', kind: 'serial', src: 'wp', r: 3, d: 3, ...WP });
Object.freeze(ENTRIES.forEach((e) => Object.freeze(e)) ?? ENTRIES);
for (const e of ENTRIES) if (e.kind === 'serial' && e.src === 'int' && e.r % e.d !== 0) throw new Error(`${e.id}: d does not divide r`);

// ---------------- exact laws: { num: BigInt[], den: BigInt }, last index = exact complement tail ----------------
const TAIL_EPS = 10n ** 12n; // runs: head cells kept while P(L >= k) >= 1e-12; the last cell is the exact tail P(L >= K)
// P(L >= k) as [num, den]: equiprobable r -> C(r, k)/r^k; weightedPick -> e_k(w)/T^k (elementary symmetric polynomial).
export function runsTail(e, k) {
  if (e.src === 'wp') {
    const w = e.weights.map(BigInt); let es = [1n]; // es[j] = e_j of the weights seen so far
    for (const x of w) { const n = [...es, 0n]; for (let j = es.length; j >= 1; j--) n[j] += es[j - 1] * x; es = n; }
    return [k < es.length ? es[k] : 0n, BigInt(e.T) ** BigInt(k)];
  }
  const r = e.src === 'lehmer' ? LEHMER_R : BigInt(e.r);
  if (BigInt(k) > r) return [0n, 1n];
  let c = 1n; for (let i = 0n; i < BigInt(k); i++) c = (c * (r - i)) / (i + 1n); // exact at every step (C(r, i+1))
  return [c, r ** BigInt(k)];
}
export function runsK(e) {
  const rMax = e.src === 'lehmer' ? Infinity : e.r;
  let K = 1;
  while (K < rMax) { const [n, d] = runsTail(e, K + 1); if (n === 0n || n * TAIL_EPS < d) break; K += 1; }
  return K + (K < rMax ? 1 : 0); // cells L = 1..K-1 exact, last cell L >= K
}
const lawCache = new Map();
export function lawExact(e) {
  if (lawCache.has(e.id)) return lawCache.get(e.id);
  let L;
  if (e.kind === 'runs') {
    const K = runsK(e); const t = []; for (let k = 1; k <= K; k++) t.push(runsTail(e, k));
    const den = t.at(-1)[1]; const at = ([n, d]) => n * (den / d); // every den divides r^K (or T^K)
    const num = []; for (let k = 1; k < K; k++) num.push(at(t[k - 1]) - at(t[k])); num.push(at(t[K - 1]));
    L = { num, den };
  } else if (e.src === 'wp') {
    const w = e.weights.map(BigInt); const num = []; for (const a of w) for (const b of w) num.push(a * b);
    L = { num, den: BigInt(e.T) ** 2n };
  } else L = { num: Array.from({ length: e.d * e.d }, () => 1n), den: BigInt(e.d * e.d) };
  let s = 0n; for (const x of L.num) { if (x < 0n) throw new Error(`${e.id}: negative law term`); s += x; }
  if (s !== L.den) throw new Error(`${e.id}: law does not sum to 1`);
  lawCache.set(e.id, Object.freeze(L));
  return L;
}
export const lumpExact = W1.lumpExact;
export const pearson = W1.pearson;

// ---------------- reductions ----------------
const card = (p, i) => (Array.isArray(p) || ArrayBuffer.isView(p) ? p[i] : p.card(i));
// Lexicographic order of permutations = Lehmer-rank order (most significant digit first); 0 iff identical.
export function cmpPerm(a, b) { for (let i = 0; i < 52; i++) { const x = card(a, i), y = card(b, i); if (x !== y) return x < y ? -1 : 1; } return 0; }
const num = (v) => (typeof v === 'bigint' ? Number(v) : v);
export function cmpValue(e, a, b) {
  if (e.src === 'lehmer') return cmpPerm(a, b);
  const x = num(a), y = num(b); return x < y ? -1 : x > y ? 1 : 0;
}
// Serial category, exact: randomInt floor((v - min)·d/r) on v - min (CoS 22:32 code note); Lehmer-52 floor(rank·52/52!)
// = the most significant Lehmer digit = card 0; weightedPick the index.
export function category(e, v) {
  if (e.src === 'lehmer') return card(v, 0);
  if (e.src === 'wp') { const i = num(v); if (!(i === 0 || i === 1 || i === 2)) throw new RangeError('weightedPick index'); return i; }
  const x = num(v) - e.min; const w = e.r / e.d;
  if (!Number.isSafeInteger(x) || x < 0 || x >= e.r) throw new RangeError(`${e.id}: value outside [min, max)`);
  let q = Math.floor(x / w); if (q * w > x) q -= 1; else if ((q + 1) * w <= x) q += 1;
  return q;
}

// One observation. Runs: X_1 < X_2 < ... < X_L (strict), the breaker X_{L+1} is read and discarded. Serial: one pair.
export function observe(e, next, nRaw = lawExact(e).num.length) {
  if (e.kind === 'runs') {
    let prev = next(); let L = 1, t = 1;
    for (;;) { const x = next(); t += 1; if (cmpValue(e, x, prev) > 0) { L += 1; prev = x; } else break; }
    return { k: Math.min(L, nRaw) - 1, L, outcomes: t };
  }
  const a = category(e, next()), b = category(e, next());
  return { k: a * e.d + b, outcomes: 2 };
}
export function histogram(e, M, next, nRaw = lawExact(e).num.length) {
  const h = new Float64Array(nRaw); let outcomes = 0;
  for (let o = 0; o < M; o++) { const { k, outcomes: t } = observe(e, next, nRaw); h[k] += 1; outcomes += t; }
  return { h, outcomes };
}
export const EVIDENCE_M = 5e8; // R-DF-1 (a), both families
