// A25-8 T-Q consistency trigger (e5 J4 as corrected by e5.2; Quant r5 §6 + §6.7, 17b73331; CPO-R123a (iii) and R123b (1), DECISIONS a42d4440).
// Pure: no imports, no I/O. The trigger only opens a FINDING + HOLD. It NEVER voids and NEVER changes a cutoff.
// Rules, verbatim from the frozen text:
//   primary (pooled over all entries, once per counted run): K = k_ref + k_run, pi = H_run/(H_ref + H_run),
//     p = P(Binom(K, pi) >= k_run); FINDING iff p < 0.05;
//   ceiling (HoQ): FINDING iff P(Poisson(lambda_max * H_run) >= k_run) < 0.05, pooled per counted run (uses H_run only);
//   secondary: per entry, same pooled reference, Holm at family 0.05 over the run's E entries; FINDING only on rejection.
// Holm is the standard step-down form: reject H_(i) while p_(i) <= 0.05/(E-i+1), for i = 1..E.
export const ALPHA = 0.05;
// HoQ-R-TQ-BOUNDARY: strict. FINDING iff p < 0.05; p == 0.05 does NOT fire. An exact rational p is {num, den} BigInt.
export function belowAlpha(p) { return typeof p === 'object' ? p.num * 20n < p.den : p < ALPHA; } // M-A8-158 anchor
export const PLACEHOLDERS = Object.freeze(['TQ-REF (pending T-K)', 'HoQ-LAMBDA-MAX (pending T-K)']);

const lnFact = (() => { const t = [0]; return (n) => { for (let i = t.length; i <= n; i++) t[i] = t[i - 1] + Math.log(i); return t[n]; }; })();
const lnChoose = (n, k) => lnFact(n) - lnFact(k) - lnFact(n - k);

// Exact upper tail P(X >= k), X ~ Binom(n, p), summed term by term in log space.
export function binomUpper(n, p, k) {
  if (k <= 0) return 1; if (k > n) return 0; if (p <= 0) return 0; if (p >= 1) return 1;
  let s = 0; const lp = Math.log(p), lq = Math.log1p(-p);
  for (let i = k; i <= n; i++) s += Math.exp(lnChoose(n, i) + i * lp + (n - i) * lq);
  return Math.min(1, s);
}
// Exact upper tail P(X >= k), X ~ Poisson(mu): 1 - sum_{i<k} e^-mu mu^i / i!.
export function poissonUpper(mu, k) {
  if (k <= 0) return 1; if (mu <= 0) return 0;
  let term = Math.exp(-mu), cdf = term;
  for (let i = 1; i < k; i++) { term *= mu / i; cdf += term; }
  return Math.max(0, 1 - cdf);
}
// Exact rational upper tail of Binom(K, a/(a+b)) at k, for non-negative integer exposures a = H_run, b = H_ref
// (one common integer unit). p = sum_{i=k..K} C(K,i) a^i b^(K-i) / (a+b)^K.
export function binomUpperExact(K, k, a, b) {
  K = BigInt(K); k = BigInt(k); a = BigInt(a); b = BigInt(b);
  const den = (a + b) ** K;
  if (k <= 0n) return { num: den, den }; if (k > K) return { num: 0n, den };
  let c = 1n; let num = 0n; // c = C(K, i), built up from i = 0
  for (let i = 0n; i <= K; i++) { if (i > 0n) c = (c * (K - i + 1n)) / i; if (i >= k) num += c * a ** i * b ** (K - i); }
  return { num, den };
}
export const ratToFloat = (r) => (r.den === 0n ? NaN : Number((r.num * 10n ** 18n) / r.den) / 1e18);
const isInt = (x) => Number.isSafeInteger(x);

export function holm(ps, alpha = ALPHA) {
  const idx = ps.map((p, i) => [p, i]).sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  const rej = new Array(ps.length).fill(false); const m = ps.length;
  for (let r = 0; r < m; r++) { if (idx[r][0] <= alpha / (m - r)) rej[idx[r][1]] = true; else break; }
  return rej;
}

const num = (x, name) => { if (PLACEHOLDERS.includes(x)) throw new Error(`T-L: ${x} is unpinned`); if (typeof x !== 'number' || !Number.isFinite(x) || x < 0) throw new Error(`bad ${name}`); return x; };

// input: { k_ref, H_ref, lambda_max, runs: [{ entry, k, H }] } for ONE counted run (one row per entry).
// output: { primary: {p, finding}, ceiling: {p, finding}, entries: [{entry, p, holm_reject}], hold: { all: bool, entries: [..] },
//           void: false, cutoff_change: false }
export function tqTrigger(input) {
  const k_ref = num(input.k_ref, 'k_ref'), H_ref = num(input.H_ref, 'H_ref'), lam = num(input.lambda_max, 'lambda_max');
  if (!Number.isInteger(k_ref)) throw new Error('bad k_ref');
  const rows = input.runs; if (!Array.isArray(rows) || rows.length === 0) throw new Error('no entries');
  let k_run = 0, H_run = 0;
  for (const r of rows) { if (!Number.isInteger(num(r.k, 'k'))) throw new Error('bad k'); k_run += r.k; H_run += num(r.H, 'H'); }
  if (H_run <= 0) throw new Error('H_run must be > 0');
  const cond = (k, H) => binomUpper(k_ref + k, H / (H_ref + H), k); // M-A8-139 anchor: exact conditional binomial
  // When every exposure is a safe integer in one common unit, the decision uses exact rationals (Quant §6.7);
  // otherwise floats (real-valued H, where a tie at 0.05 has measure zero).
  const exact = isInt(H_ref) && rows.every((r) => isInt(r.H));
  const pPrimaryR = exact ? binomUpperExact(k_ref + k_run, k_run, H_run, H_ref) : null;
  const pPrimary = exact ? ratToFloat(pPrimaryR) : cond(k_run, H_run);
  const pCeil = poissonUpper(lam * H_run, k_run); // M-A8-149 anchor: H_run, never H_ref
  const ps = rows.map((r) => (r.H > 0 ? cond(r.k, r.H) : 1));
  const rej = holm(ps); // M-A8-148 anchor
  const primary = { p: pPrimary, exact, finding: belowAlpha(exact ? pPrimaryR : pPrimary) }, ceiling = { p: pCeil, finding: belowAlpha(pCeil) };
  const all = primary.finding || ceiling.finding;
  return Object.freeze({ primary, ceiling, entries: rows.map((r, i) => ({ entry: r.entry, p: ps[i], holm_reject: rej[i] })),
    hold: { all, entries: all ? rows.map((r) => r.entry) : rows.filter((_, i) => rej[i]).map((r) => r.entry) },
    void: false, cutoff_change: false }); // M-A8-140 anchor
}

// Exposure from MACed hb lines (e5 J4): part-hours of generation = sum over parts of wall time with a live helper.
// hb lines: [{ part, t_mono_ns: bigint, boot_id, helper_live: bool }] in log order, MAC already verified by the caller.
// E-R18-3 (1) (CoS 23:15 CET; CONTROL-RESULT-16 F-R16-1): pauses = recorded VM pause intervals [[start_ns, end_ns]] (bigint,
// same boot's monotonic clock; R17 O-R17-3: an optional 4th element = the session, matched against hb.session); each interval's overlap with an hb-to-hb delta is subtracted, so H is running time. No
// pauses = the old sum.
export function exposureFromHb(hbs, pauses = []) {
  const last = new Map(); let ns = 0n;
  for (const h of hbs) {
    const prev = last.get(h.part);
    if (prev && prev.helper_live && h.helper_live && h.t_mono_ns > prev.t_mono_ns && h.boot_id === prev.boot_id) {
      let d = h.t_mono_ns - prev.t_mono_ns;
      for (const [a, b, , ps] of pauses) { if (ps != null && h.session != null && ps !== h.session) continue; const lo = a > prev.t_mono_ns ? a : prev.t_mono_ns, hi = b < h.t_mono_ns ? b : h.t_mono_ns; if (hi > lo) d -= hi - lo; }
      ns += d > 0n ? d : 0n;
    }
    last.set(h.part, h);
  }
  return Number(ns) / 3.6e12;
}
