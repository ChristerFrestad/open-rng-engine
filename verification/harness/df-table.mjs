// Rule 8 df table. Decision rule v1 (FROZEN 5d09c75a), rule 8: "The df of 72 entries are marked
// `unspecified` or `proposed` in the list. The harness fixes each df with its test code, before any data;
// df does not change K or the threshold." HoQ ruling (CTO relay, 2026-11-18 23:30 CET): the rule 8 set is
// ALL df-null entries of verification/k-tests-v1.1.json (f75299de); the count comes from that file.
// No data is collected here. Entries not yet designed stay OPEN; they are never filled with a placeholder.
import { createHash } from 'node:crypto';

export const K_TESTS_SHA256 = 'f75299de7fa063b96e2a031ec7072ed4fe34f219a4bc04e3534125b973097c4c';
export const N_OUTCOMES = 1000000000n; // rule 8: 10^9 public-call outcomes per usage

// Adjacency (HoQ ruling): the ordered pair (π[i], π[i+1]) of one shuffle of 52 takes one of
// 52 × 51 = 2652 values (two distinct items), each with probability 1/2652 under a uniform shuffle.
// One observation per shuffle at the pre-registered position i, so the 10^9 pairs are independent:
// a single multinomial goodness-of-fit over 2652 cells, df = 2652 − 1 = 2651, expected count 10^9/2652.
export const ADJACENCY_CELLS = 52 * 51;
export const ADJACENCY_DF = ADJACENCY_CELLS - 1;

// Proposed 1000/999 entries (HoQ ruling, conditions (a)-(d)): exactly 1000 contiguous bins over [0, r),
// exact BigInt cell probabilities width/r, every expected count ≥ 5 at n = 10^9, df = bins − 1.
export const BINS = 1000;
export const BINNED_DF = BINS - 1;

export function factorial(n) {
  let f = 1n;
  for (let i = 2n; i <= BigInt(n); i++) f *= i;
  return f;
}
export const LEHMER_52_SUPPORT = factorial(52); // 52!, divisible by 1000

// Wave 1 (26 entries; CoS 21:55 ACCEPTED on J3 8c77f42, wave1-results-j.json, statistic d4021fb7 = the prefix of
// verification/statistic/wave1-statistic.mjs before the appended R-DT-SCREEN section). df = (cells of the §6.1 exact
// lumping lumpExact(lawExact(e), M)) − 1 at the evidence M of df-design-v2 §1–§3/§6.2: coupon M = ⌈10^9/d⌉,
// duplicates M = ⌈10^9/(b·u)⌉ blocks, adjacency M = 10^9 shuffles. Computed once, before any data, by
// rng-work/a25-8-build-notes/wave1-df/wave1-df.mjs (output wave1-df.out); the statistic code is not changed.
export const WAVE1_DF = Object.freeze({
  'randomInt/coupon-collector/min-0-max-2': Object.freeze({ df: 26, M: 500000000 }),
  'randomInt/coupon-collector/min-1-max-7': Object.freeze({ df: 91, M: 166666667 }),
  'randomInt/coupon-collector/min-1-max-38': Object.freeze({ df: 516, M: 27027028 }),
  'randomInt/coupon-collector/min-1-max-53': Object.freeze({ df: 696, M: 19230770 }),
  'randomInt/coupon-collector/min-0-max-100': Object.freeze({ df: 1218, M: 10000000 }),
  'randomInt/coupon-collector/min-0-max-2147483649': Object.freeze({ df: 43, M: 333333334 }),
  'randomInt/coupon-collector/min-0-max-4294967296': Object.freeze({ df: 833, M: 15625000 }),
  'randomInt/coupon-collector/min-0-max-38': Object.freeze({ df: 528, M: 26315790 }),
  'randomInt/coupon-collector/min-0-max-54': Object.freeze({ df: 719, M: 18518519 }),
  'randomInt/coupon-collector/min-0-max-4294967297': Object.freeze({ df: 5299, M: 1560063 }),
  'randomInt/coupon-collector/min-0-max-281474976710656': Object.freeze({ df: 833, M: 15625000 }),
  'shuffle/coupon-collector/lehmer-52': Object.freeze({ df: 696, M: 19230770 }),
  'randomInt/duplicates/min-0-max-2': Object.freeze({ df: 18, M: 12208 }),
  'randomInt/duplicates/min-1-max-7': Object.freeze({ df: 15, M: 30518 }),
  'randomInt/duplicates/min-1-max-38': Object.freeze({ df: 14, M: 61036 }),
  'randomInt/duplicates/min-1-max-53': Object.freeze({ df: 14, M: 30518 }),
  'randomInt/duplicates/min-0-max-100': Object.freeze({ df: 21, M: 81381 }),
  'randomInt/duplicates/min-0-max-2147483649': Object.freeze({ df: 15, M: 18781 }),
  'randomInt/duplicates/min-0-max-4294967296': Object.freeze({ df: 22, M: 244141 }),
  'randomInt/duplicates/min-0-max-38': Object.freeze({ df: 13, M: 61036 }),
  'randomInt/duplicates/min-0-max-54': Object.freeze({ df: 13, M: 29593 }),
  'randomInt/duplicates/min-0-max-4294967297': Object.freeze({ df: 16, M: 122071 }),
  'randomInt/duplicates/min-0-max-281474976710656': Object.freeze({ df: 22, M: 244141 }),
  'shuffle/duplicates/lehmer-52': Object.freeze({ df: 22, M: 244141 }),
  'shuffle/adjacency-mod4/n-52': Object.freeze({ df: 31, M: 1000000000 }),
  'shuffle/adjacency-div4/n-52': Object.freeze({ df: 16, M: 1000000000 }),
});

// Wave 2 (26 entries: runs x 13, serial correlation x 13; CoS 01:09). df = (cells of lumpExact(lawExact(e), M)) − 1 at
// the evidence M = EVIDENCE_M = 5·10^8 of verification/statistic/wave2-statistic.mjs (df-design-v3-wave2, accepted
// 22:32 with fixes). The values are the "df at evidence M=5e8" column of the controller's A6 calibration record
// rng-work/a25-8-build-notes/WAVE2-CAL-RUN.md (sha256 3cd57783…, 26/26 PASS, results c7779a56…, worktree e1d802e).
// Rows #2..#11 (randomInt/runs min-1-max-38 .. shuffle/runs/lehmer-52) were recalibrated for L-R5-1 at their minimal
// M_cal (lumped layout = the one at M = 5e8) and verified by rng-work/a25-8-build-notes/WAVE2-LR51-VERIFY.md (sha256
// 4d4de2c1…, 10/10 PASS, results WAVE2-LR51-RESULTS.json sha256 77d773e8…, code 13e4075; DECISIONS 12:37): df
// 9,9,10,10,10,9,9,10,10,10, unchanged, so no value and no DF_TABLE_SHA256 change. Results archived in
// /workspace/rng-backup/calibration-run-w2-lr51 and rng-work/a25-8-build-notes/WAVE2-LR51-RESULTS.json.
export const WAVE2_DF = Object.freeze({
  'randomInt/runs/min-0-max-2': Object.freeze({ df: 1, M: 500000000 }),
  'randomInt/runs/min-1-max-7': Object.freeze({ df: 5, M: 500000000 }),
  'randomInt/runs/min-1-max-38': Object.freeze({ df: 9, M: 500000000 }),
  'randomInt/runs/min-1-max-53': Object.freeze({ df: 9, M: 500000000 }),
  'randomInt/runs/min-0-max-100': Object.freeze({ df: 10, M: 500000000 }),
  'randomInt/runs/min-0-max-2147483649': Object.freeze({ df: 10, M: 500000000 }),
  'randomInt/runs/min-0-max-4294967296': Object.freeze({ df: 10, M: 500000000 }),
  'randomInt/runs/min-0-max-38': Object.freeze({ df: 9, M: 500000000 }),
  'randomInt/runs/min-0-max-54': Object.freeze({ df: 9, M: 500000000 }),
  'randomInt/runs/min-0-max-4294967297': Object.freeze({ df: 10, M: 500000000 }),
  'randomInt/runs/min-0-max-281474976710656': Object.freeze({ df: 10, M: 500000000 }),
  'shuffle/runs/lehmer-52': Object.freeze({ df: 10, M: 500000000 }),
  'weightedPick/runs/weights-1-3-6': Object.freeze({ df: 2, M: 500000000 }),
  'randomInt/serial-correlation/min-0-max-2': Object.freeze({ df: 3, M: 500000000 }),
  'randomInt/serial-correlation/min-1-max-7': Object.freeze({ df: 35, M: 500000000 }),
  'randomInt/serial-correlation/min-1-max-38': Object.freeze({ df: 1368, M: 500000000 }),
  'randomInt/serial-correlation/min-1-max-53': Object.freeze({ df: 2703, M: 500000000 }),
  'randomInt/serial-correlation/min-0-max-100': Object.freeze({ df: 9999, M: 500000000 }),
  'randomInt/serial-correlation/min-0-max-2147483649': Object.freeze({ df: 8, M: 500000000 }),
  'randomInt/serial-correlation/min-0-max-4294967296': Object.freeze({ df: 4095, M: 500000000 }),
  'randomInt/serial-correlation/min-0-max-38': Object.freeze({ df: 1443, M: 500000000 }),
  'randomInt/serial-correlation/min-0-max-54': Object.freeze({ df: 2915, M: 500000000 }),
  'randomInt/serial-correlation/min-0-max-4294967297': Object.freeze({ df: 410880, M: 500000000 }),
  'randomInt/serial-correlation/min-0-max-281474976710656': Object.freeze({ df: 4095, M: 500000000 }),
  'shuffle/serial-correlation/lehmer-52': Object.freeze({ df: 2703, M: 500000000 }),
  'weightedPick/serial-correlation/weights-1-3-6': Object.freeze({ df: 8, M: 500000000 }),
});

// Wave 3 (12 entries: overlaps x 12; CoS accepted the wave-3 design, df-design-v3-wave3). df = k − k1 = d^t − d^(t−1) of
// layout(e) in verification/statistic/wave3-statistic.mjs (sha256 a27690a7…, unchanged since the calibrated 61d02ab). It
// depends on the entry only, never on n (L-R5-1 lesson); the evidence count is n = EVIDENCE_N = 10^9 outcomes (R-DF-1 (a)).
// Source: the controller's R12 calibration of these 12 entries, rng-work/a25-8-build-notes/WAVE3-R12-RESULTS.json (sha256
// 1dc1cbb0…, 12/12 PASS, 12278 core-s = 3.41 core-h of cap 10, run-dir /workspace/rng-backup/calibration-run-w3-r12, release
// WAVE3-CAL-RELEASE.txt 536ec4f4… at 61d02ab), accepted by CONTROL-RESULT-12 (3ef65a3d…), re-verified in CONTROL-RESULT-13
// (33f64156…, PASS-WITH-FINDINGS), and filled by DECISIONS 16:27. M_cal is the calibration count (informational).
export const WAVE3_DF = Object.freeze({
  'randomInt/overlaps/min-0-max-2': Object.freeze({ df: 32768, M: 1000000000, M_cal: 10000000 }),
  'randomInt/overlaps/min-1-max-7': Object.freeze({ df: 39366, M: 1000000000, M_cal: 10000000 }),
  'randomInt/overlaps/min-1-max-38': Object.freeze({ df: 49284, M: 1000000000, M_cal: 10000000 }),
  'randomInt/overlaps/min-1-max-53': Object.freeze({ df: 26364, M: 1000000000, M_cal: 10000000 }),
  'randomInt/overlaps/min-0-max-100': Object.freeze({ df: 62500, M: 1000000000, M_cal: 10000000 }),
  'randomInt/overlaps/min-0-max-2147483649': Object.freeze({ df: 39366, M: 1000000000, M_cal: 10000000 }),
  'randomInt/overlaps/min-0-max-4294967296': Object.freeze({ df: 65280, M: 1000000000, M_cal: 10000000 }),
  'randomInt/overlaps/min-0-max-38': Object.freeze({ df: 6498, M: 1000000000, M_cal: 10000000 }),
  'randomInt/overlaps/min-0-max-54': Object.freeze({ df: 39366, M: 1000000000, M_cal: 10000000 }),
  'randomInt/overlaps/min-0-max-4294967297': Object.freeze({ df: 410240, M: 1000000000, M_cal: 41088100 }),
  'randomInt/overlaps/min-0-max-281474976710656': Object.freeze({ df: 65280, M: 1000000000, M_cal: 10000000 }),
  'shuffle/overlaps/lehmer-52': Object.freeze({ df: 2162, M: 1000000000, M_cal: 10000000 }),
});

// Wave 4 (3 entries: weightedPick coupon-collector, duplicates, overlaps; CoS accepted df-design-v3-wave4). df = (cells of the
// pinned layout lumpExact(lawExact(e), M_cal)) − 1 = S.df(e) in verification/statistic/wave4-statistic.mjs (sha256 6882de0d…,
// unchanged since the calibrated 61d02ab); the layout is fixed at M_cal and reused at the evidence M (layoutAt refuses M < M_cal),
// so df(calibration) = df(evidence) by construction. M is the evidence block count (N_PICKS = 10^9 picks).
// Source: rng-work/a25-8-build-notes/WAVE4-R12-RESULTS.json (sha256 f3002d22…, 3/3 PASS, 18631 core-s = 5.18 core-h of cap 10,
// run-dir /workspace/rng-backup/calibration-run-w4-r12, release WAVE4-CAL-RELEASE.txt 714148ed… at 61d02ab), CONTROL-RESULT-12 /
// CONTROL-RESULT-13 as for wave 3, DECISIONS 16:27.
export const WAVE4_DF = Object.freeze({
  'weightedPick/coupon-collector/weights-1-3-6': Object.freeze({ df: 114, M: 333333334, M_cal: 10000000 }),
  'weightedPick/duplicates/weights-1-3-6': Object.freeze({ df: 24, M: 2777778, M_cal: 1000000 }),
  'weightedPick/overlaps/weights-1-3-6': Object.freeze({ df: 728, M: 166666667, M_cal: 10000000 }),
});

// The df table. Keys must be df-null ids of k-tests-v1.1; values are integers.
export const DF_TABLE = Object.freeze({
  'shuffle/adjacency/n-52-i-0': ADJACENCY_DF,
  'shuffle/adjacency/n-52-i-1': ADJACENCY_DF,
  'shuffle/adjacency/n-52-i-25': ADJACENCY_DF,
  'shuffle/adjacency/n-52-i-50': ADJACENCY_DF,
  'randomInt/chi2/min-0-max-2147483649': BINNED_DF,
  'randomInt/chi2/min-0-max-4294967296': BINNED_DF,
  'randomInt/chi2/min-0-max-4294967297': BINNED_DF,
  'randomInt/chi2/min-0-max-281474976710656': BINNED_DF,
  'shuffle/chi2/lehmer-52': BINNED_DF,
  ...Object.fromEntries(Object.entries(WAVE1_DF).map(([id, v]) => [id, v.df])),
  ...Object.fromEntries(Object.entries(WAVE2_DF).map(([id, v]) => [id, v.df])),
  ...Object.fromEntries(Object.entries(WAVE3_DF).map(([id, v]) => [id, v.df])),
  ...Object.fromEntries(Object.entries(WAVE4_DF).map(([id, v]) => [id, v.df])),
});

// Binned entries: r = the size of the outcome support (randomInt span, or 52! Lehmer ranks).
export const BINNED_SUPPORT = Object.freeze({
  'randomInt/chi2/min-0-max-2147483649': 2147483649n,
  'randomInt/chi2/min-0-max-4294967296': 4294967296n,
  'randomInt/chi2/min-0-max-4294967297': 4294967297n,
  'randomInt/chi2/min-0-max-281474976710656': 281474976710656n,
  'shuffle/chi2/lehmer-52': LEHMER_52_SUPPORT,
});

// Canonical JSON of DF_TABLE (sorted keys) and its digest literal.
export function dfTableCanonical(table = DF_TABLE) {
  return JSON.stringify(Object.keys(table).sort().map((k) => [k, table[k]]));
}
export const DF_TABLE_SHA256 = '6ffdca98076d7f045346db36f646862c11ef80eab8dd8712ad931cfe71a0d4fe';
export function sha256(s) {
  return createHash('sha256').update(s).digest('hex');
}

// Bin k covers [edge(k), edge(k+1)) with edge(k) = floor(k·r / 1000) (condition (a): contiguous, exactly 1000).
export function binEdge(k, r) {
  return (BigInt(k) * r) / BigInt(BINS);
}
export function binWidth(k, r) {
  return binEdge(k + 1, r) - binEdge(k, r);
}
// Exact probability of bin k as a BigInt fraction [width, r] (condition (b); never 1/1000 unless r | 1000·width).
export function binProbability(k, r) {
  return [binWidth(k, r), r];
}
// Bin of a value v in [0, r): the largest k with edge(k) ≤ v, i.e. ceil(1000(v+1)/r) − 1.
export function binOf(v, r) {
  if (typeof v !== 'bigint') throw new TypeError('binOf: value must be a BigInt');
  const x = v;
  if (x < 0n || x >= r) throw new RangeError('binOf: value outside [0, r)');
  return Number((BigInt(BINS) * (x + 1n) - 1n) / r);
}
// Condition (c): n·width/r ≥ 5 for every bin, checked exactly as n·width ≥ 5·r.
export function minExpectedOk(r, n = N_OUTCOMES) {
  for (let k = 0; k < BINS; k++) if (n * binWidth(k, r) < 5n * r) return false;
  return true;
}

// Lehmer rank of a permutation of 0..m-1 in BigInt: Σ c_i · (m−1−i)!, c_i = #{j > i : π[j] < π[i]}.
// Identity → 0 (bin 0); reversed → m! − 1 (bin 999 for m = 52).
export function lehmerRank(perm) {
  const m = perm.length;
  let rank = 0n;
  let f = factorial(m - 1);
  for (let i = 0; i < m; i++) {
    let c = 0n;
    for (let j = i + 1; j < m; j++) if (perm[j] < perm[i]) c += 1n;
    rank += c * f;
    if (i < m - 1) f /= BigInt(m - 1 - i);
  }
  return rank;
}

// Integrity (PH0 gate): the table, its digest, and the derivations. Returns findings; [] is green.
export function checkDfTable(kTests, { kTestsSha256, table = DF_TABLE } = {}) {
  const f = [];
  if (kTestsSha256 !== undefined && kTestsSha256 !== K_TESTS_SHA256) f.push(`k-tests sha256 ${kTestsSha256} != ${K_TESTS_SHA256}`);
  const canon = dfTableCanonical(table);
  if (sha256(canon) !== DF_TABLE_SHA256) f.push(`rule 8: df table digest ${sha256(canon)} != pinned ${DF_TABLE_SHA256}`);
  const byId = new Map(kTests.map((t) => [t.id, t]));
  for (const [id, df] of Object.entries(table)) {
    const t = byId.get(id);
    if (!t) { f.push(`rule 8: df table id ${id} is not in the K list`); continue; }
    if (t.df !== null) f.push(`rule 8: df table id ${id} already has df ${t.df} in the K list`);
    if (!Number.isSafeInteger(df) || df < 1) f.push(`rule 8: df for ${id} is not a positive integer`);
  }
  for (const id of Object.keys(table).filter((k) => k.startsWith('shuffle/adjacency/'))) {
    const t = byId.get(id);
    if (t && t.cells !== ADJACENCY_CELLS) f.push(`rule 8: ${id} cells ${t.cells} != 52×51`);
    if (table[id] !== ADJACENCY_CELLS - 1) f.push(`rule 8: ${id} df ${table[id]} != 2652 − 1`);
  }
  for (const [id, r] of Object.entries(BINNED_SUPPORT)) {
    const t = byId.get(id);
    if (t && t.proposed_cells !== BINS) f.push(`rule 8: ${id} proposed_cells ${t && t.proposed_cells} != ${BINS}`);
    if (t && t.proposed_df !== table[id]) f.push(`rule 8: ${id} df ${table[id]} != proposed_df ${t && t.proposed_df}`);
    if (table[id] !== BINS - 1) f.push(`rule 8: ${id} df ${table[id]} != bins − 1`);
    if (t && t.parameters && t.parameters.r !== undefined && BigInt(t.parameters.r) !== r) f.push(`rule 8: ${id} support ${r} != K-list r ${t.parameters.r}`);
    if (binEdge(0, r) !== 0n || binEdge(BINS, r) !== r) f.push(`rule 8: ${id} bins do not cover [0, r)`);
    let total = 0n;
    for (let k = 0; k < BINS; k++) { const w = binWidth(k, r); if (w <= 0n) f.push(`rule 8: ${id} bin ${k} empty`); total += w; }
    if (total !== r) f.push(`rule 8: ${id} bin widths sum ${total} != r`);
    if (!minExpectedOk(r)) f.push(`rule 8: ${id} has a bin with expected count < 5 at n = 10^9`);
  }
  return f;
}

// Harness readiness (evidence-run entry only, NOT the PH0 gate): every df-null entry of the K list must have
// a df after the table is applied. The open list is computed from k-tests, never hard-coded.
export function dfReadiness(kTests) {
  const nullIds = kTests.filter((t) => t.df === null).map((t) => t.id);
  const open = nullIds.filter((id) => !Number.isSafeInteger(DF_TABLE[id]));
  return { ready: open.length === 0, dfNull: nullIds.length, fixed: nullIds.length - open.length, open };
}
