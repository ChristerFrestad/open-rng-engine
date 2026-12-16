# Rule 8 df design note v3: WAVE 4 (DESIGN ONLY, NOT CODE): weightedPick coupon, duplicates, overlaps (3 entries)

Status: PROPOSAL for the independent Quant check, then CPO and HoQ. Nothing here closes an entry. No statistic code,
no df-table entry, no calibration. K (K' = 157), the threshold and n are unchanged. Written 2026-12-02 CET by CoS dev
on the CoS order of 02:28. These are the last 3 of the 15 open df-null entries (12 are wave 3, df-design-v3-wave3).

Basis: decision rule v1 (FROZEN 5d09c75a) rule 8; verification/k-tests-v1.1.json (f75299de), the entries
`weightedPick/coupon-collector/weights-1-3-6`, `weightedPick/duplicates/weights-1-3-6` and
`weightedPick/overlaps/weights-1-3-6` (weights 1, 3, 6; T = 10; p = 1/10, 3/10, 6/10; one outcome = one pick index 0/1/2). HoQ addendum 1 §A6 (38d7e0ed):
wave 4 is EBC only (exact probabilities, a brute-force fixture, independent Quant recomputation, every expected count
>= 5, df = cells - 1) and "exact by construction" needs (ii) calibration; df-design-v2 §5 flag W-1 (weightedPick coupon
held for wave 4); df-design-v1 §3.3-3.5 (weightedPick OPEN in all three).

Tables: `rng-work/a25-8-build-notes/wave4/wave4-tables.py` (outside the repo, G-45; Fractions; reuses power.py
4689c26d); output wave4-tables.out copied below. The cell layouts are re-derived in BigInt by test/wave4-design.test.mjs.

## 0. Common to the three entries
- Exact laws, integers over powers of 10 (all probabilities are products of 1/10, 3/10, 6/10).
- R-DF-1 (a): the number of observations M is fixed before data with M x (minimum outcomes per observation) >= 10^9;
  consumption (random for coupon and duplicates) is recorded (EG-1).
- Pearson chi2 over the pinned cells; df = cells - 1; p = upper tail; alpha = 0.01/157.
- **Layout rule (the L-R5-1 lesson): the cell layout is PINNED at M_LAYOUT = M_cal.** Cells are lumped contiguously
  from the upper tail (both laws decrease in the tail) until every expected count is >= 5 at M_cal, once, from the exact
  law, before any data; the same layout is used at the evidence M (it is NOT re-lumped at M). So layout(calibration) =
  layout(evidence) by construction, and every expected count at the evidence M is >= 5 M/M_cal (182 and 456 below).
  HoQ §A6 asks for every expected count >= 5 and df = cells - 1, both met; it does not ask for the finest lumping.
  Option A, the wave-1/2 practice (lump at the evidence M, calibrate at M_min = the smallest M with that layout), is
  stated for comparison: it costs 54 + 73 core-h (§4), so it is not proposed (Q-W4-1).
- Calibration (A6 (ii), after HoQ): pinned labkit AES-256-CTR reference stream mapped by the weightedPick reference
  mapping (as wave 2), streams 213..215 (wave 1: 1..26, wave 2: 101..126, wave 3: 201..212), R = 1000 at M_cal, KS
  (Stephens) p >= 0.001, flags at 0.01 within [2, 22]; the release discipline of wave 2 (commit, digests, cap / reps /
  entries lines, nice 19).

## 1. Sources (EBC: exact by construction; the source corroborates the law, it is not the null's only basis)
| Id | Source (sha256 of the copy read) | Where | What it states |
|---|---|---|---|
| FGT92 | P. Flajolet, D. Gardy, L. Thimonier, "Birthday paradox, coupon collectors, caching algorithms and self-organizing search", Discrete Applied Mathematics 39 (1992) 207-229, author copy algo.inria.fr/flajolet/Publications/FlGaTh92.pdf (c1662251; copy in build-notes/wave4/src) | §3 eq. (6) p. 214; Cor. 3.3 eq. (12) p. 215; §4 Thm 4.1 eq. (13b) p. 216, Cor. 4.2 | General NONuniform p_i. Birthday: Pr{Y_n < j} = Pr{B_j > n} (6); first repeat (k = 2, j = 1): E(B) = sum_r r! S_r with S_r the elementary symmetric functions of the p_j (12), example m = 3: 1 + 1!(a+b+c) + 2!(ab+bc+ca) + 3!abc. Coupon, full collection: E(C_m) = int_0^inf (1 - prod_i (1 - e^{-p_i t})) dt (13b). |
The exact distributions used below are the elementary events behind these expectations (sum_n P(B > n) with
P(B > n) = n! S_n; P(C <= k) by inclusion-exclusion); FGT92 states the expectations, the fixtures check the laws.

## 2. Coupon collector, weightedPick (EBC)
**Statistic.** Read picks; a segment ends when all three indices 0, 1, 2 have been seen; T = its length (T >= 3); the
next segment starts at the next pick, so the T's are i.i.d. M = ceil(10^9/3) = 333,333,334 segments.
**Exact law.** P(T <= k) = sum_{S subset {0,1,2}} (-1)^|S| (1 - p_S)^k = 10^-k sum_S (-1)^|S| (10 - w_S)^k (w = 1, 3, 6);
P(T = k) = P(T <= k) - P(T <= k-1). E[T] = sum_{S != {}} (-1)^(|S|+1) / p_S = 10 + 10/3 + 10/6 - 10/4 - 10/7 - 10/9 + 1
= 10.9603 (FGT92 (13b) evaluated; a fixture). The tail decays as 0.9^k (index 0 missing).
**Fixture.** All 3^L weighted sequences, L <= 10: first-complete-time frequencies (exact weights) equal the law.

## 3. Duplicates, weightedPick (EBC): first duplicate urn (birthday form)
**Statistic.** An urn is u = 6 consecutive picks (m = 3^6 = 729 urns; urn probability q = prod of its six p's, 28
probability classes). Read urns; a segment ends at the first urn equal to an earlier urn of the same segment; T = the
number of urns read (2 <= T <= 730); the next segment starts at the next urn (i.i.d.). M = ceil(10^9/(2u)) =
83,333,334 segments (minimum 2 urns = 12 picks each).
**Exact law.** P(T > k) = P(the first k urns are distinct) = k! e_k(q), e_k the k-th elementary symmetric polynomial
of the 729 urn probabilities (FGT92 (6), (12)); e_k from prod_classes (1 + q_c x)^(mult_c), integers over 10^(6k).
E[T] = sum_k k! e_k = 14.318 urns = 85.909 picks.
**Fixture.** u = 1 (m = 3: all 3^4 sequences) and u = 2 (m = 9: an exact DP over the 2^9 seen-sets) equal the law;
FGT92's m = 3 example equals sum_k k! e_k.
**K-intent flag D-W (CPO).** Wave 1 equal-p duplicates counts collisions in blocks of b balls (exact for equal urns,
the m^(b falling) S(b, b-c) law). [CORRECTED 03:20, Quant D-W: the block law for unequal urns DOES have an exact
form, P(D = j) = b! [x^b y^j] prod_U (1 + y(e^{q_U x} - 1)); the earlier "no tractable exact form" was wrong.] The
first-duplicate time is the same "duplicates" property in the birthday form. Ruled by CoS 03:20: block collisions (§10).

## 4. Layouts, M_cal, consumption and cost (wave4-tables.out)
| Entry | cells (pinned at M_cal) | cells | df | M_cal | min E at M_cal | M (evidence) | min E at M | Option A: cells at M | Option A: M_min | mean outcomes/obs | consumption at M | core-h at M_cal | core-h at M_min |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| coupon-collector | 3..116, >=117 | 115 | 114 | 10000000 | 5.47 | 333333334 | 182.29 | 149 | 328727547 | 10.9603 | 3.653e+09 | 1.64 | 53.8 |
| duplicates (u = 6) | 2..54, >=55 | 54 | 53 | 1000000 | 5.47 | 83333334 | 456.21 | 64 | 57150117 | 85.9091 | 7.159e+09 | 1.28 | 73.3 |
| overlaps (t = 6) | 729 tuple cells, none lumped | 729 | 728 | 10000000 | 10.00 | 166666667 | 166.67 | 729 | (n/a: no lumping) | 6 | 1.000000002e+09 | 0.90 | 0.90 |

Cost: R = 1000 x M_cal x mean outcomes x 4.3e-8 core-s per pick (WAVE2-CAL-RUN weightedPick rows) x 1.25. **Total
about 3.8 core-h** (wall about 30 min at 8 idle workers), inside the default 10 core-h cap. M_cal x mean outcomes is
1.1e8, 8.6e7 and 6e7 picks per replicate (HoQ minimum 10^6).

## 5. Overlaps, weightedPick (EBC fallback; flag to CPO)
**Statistic.** Non-overlapping 6-tuples of picks (X_6i..X_6i+5), i = 0..M-1, M = ceil(10^9/6) = 166,666,667; 3^6 = 729
cells of exact probability prod p (min 10^-6, all-zeros); Pearson chi2, df 728; no lumping (min expected 166.67 at M,
10.00 at M_cal = 10^7 tuples), so no part of the layout depends on M. t = 6 is the largest t with min expected >= 100
at M (t = 7 gives 14.29; t = 5 gives 243 cells). **Not overlapping:** the wave-3 AC result (Good / LS07 Prop. 3) is for
equiprobable letters; no source read here covers unequal p. Under the CPO standing condition this is a variant that
changes what "overlaps" tests: named limitation L-W4-1, power below.

## 6. Power (CPO point 3) [A2]: noncentrality M sum (q - p)^2 / p over the pinned cells, lambda80 at alpha 0.01/157
Tilt alternative: p0 -> 0.1 (1 + delta), p1, p2 scaled to keep the sum 1. Sticky (overlaps only): P(i -> i) = p_i +
eps (1 - p_i), P(i -> j) = (1 - eps) p_j (stationary law p, as wave-2 W serial).
| Entry | df | lambda80 | MDD80 delta (tilt) | MDD80 eps (sticky) |
|---|---|---|---|---|
| coupon-collector | 114 | 87.62 | 5.033e-04 | not computed (Q-W4-4) |
| duplicates (u = 6) | 53 | 65.16 | 8.814e-04 | not computed (Q-W4-4) |
| overlaps (t = 6) | 728 | 195.42 | 1.326e-03 | 3.424e-04 |
The pinned layout drops the far tail cells of option A (coupon T = 117..149, duplicates T = 55..63) into one tail cell;
the tilt power is set by the bulk, so the change is small, but it is not computed (Q-W4-1).

## 7. CPO four-point test
| Point | Coupon | Duplicates | Overlaps |
|---|---|---|---|
| 1 original not exact or not citable | equal-p form does not apply; this is the exact unequal-p law | (as written: block collisions not exact for unequal urns; WRONG, corrected in §3 and §10) | Good's AC needs equiprobable letters |
| 2 still tests the named property | yes | yes (birthday form; flag D-W) | no: non-overlapping tuples (L-W4-1) |
| 3 power stated | §6 | §6 | §6 |
| 4 limitation named | L-W4-2 | D-W, L-W4-3 | L-W4-1 |

## 8. Open questions and limitations (for Quant, CPO and HoQ; none decided here)
- **Q-W4-1 (layout pinned at M_cal):** accept the layout pinned at M_cal (coarser evidence tail, calibration equal to
  evidence by construction, 3.8 core-h), or option A (lump at the evidence M, calibrate at M_min: 54 + 73 core-h, over
  the 60 core-h maximum cap for one run; would need two runs).
- **Q-W4-2 (u for duplicates):** u = 6 (729 urns). u = 4 / 5 / 8 give 81 / 243 / 6561 urns, mean 28 / 50 / 239 picks
  per segment; u = 8 would cost about 4x in calibration and consumption (1.5e10 picks at M).
- **Q-W4-3 (overlaps AC for unequal p):** a first-difference result for non-uniform or Markov letters (Wegenkittl
  1998/2001, cited by LS07) is NOT read; if a readable source covers unequal p, the overlapping form could replace
  L-W4-1. Otherwise EBC non-overlapping is the only exact option.
- **Q-W4-4 (power):** sticky-alternative power for coupon and duplicates (needs a Markov DP over seen-sets) is not
  computed; Quant may add it.
- **L-W4-1 (overlaps):** non-overlapping 6-tuples; patterns that straddle tuple boundaries are tested only through
  the next tuple; lag > 5 dependence is not tested.
- **L-W4-2 (coupon):** only 3 coupons; the statistic is driven by the rarest index (p = 1/10).
- **L-W4-3 (duplicates):** 729 urns; dependence spanning more than 6 picks enters only through urn equality.
- **Consumption:** coupon and duplicates consume 3.65e9 and 7.16e9 picks at the evidence M (random, recorded), well
  above 10^9; the overlaps entry consumes exactly 1,000,000,002.

## 9. What closes each entry (after this note)
Quant recomputation (laws, layouts at M_cal, the min-E columns, M_min, power) -> CPO (four-point, D-W, L-W4-1) -> HoQ
ruling (Q-W4-1) -> statistic code with the §2/§3 fixtures -> A6 calibration (§0, §4) -> Quant review -> HoQ close ->
df-table entries. This note stops before the Quant check.

## 10. CoS rulings 03:20 (on WAVE4-CHECK-RESULT c517b38d) and the statistic code
verification/statistic/wave4-statistic.mjs, pinned by test/wave4-statistic.test.mjs. No calibration, no df-table entry.
- **Q-W4-1 accepted:** the layout is fixed at M_cal by the wave-1 §6.1 exact lumping (both tails, E >= 5 at M_cal) and
  reused at the evidence M; layoutAt refuses M < M_cal. Coupon 115 cells / df 114 (3..116, >= 117), as §4.
- **Q-W4-2:** u = 6. **Q-W4-3:** overlaps stays the EBC non-overlapping 6-tuple form (729 cells, df 728; L-W4-1 named).
- **D-W: block collisions** (the wave-1 statistic). The CoS rule: first-duplicate only if its ~7.2e9 picks add at most 2% to
  the 90-113 h T-K window at W = 8. Measured (CONTROL-REQUEST-8, w4bench/): the engine weightedPick under the entropy
  backstop preload costs about 47-50 us CPU per pick (2.6 us without the preload), so 6.2e9 extra picks at W = 8 add about
  10 h (9-12% of the window); even counting only the picks beyond coupon's 3.65e9 it is about 6 h (5-7%). Over 2%.
  Statistic: blocks of b urns, an urn = u = 6 consecutive picks (3^6 = 729 urns, q_U = prod w / 10^6); C = b - D, D =
  distinct urns in the block; blocks disjoint, i.i.d. **b = 60** (CoS 04:12, Q-W4-5; the wave-1 CPO-R114 (1) floor
  lambda = C(b,2) sum q_U^2 >= 4 gives b >= 30, sum q^2 = 0.46^6; b = 60 has lambda 16.8 and better power at the same
  picks). M = ceil(10^9 / 360) = 2,777,778 blocks (1,000,000,080 picks, fixed), M_cal = 10^6 blocks: 25 cells (C <= 1,
  2..24, >= 25), df 24, min E 15.76 at M_cal and 43.77 at M.
  Exact law: P(D = j) = b! [x^b y^j] prod_U (1 + y (e^{q_U x} - 1)), as integers over 10^(6b) by the EGF product
  (binomial convolution; coefficients w_U^n). Fixtures: brute force u = 2, b = 5 (all 9^5 sequences), E[D] = sum_U
  (1 - (1 - q_U)^b) exactly, u = 1 against direct enumeration.
- **L-W4-4 (duplicates power, block form):** tilt MDD80 about 1.33e-3 at b = 60 (Quant D-W table; 1.50e-3 at b = 30)
  against 8.81e-4 for first-duplicate at 7.2x the picks. The power loss is the price of the fixed 10^9 picks and wave-1
  consistency.
