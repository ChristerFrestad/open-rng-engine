# Rule 8 df design note v3: WAVE 2 (DESIGN ONLY, NOT CODE): runs x 13, serial correlation x 13

Status: ACCEPTED with fixes (CoS 22:32 on WAVE2-CHECK-RESULT bccb51f1: 27/100 text; exact serial lambda80/MDD80 for
the seven df > 2000 rows; W2-C1 d=641 M_cal 4.2e6 pairs; Q-W2-1 stop at M observations). Originally a proposal for the independent Quant check, then the CPO four-point variant test (df-design-v2 §6.4) and the
HoQ ruling. Nothing here closes an entry. No statistic code, no df-table entry, no calibration. K (K' = 157), the
threshold and n are unchanged. Written 2026-12-01 CET by CoS dev (A25-8 round 3) on the CoS 21:16 ruling.

Basis: decision rule v1 (FROZEN 5d09c75a) rule 8; verification/k-tests-v1.1.json (f75299de); HoQ addendum 1
(38d7e0ed) R-DF-1 option (a), R-DF-3 (runs: R2; serial: chi2 on non-overlapping lag-1 pairs over exact cells), §A6
closure standard v2 (EBC); df-design-v2 §0 (common rules), §5 (wave-2 plan and flag), §6.1 (power method, alpha) and
§6.4 (CPO four-point test). df-design-v1 §3.1 (R1) and §3.2 (S1) are the forms these variants replace.

Tables: computed by `rng-work/a25-8-build-notes/wave2/wave2-tables.py` (outside the repo: G-45 forbids interpreter
scripts in the tree; it reuses df-design-v2's power.py 4689c26d for chi2_crit / lambda80). Its output is copied
verbatim below. Exact laws are Fractions; power labels as in v2 §6.1 ([A2] local noncentral chi2), [A4] (normal
approximation for df > 2000) was replaced by Quant's exact values (CoS 22:32 fix 2).

## 0. Common to every wave-2 entry (as v2 §0)
- Observations fixed before data (R-DF-1 (a)): M = 5x10^8 for both families. Minimum outcomes per observation is 2
  (runs: a length-1 run plus its discarded breaker; serial: a pair), so M x 2 = 10^9 outcomes are always consumed.
  Runs consumption is random (mean E[L]+1 per run, 2.25 to 2.72) and recorded (EG-1 witness).
- Exact cells: BigInt numerators over one common denominator; contiguous lumping (runs: upper tail only, the law is
  decreasing in k) until every expected count M p >= 5; df = cells - 1; p-value = upper chi2 tail; level
  alpha = 0.01/157 = 6.369427e-5 (rule 8 per-test threshold).
- Calibration (A6 (ii)) on the pinned labkit reference stream, R-DT-SCREEN and R-DT-MC as for wave 1: after HoQ rules.
- Values compared as integers: randomInt value v; Lehmer-52 rank (BigInt in [0, 52!)); weightedPick index 0/1/2.

## 1. Runs R2: 13 entries (randomInt x 11, shuffle Lehmer-52, weightedPick 1-3-6), EBC
**Statistic.** Runs up with discard (Knuth TAOCP 2 §3.3.2 exercise form, HoQ R-DF-3): read X_1, X_2, ...; the run
length L is the largest k with X_1 < X_2 < ... < X_k (strict: a tie ends the run); X_{k+1} (the breaker) is read and
discarded; the next run starts at X_{k+2}. Runs are disjoint in the stream, so the L's are i.i.d. Pearson chi2 of
the L counts over the lumped cells.

**Exact law.** For r equiprobable values: P(L >= k) = C(r, k) / r^k (choose k distinct values; one increasing
order), so P(L = k) = C(r, k)/r^k - C(r, k+1)/r^(k+1), k = 1..r. weightedPick (p = 1/10, 3/10, 6/10):
P(L >= 2) = p0p1 + p0p2 + p1p2 = 27/100, P(L >= 3) = p0p1p2 = 9/500, P(L >= 4) = 0. For r = 52! the formula is
evaluated in BigInt (the law is within 1e-60 of the continuous 1/k! - 1/(k+1)! but the exact form is the one pinned).

**Enumeration fixture.** All r^8 sequences for r in {2, 3, 4}: the first-run length frequencies equal the exact law
(checked by the helper; the repo fixture is to be written with the code).

**Table (M = 5e8 runs):** cells | df | min expected | mean outcomes per observation | lambda80 | MDD80 delta, the
relative change of P(L = 1) detectable with 80% power, mass taken pro rata from the other cells [A2].

| Entry | Cells | df | Min E | Outcomes/obs | lambda80 | MDD80 delta |
|---|---|---|---|---|---|---|
| runs/min-0-max-2 | 2 (1..1, >=2) | 1 | 125000000.00 | 2.2500 | 23.43 | 1.250e-04 |
| runs/min-1-max-7 | 6 (1..5, >=6) | 5 | 10716.74 | 2.5216 | 31.83 | 2.132e-04 |
| runs/min-1-max-38 | 10 (1..9, >=10) | 9 | 36.22 | 2.6824 | 36.88 | 2.643e-04 |
| runs/min-1-max-53 | 10 (1..9, >=10) | 9 | 54.72 | 2.6926 | 36.88 | 2.664e-04 |
| runs/min-0-max-100 | 11 (1..10, >=11) | 10 | 7.08 | 2.7048 | 37.95 | 2.728e-04 |
| runs/min-0-max-2147483649 | 11 (1..10, >=11) | 10 | 12.53 | 2.7183 | 37.95 | 2.755e-04 |
| runs/min-0-max-4294967296 | 11 (1..10, >=11) | 10 | 12.53 | 2.7183 | 37.95 | 2.755e-04 |
| runs/min-0-max-38 | 10 (1..9, >=10) | 9 | 37.65 | 2.6834 | 36.88 | 2.645e-04 |
| runs/min-0-max-54 | 10 (1..9, >=10) | 9 | 56.75 | 2.6935 | 36.88 | 2.666e-04 |
| runs/min-0-max-4294967297 | 11 (1..10, >=11) | 10 | 12.53 | 2.7183 | 37.95 | 2.755e-04 |
| runs/min-0-max-281474976710656 | 11 (1..10, >=11) | 10 | 12.53 | 2.7183 | 37.95 | 2.755e-04 |
| runs/lehmer-52 | 11 (1..10, >=11) | 10 | 12.53 | 2.7183 | 37.95 | 2.755e-04 |
| runs/weights-1-3-6 | 3 (1..2, >=3) | 2 | 9000000.00 | 2.2880 | 26.33 | 1.396e-04 |

## 2. Serial correlation: 13 entries, EBC (chi2 on non-overlapping lag-1 pairs)
**Statistic.** Pairs (X_{2i}, X_{2i+1}), i = 0..M-1, disjoint, so i.i.d. Each value is reduced by cat(v) =
floor(v d / r) to d equiprobable categories (d | r, exact BigInt, as wave 1); the pair falls in one of d^2 cells, each
of probability exactly 1/d^2. weightedPick: 3 x 3 cells with exact p_i p_j. Pearson chi2, df = cells - 1. No lumping
is needed (every expected count >= 1216). d per config is the wave-1 coupon d (d = r for r <= 100; 3, 64, 641, 64 for
the large ranges; 52 for Lehmer-52, i.e. the first Lehmer digit).

**What it tests.** Independence and uniformity of consecutive categories at lag 1 (joint law of a pair), not the
linear correlation coefficient of S1. For d = 2 the sticky alternative eps below is exactly the lag-1 correlation.

**Table (M = 5e8 pairs):** cells | df | expected per cell | outcomes/obs | lambda80 | MDD80 eps: the detectable excess
of P(same category at lag 1), q_ii = (1+eps)/d^2 with the off-diagonal lowered evenly [A2]; the seven df > 2000 rows
are Quant's exact values (WAVE2-CHECK-RESULT bccb51f1, Poisson mixture of central chi2 tails; the [A4] normal
approximation is dropped);
weightedPick: sticky Markov P(stay) = p_i + eps (1 - p_i).

| Entry | Cells | df | E per cell | Outcomes/obs | lambda80 | MDD80 eps |
|---|---|---|---|---|---|---|
| serial/min-0-max-2 | d=2, 4 | 3 | 125000000.00 | 2 | 28.48 | 2.386e-04 |
| serial/min-1-max-7 | d=6, 36 | 35 | 13888888.89 | 2 | 56.14 | 7.493e-04 |
| serial/min-1-max-38 | d=37, 1369 | 1368 | 365230.09 | 2 | 261.56 | 4.340e-03 |
| serial/min-1-max-53 | d=52, 2704 | 2703 | 184911.24 | 2 | 360.73 | 6.066e-03 |
| serial/min-0-max-100 | d=100, 10000 | 9999 | 50000.00 | 2 | 678.00 | 1.159e-02 |
| serial/min-0-max-2147483649 | d=3, 9 | 8 | 55555555.56 | 2 | 35.75 | 3.781e-04 |
| serial/min-0-max-4294967296 | d=64, 4096 | 4095 | 122070.31 | 2 | 440.05 | 7.446e-03 |
| serial/min-0-max-38 | d=38, 1444 | 1443 | 346260.39 | 2 | 268.17 | 4.455e-03 |
| serial/min-0-max-54 | d=54, 2916 | 2915 | 171467.76 | 2 | 373.95 | 6.296e-03 |
| serial/min-0-max-4294967297 | d=641, 410881 | 410880 | 1216.90 | 2 | 4253.37 | 7.379e-02 |
| serial/min-0-max-281474976710656 | d=64, 4096 | 4095 | 122070.31 | 2 | 440.05 | 7.446e-03 |
| serial/lehmer-52 | d=52, 2704 | 2703 | 184911.24 | 2 | 360.73 | 6.066e-03 |
| serial/weights-1-3-6 | 3x3 exact p_i p_j | 8 | 5000000 | 2 | 35.75 | 1.891e-04 (sticky e) |

## 3. CPO four-point test (df-design-v2 §6.4), as I read it (CPO to rule)
| Point | Runs R2 | Serial lag-1 pairs |
|---|---|---|
| 1 original not exact or not citable | R1 needs Knuth's covariance tables (v1 §3.1, OPEN) | S1 needs HR48 moments (v1 §3.2, OPEN) |
| 2 still tests the named property | yes: run-up lengths (monotone structure) | partly: lag-1 dependence and uniformity of pairs; not linear correlation, not lags > 1 |
| 3 power/MDD stated | §1 table | §2 table |
| 4 limitation named in the report | L-W2-1, L-W2-2 | L-W2-3, L-W2-4 |

## 4. Flags and limitations (for Quant, CPO and HoQ; none decided here)
- **L-W2-1 (runs, [0,2)):** L is 1 or 2 only, so the test reduces to P(X_1 < X_2) = 1/4 (df 1). Very little
  information beyond uniformity; name it.
- **L-W2-2 (runs, discard):** the breaker is discarded, so about 37-44% of outcomes (1/(E[L]+1)) are not in any run; runs down are
  not tested (K holds one runs entry per config; v1 option U).
- **L-W2-3 (serial, coarse d):** for [0,2^31+1) (d = 3), [0,2^32) and [0,2^48) (d = 64) only the top bits enter the
  category: low-bit lag-1 dependence is invisible (same as wave-1 flag P-1).
- **L-W2-4 (serial, d = 641):** 410 881 cells; MDD80 eps = 7.379% (exact) is weak; accepted and named in the report (CoS 22:32). d must divide r = 641 x 6700417, so
  the only other choice is d = 1 (useless) or 6700417 (cells >> M). Quant/CPO may prefer accepting the weak power or
  a different binning (would need a non-equal-p exact law: stated as an option, not designed).
- **Q-W2-1 (open, for HoQ):** both families use M = 5e8 observations under R-DF-1 (a). Runs consume about 1.12-1.36e9
  outcomes (random); serial exactly 1e9. No change to n.
- **Q-W2-2 (open):** whether serial should use the overlapping (X_i, X_{i+1}) form with a cited asymptotic (Good 1953
  first differences, AC) instead. Not proposed: R-DF-3 names the non-overlapping EBC form.

## 5. What closes each entry (after this note)
Quant independent recomputation (laws, lumping, enumeration, MDD) -> CPO four-point ruling -> HoQ ruling -> statistic
code with the brute-force fixtures -> A6 calibration (R-DT-SCREEN, R-DT-MC) -> Quant calibration review -> HoQ close
-> df-table entries. Effort estimate in GATE-MAP.md (wave 2: 29 h). This note stops before the Quant check.
