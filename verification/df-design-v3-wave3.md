# Rule 8 df design note v3: WAVE 3 (DESIGN ONLY, NOT CODE): overlaps x 12 (randomInt x 11, shuffle Lehmer-52)

Status: PROPOSAL for the independent Quant check, then CPO and HoQ. Nothing here closes an entry. No statistic code,
no df-table entry, no calibration. K (K' = 157), the threshold and n are unchanged. Written 2026-12-02 CET by CoS dev
on the CoS order of 01:09 / 01:43 (after M-R5-1). weightedPick/overlaps is wave 4 (unequal p, EBC only) and is not here.

Basis: decision rule v1 (FROZEN 5d09c75a) rule 8; verification/k-tests-v1.1.json (f75299de), the 12 `*/overlaps/*`
ids below; HoQ addendum 1 §A6 (38d7e0ed): AC needs (i) a read citation and must meet the source's conditions, plus
(ii) calibration; CPO-R113 closure standard; df-design-v2 §5 (wave 3: AC preferred, EBC non-overlapping t-tuples only
as a flagged fallback) and §6.4 (CPO four-point test); df-design-v1 §3.3 (the (d, t) proposal this note replaces).

Tables: computed by `rng-work/a25-8-build-notes/wave3/wave3-tables.py` (outside the repo: G-45 forbids interpreter
scripts in the tree; it reuses power.py 4689c26d for chi2_crit / lambda80, Poisson-mixture noncentral chi2). Its output
wave3-tables.out is copied below (factor column shortened to powers). Power labels: [A2] as v2 §6.1 (local noncentral
chi2 with an exact noncentrality); [A3] new here (§3), the noncentrality of the first difference, ours, to check.

## 0. Sources READ (path AC, CPO-R113 (i)); copies in rng-work/a25-8-build-notes/wave3/src/
| Id | Source (sha256 of the copy read) | Where | What it states |
|---|---|---|---|
| LS07 | P. L'Ecuyer, R. Simard, "TestU01: A C Library for Empirical Testing of Random Number Generators", ACM TOMS 33(4), Article 22, 2007 (testu01-toms.pdf 2ea790cf) | §4.2.1, "Overlapping versions", p. 22:12 | Points u_i = (u_i, ..., u_{i+t-1}), i = 0..n-1. The power divergence D_{delta,(t)} is not asymptotically chi2 in the dense overlapping case; D~_{delta,(t)} = D_{delta,(t)} - D_{delta,(t-1)} is, "if k is fixed and n -> infinity", with d^t - d^(t-1) degrees of freedom. "Proved by Good [1953] for X^2" (delta = 1, Pearson). |
| TU-G | P. L'Ecuyer, R. Simard, TestU01 User's guide, compact version, 16 May 2013 (short.pdf 01f81d0d) | p. 98 ("How to generate the cell numbers"); p. 100, eqs. (3.6), (3.7), Proposition 3 | The n uniforms are placed on a circle and each starts one t-vector (n points; smultin_MultinomialOver). Prop. 3 [dense case]: under H0, k fixed, n -> infinity, D~_{delta,(t)} => chi2(d^t - d^(t-1)); delta = 1 "proved long ago by Good". Sparse case (n/k bounded) only conjectured: out of scope. |
| NIST | NIST SP 800-22 Rev. 1a, April 2010 (nist-sp800-22r1a.pdf 38aba1b3) | §2.11.4 steps (1)-(5), pp. 2-27/2-28; §3.11, p. 3-18 | Binary case d = 2: the circularized string (eps_1..eps_n, eps_1..eps_{m-1}); psi2_m = (2^m/n) sum nu^2 - n; del psi2_m = psi2_m - psi2_{m-1} is chi2 with 2^(m-1) df (= 2^m - 2^(m-1)); convergence "proven by Good (1953)"; m <= log2(n) - 2. |
| G53 | Good 1953 (primary) | NOT read (not legally readable; df-design-v1 G53 row) | v1 noted a prime-alphabet condition from the abstract only. LS07 and TU-G state the result for general d with no prime condition (Q-W3-1). |

Source conditions, all met by the design: (C1) H0 = i.i.d. symbols uniform on d letters (here cat(v) with d | r, exact,
as wave 1/2); (C2) Pearson X^2 (delta = 1), the case Good proved; (C3) dense: k = d^t fixed and n -> infinity; we pin
lambda = n/k >= 100 at BOTH the calibration and the evidence n (§2); (C4) circular overlapping tuples, n tuples from n
outcomes (TU-G p. 98, NIST step (1)). Read-check notes: NIST §2.11.4 step (5) prints P-value1 = 0.9057 and P-value2
= 0.8805 for its example, while §2.11.6 gives 0.808792 / 0.670320; igamc(2, 0.8) = 1.8 e^-0.8 = 0.808792 and
igamc(1, 0.4) = e^-0.4 = 0.670320, so §2.11.6 is right (fixture value). NIST cites Good as Proc. Cambridge Philos. Soc.
47; the volume is 49(2) (v1 G53 row). TU-G's index list on p. 98 runs to u_n for n uniforms (an off-by-one in the
text; the construction, n points on a circle, is unambiguous).

## 1. Statistic: Good's first difference del psi2_t on circular overlapping t-tuples, AC (Pearson X^2)
- Read the n = 10^9 outcomes X_0..X_{n-1} (randomInt value v; Lehmer-52 rank in [0, 52!) as BigInt), reduce each to a
  category c_i = cat(X_i) = floor(X_i d / r) (exact BigInt; d | r, so P(c = j) = 1/d exactly; Lehmer r = 52!).
- Circularize: c_n..c_{n+t-2} := c_0..c_{t-2} (NIST step (1); no extra outcomes drawn). For i = 0..n-1 the t-tuple
  index w_i = sum_{j<t} c_{i+j} d^(t-1-j) (rolling: w = (w d + c) mod d^t). nu_t[w] = count; nu_{t-1} is the exact
  marginal of nu_t over the last symbol (the circular identity sum_a nu_t[x a] = nu_{t-1}[x]; a fixture checks it).
- S_t = sum nu_t^2 and S_{t-1} = sum nu_{t-1}^2 (BigInt, S <= n^2 = 1e18). psi2_t = (d^t/n) S_t - n, so exactly
  **del psi2_t = (d^t S_t - d^(t-1) S_{t-1}) / n** (the n terms cancel): one exact rational, evaluated to a double once.
- p = upper chi2 tail, df = d^t - d^(t-1). Level alpha = 0.01/157 = 6.369427e-5 (rule 8). One test per K entry: the
  second difference del2 psi2 (NIST P-value2) is NOT reported (K holds one overlaps entry per config).
- **No lumping, ever.** All d^t cells have the same null mass; lumping is not part of the cited statistic. The layout is
  the pair (d, t), a function of the entry alone; n enters only through the density check (§2).
- Consumption: exactly n = 10^9 outcomes (R-DF-1 (a): the M = 10^9 tuples are fixed before data; no random segment).

## 2. (d, t) rule, layouts and the calibration layout check (the L-R5-1 lesson)
- d = the largest prime divisor p of r with p^2 <= 5e5 (prime: meets G53's condition as v1 read it, Q-W3-1); Lehmer:
  the largest prime <= 52 (47 | 52!). t = the largest t >= 2 with d^t <= 10^5 (t = 2 when d^2 > 10^5, only d = 641).
- **n_cal = max(10^7, 100 k)** outcomes per replicate (HoQ minimum 10^6), R = 1000. Then lambda = n/k >= 100 at n_cal
  and >= 2433.8 at n = 10^9: the same (d, t), the same k and k/d cells, the same df, dense at both.
- **Layout equality (pinned for the code, CONTROL-RESULT-5 L-R5-1 lesson):** `layout(entry)` returns {d, t, k, k1 =
  d^(t-1), df} from the entry only; `assertDense(entry, n)` refuses lambda < 100 (never lumps or changes t). The
  calibration tool refuses to start unless deepEqual(layout at n_cal, layout at EVIDENCE_N) and assertDense holds at
  both, for every entry selected, and records both layouts in the results; a test pins the 12 equalities. In wave 2 the
  lumped map depended on M and was smaller at M_cal (8 cells vs 10/11); here no part of the layout depends on n.

| Entry | r | d | t | k = d^t | df | lambda at n = 1e9 | n_cal | lambda at n_cal | layout(n_cal) = layout(1e9) |
|---|---|---|---|---|---|---|---|---|---|
| overlaps/min-0-max-2 | 2 | 2 | 16 | 65536 | 32768 | 15258.8 | 10000000 | 152.6 | yes |
| overlaps/min-1-max-7 | 2 x 3 | 3 | 10 | 59049 | 39366 | 16935.1 | 10000000 | 169.4 | yes |
| overlaps/min-1-max-38 | 37 | 37 | 3 | 50653 | 49284 | 19742.2 | 10000000 | 197.4 | yes |
| overlaps/min-1-max-53 | 2^2 x 13 | 13 | 4 | 28561 | 26364 | 35012.8 | 10000000 | 350.1 | yes |
| overlaps/min-0-max-100 | 2^2 x 5^2 | 5 | 7 | 78125 | 62500 | 12800.0 | 10000000 | 128.0 | yes |
| overlaps/min-0-max-2147483649 | 3 x 715827883 | 3 | 10 | 59049 | 39366 | 16935.1 | 10000000 | 169.4 | yes |
| overlaps/min-0-max-4294967296 | 2^32 | 2 | 16 | 65536 | 32768 | 15258.8 | 10000000 | 152.6 | yes |
| overlaps/min-0-max-38 | 2 x 19 | 19 | 3 | 6859 | 6498 | 145793.8 | 10000000 | 1457.9 | yes |
| overlaps/min-0-max-54 | 2 x 3^3 | 3 | 10 | 59049 | 39366 | 16935.1 | 10000000 | 169.4 | yes |
| overlaps/min-0-max-4294967297 | 641 x 6700417 | 641 | 2 | 410881 | 410240 | 2433.8 | 41088100 | 100.0 | yes |
| overlaps/min-0-max-281474976710656 | 2^48 | 2 | 16 | 65536 | 32768 | 15258.8 | 10000000 | 152.6 | yes |
| shuffle/overlaps/lehmer-52 | 52! | 47 | 2 | 2209 | 2162 | 452693.5 | 10000000 | 4526.9 | yes |

(Entries are `randomInt/overlaps/...` except the last. df-design-v1 §3.3 had d^t <= 10^6; this note lowers it to 10^5
so that calibration at 10^7 is dense with the same layout; [0,100) gets d = 5 (v1 had 5), [1,53) d = 13, [0,38) d = 19.)

## 3. Power (CPO point 3) and the EBC fallback
Alternative: a lag-1 sticky Markov chain on the categories with uniform marginal, P(c' = c) = 1/d + eps (1 - 1/d),
off-diagonal (1 - eps)/d; e = eps^2 (d - 1). Derivation (ours, for Quant): the t-tuple law p(x) = d^-1 prod P(x_i,
x_{i+1}); Q = P o P (entrywise) has row sum s = (1/d)(1 + e), so d^t sum_x p(x)^2 - 1 = (1 + e)^(t-1) - 1 exactly.
- EBC non-overlapping t-tuples (M = floor(n/t) i.i.d. tuples, d^t cells, df = d^t - 1): noncentrality
  M ((1 + e)^(t-1) - 1) [A2, exact divergence].
- Overlapping first difference: noncentrality n (1 + e)^(t-2) e, the difference of the t and t-1 divergences on n
  tuples [A3: heuristic, to be checked by Quant analytically or by a sticky-stream simulation; not part of calibration].
lambda80 = the noncentrality giving 80% power at alpha = 0.01/157; MDD80 eps solves noncentrality = lambda80.

| Entry | df | lambda80 | MDD80 eps overlapping [A3] | EBC df | lambda80 | MDD80 eps EBC [A2] |
|---|---|---|---|---|---|---|
| overlaps/min-0-max-2 | 32768 | 1213.47 | 1.102e-03 | 65535 | 1708.99 | 1.350e-03 |
| overlaps/min-1-max-7 | 39366 | 1328.40 | 8.150e-04 | 59048 | 1623.08 | 9.496e-04 |
| overlaps/min-1-max-38 | 49284 | 1484.31 | 2.031e-04 | 50652 | 1504.53 | 2.504e-04 |
| overlaps/min-1-max-53 | 26364 | 1090.22 | 3.014e-04 | 28560 | 1134.02 | 3.550e-04 |
| overlaps/min-0-max-100 | 62500 | 1669.35 | 6.460e-04 | 78124 | 1864.36 | 7.374e-04 |
| overlaps/min-0-max-2147483649 | 39366 | 1328.40 | 8.150e-04 | 59048 | 1623.08 | 9.496e-04 |
| overlaps/min-0-max-4294967296 | 32768 | 1213.47 | 1.102e-03 | 65535 | 1708.99 | 1.350e-03 |
| overlaps/min-0-max-38 | 6498 | 549.88 | 1.748e-04 | 6858 | 564.44 | 2.169e-04 |
| overlaps/min-0-max-54 | 39366 | 1328.40 | 8.150e-04 | 59048 | 1623.08 | 9.496e-04 |
| overlaps/min-0-max-4294967297 | 410240 | 4250.06 | 8.149e-05 | 410880 | 4253.36 | 1.153e-04 |
| overlaps/min-0-max-281474976710656 | 32768 | 1213.47 | 1.102e-03 | 65535 | 1708.99 | 1.350e-03 |
| shuffle/overlaps/lehmer-52 | 2162 | 324.42 | 8.398e-05 | 2208 | 327.68 | 1.194e-04 |

On this alternative the overlapping form is 1.14-1.42x more sensitive (MDD ratio) than the EBC fallback (and it tests the property
the K name promises), so the fallback is NOT proposed; it is stated only to meet the CPO standing condition.

## 4. Calibration plan (A6 (ii); not run, after HoQ) and cost
Pinned labkit AES-256-CTR stream (as wave 2), streams 201..212 (disjoint from wave 1 (1..26) and wave 2 (101..126)), R = 1000 replicates at n_cal
(§2), KS (Stephens) p >= 0.001, flags at p <= 0.01 within the prereg binomial interval [2, 22]; KS MDD D_crit = 0.0617.
The wave-2 release discipline applies (commit = HEAD, pinned digests, mcal-file if any, cap-core-h / reps / entries
lines, nice 19). Cost: R x n_cal x c x 1.25 (25% margin for the rolling index), c = core-s per outcome measured in
WAVE2-CAL-RUN (serial rows, progress.log of calibration-run-w2): 3.8e-8 small r, 5.9e-8 (2^31+1), 3.0e-8 (2^32),
3.6e-8 (2^48), 6.7e-8 (2^32+1, large cell array), 1.12e-7 (Lehmer-52).

| Entry | n_cal | est. core-h |
|---|---|---|
| min-0-max-2, min-1-max-7, min-1-max-38, min-1-max-53, min-0-max-100, min-0-max-38, min-0-max-54 | 1e7 | 0.13 each (0.92) |
| min-0-max-2147483649 | 1e7 | 0.20 |
| min-0-max-4294967296 | 1e7 | 0.10 |
| min-0-max-281474976710656 | 1e7 | 0.12 |
| min-0-max-4294967297 | 4.10881e7 | 0.96 |
| shuffle lehmer-52 | 1e7 | 0.39 |
| **total** | | **about 2.7 core-h** (wall about 25 min at 8 idle workers); a default 10 core-h cap suffices |

Erratum 2026-12-02 (L-R9-2, CONTROL-RESULT-9 7ac58c41; CoS 09:41): the WAVE2-CAL-RUN figures above understated Lehmer about 5x. c is now C_MEASURED in verification/calibration/wave3-calibrate.mjs, measured on the wave-3 code (single thread, nice 19, streams 901..912); dry-run total 4.548 core-h, cap stays 10. The table and the WAVE2-CAL-RUN list in this section are left as written.

## 5. CPO four-point test (df-design-v2 §6.4)
This is the AC path with a read secondary citation (LS07, TU-G, NIST), not a variant: the statistic is the overlapping
serial test the K name promises. Point 3 (power) is §3; point 4 (limitations) is §6. The EBC fallback is not proposed.

## 6. Flags, limitations and open questions (for Quant, CPO and HoQ; none decided here)
- **Q-W3-1 (prime d):** LS07 §4.2.1 and TU-G Prop. 3 state the df for any d; only v1's reading of the G53 abstract
  mentions a prime alphabet. The design uses prime d to meet both. If HoQ accepts LS07/TU-G as the condition, d = r
  (r <= 100) or larger 2-power d would raise resolution (e.g. [0,100): d = 100, t = 2, k = 10^4); not designed.
- **Q-W3-2 (t):** t = largest with d^t <= 10^5 tests (t-1)-step dependence but is weaker against lag-1 dependence than
  t = 2 (lambda80 grows about as sqrt(df)). Alternative: t = 2 for all (dense overlapping pairs). HoQ to choose; the table
  would change, not the method.
- **Q-W3-3 (density):** lambda >= 100 at n_cal and n is my choice for "k fixed, n -> infinity"; TU-G gives no number.
  n_cal = 10^7 is 10x the HoQ minimum; the lower bound 10^6 would make lambda about 10-70 (d = 641 not dense).
- **Q-W3-4 ([A3]):** the overlapping noncentrality n (1+e)^(t-2) e is a heuristic; please confirm or replace.
- **L-W3-1 (coarse d, top digits only):** [0,2^32) and [0,2^48) use d = 2, i.e. only the top bit of each value; [0,2^31+1)
  d = 3; [0,2^32+1) d = 641; [0,100) d = 5; [1,7) and [0,54) d = 3. Low-digit pattern dependence is invisible (as L-W2-3).
- **L-W3-2 (Lehmer-52):** d = 47 on the rank: the category is a function of the first few Lehmer digits only; t = 2.
- **L-W3-3 (d = 641):** t = 2 only (k = 410881); lambda = 2433.8 at n, exactly 100 at n_cal = 4.10881e7.
- **L-W3-4 (asymptotic):** the null is asymptotic (AC); the finite-n validity at these lambda is what calibration (ii)
  checks. The sparse regime (n/k bounded) has no proved null (TU-G p. 100) and is excluded by assertDense.

## 7. What closes each entry (after this note)
Quant independent recomputation ((d, t), df, lambda, n_cal, layout equality, power, read-check of LS07 / TU-G / NIST
pages) -> CPO -> HoQ ruling -> statistic code with fixtures (circular identity; NIST §2.11 example psi2_3 = 2.8,
psi2_2 = 1.2, del psi2 = 1.6, P-value1 = 0.808792; brute-force small-d cyclic enumeration of the exact null mean of
del psi2_t; a period-2 or constant category stream is red) -> A6 calibration (§4) -> Quant calibration review -> HoQ close ->
df-table entries. This note stops before the Quant check.

## 8. CoS rulings 03:07 (on WAVE3-CHECK-RESULT 2dd28661, all items CONFIRMED) and the statistic code
The tables in §2 and §3 above are the design as checked; this section records what the code implements
(verification/statistic/wave3-statistic.mjs, pinned by test/wave3-statistic.test.mjs). Still no calibration and no
df-table entry; the wave-3 calibration release waits for the controller's w3mc2 rows to agree.
- **Q-W3-1: the prime condition is dropped** (no cited source requires it; Quant simulated composite d = 4, 6, 16, 256).
  The code requires only d | r (exact categories, C1). The rows keep their design d except the two below.
- **L-W3-1 amended:** [0,2^32) and [0,2^48) use **d = 256 (the top byte), t = 2**: k = 65536, df = 65280, n_cal = 10^7,
  lambda 152.6 at n_cal and 15258.8 at n = 10^9, layout(n_cal) = layout(10^9). The low 24 (40) bits are still unseen
  by this entry (named; the other entries of these configs read them).
- **Q-W3-2: every other row keeps its design t** (higher-order coverage). Prereg K is unchanged; no entry is added.
- **L-W3-5 (lag-1 power; the ruling's "L-W3-2", renumbered because L-W3-2 is the Lehmer-52 row above):** with t > 2 the
  first difference is weaker against lag-1 dependence than t = 2 would be (Quant: MDD80 for d = 2 is 1.10e-3 at t = 16
  against 1.62e-4 at t = 2; d = 3 8.15e-4 against 1.29e-4). Lag-1 dependence is covered by the wave-2 serial
  entries (serial-correlation, lag-1 pairs) for the same configs.
- Code fixtures (§7): the circular identity; the NIST §2.11 example (del = 1.6, P-value1 0.808792); exact null mean
  E[del] = df by full enumeration (d = 2, 3, 4); exact categories at every boundary (Lehmer-52 floor(rank 47/52!) by a
  float prefix with an exact BigInt fallback); constant, period-2 and sticky streams red.
