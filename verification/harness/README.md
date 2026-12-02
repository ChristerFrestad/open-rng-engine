# Evidence harness preconditions (decision rule v1, FROZEN 5d09c75a)

No evidence run has been made. HoQ verifies this harness before the first counted run.
Checked by `check:ph0` through the `tools/ci/b8-dependencies.mjs` step (package.json is frozen), and by `test/harness-preconditions.test.mjs`.

| Frozen rule | Item | File | State |
|---|---|---|---|
| 8 | df fixed for every `df: null` K entry (HoQ ruling: all 76) | `df-table.mjs` (table digest `6ffdca98076d7f045346db36f646862c11ef80eab8dd8712ad931cfe71a0d4fe`) | 76 of 76 fixed (9 ruled, wave 1: 26, wave 2: 26, wave 3: 12, wave 4: 3), 0 open; rule 8 df READY (below) |
| 15, 17(ii) | STS 2.1.2 answer file | `sts-answers.txt` (sha256 `f71ec11d82f83311666af9dc05707227b736f69d1ab768a5448c0ffcfb666383`) | pinned |
| 15, 17(ii) | TestU01 1.2.3 driver | `tu01-driver.c` (sha256 `5fa75bdd52a49c6fb812f511d97f40f7f0367c230f6a88408ad5ec07dc997c88`) | pinned |
| 15, 17(ii) | archives `sts-2_1_2.zip`, `TestU01-1.2.3.zip` | `pins.mjs`, cross-checked against the frozen text and `tool-pins-v1.1.json` | pinned; re-fetched 2026-11-18 22:55 CET, sha256 unchanged |
| 15, 17(ii) (H-5) | archives `dieharder-3.31.1.tgz`, `PractRand_0.96.zip`; commands `./assess 1000000`, `dieharder -a -Y 0 -g 201 -f RAW_UINT32_FILE`, `RNG_test stdin32 -tf 1 -te 0 -tlmin 10 -tlmax 40` (RC) / `-tlmax 34` (nightly) | `pins.mjs` `ARCHIVE_PINS`, `TOOL_COMMANDS`, cross-checked against the frozen text and `tool-pins-v1.1.json`; `checkToolCommand(name, argv)` is the exact-argv check for a runner | pinned (batch E) |
| 8, 15 (M-153) | refuse n < 10^9 and non-public-call units | `n-floor.mjs` | built |
| 17(i) | exact counts 188 / 2 x 160 / 110 (114 emitted) | `counts.mjs` | built (synthetic fixtures only) |

## STS answer file (rule 15: "driven by a fixed answer file")

`./assess 1000000` reads its answers with `scanf` in this order (STS 2.1.2 `src/utilities.c`, archive sha256 `0238d2f1…`):

| Line | Answer | Prompt (source) |
|---|---|---|
| 1 | `0` | generator: [0] Input File (`displayGeneratorOptions`, L26-27) |
| 2 | `raw-stream.bin` | User Prescribed Input File (`generatorOptions`, L45-46); the harness places the raw stream at this path in the STS working directory |
| 3 | `1` | apply all statistical tests (`chooseTests`, L117-118) |
| 4 | `0` | Select Test (0 to continue): default parameters (`fixParameters`, L165-166) |
| 5 | `1000` | How many bitstreams? (`openOutputStreams`, L406-407); rule 4 m = 1,000 |
| 6 | `1` | input mode [1] Binary (`fileBasedBitStreams`, L237-238) |

## TestU01 driver (rule 15: "a pinned C driver over unif01_CreateExternGenBits")

`tu01-driver <SmallCrush|Crush|BigCrush> <raw|u32> <out.tsv>`, input on stdin as little-endian 32-bit words. Input that runs out or ends in a partial word stops the driver (exit 3 or 4); it never wraps or pads. Output is one header line and one line per `bbattery_pVal[j]`, j < `bbattery_NTests`; `counts.mjs` reads it. On 2026-11-18 the source compiled with `gcc -std=c99 -Wall -Wextra -pedantic` (0 warnings) against the pinned TestU01 1.2.3 archive (sha256 `bc1d1dd2…`), built with direct `gcc` calls because the box has no `make`. Only the usage, empty-input (exit 3) and partial-word (exit 4) paths were exercised; no battery was run.

## Rule 8 df table and harness readiness

Frozen rule 8: "The df of 72 entries are marked `unspecified` or `proposed` in the list. The harness fixes each df with its test code, before any data". In `k-tests-v1.1.json` (f75299de) 76 entries have `df: null`. HoQ ruling (CTO relay, 2026-11-18 23:30 CET): the rule 8 set is all 76; the count is read from k-tests, never hard-coded.

- `shuffle/adjacency/n-52-i-{0,1,25,50}`: df 2651. The ordered pair (π[i], π[i+1]) takes one of 52×51 = 2652 cells; one observation per shuffle; a single multinomial goodness-of-fit, df = 2652 − 1, expected count 10^9/2652.
- `randomInt/chi2/min-0-max-{2147483649,4294967296,4294967297,281474976710656}` and `shuffle/chi2/lehmer-52`: df 999. Exactly 1000 contiguous bins over [0, r), bin k = [⌊k·r/1000⌋, ⌊(k+1)·r/1000⌋); exact BigInt cell probability width/r (unequal widths for r not divisible by 1000, never 1/1000); every expected count ≥ 5 at n = 10^9 asserted; df = bins − 1. The Lehmer-52 rank is computed in BigInt (identity → 0, bin 0; reversed → 52! − 1, bin 999).
- The other 67 (runs, serial correlation, overlaps, coupon collector and duplicates over the randomInt configs, the Lehmer-52 stream and weightedPick; shuffle mod-4 / div-4 adjacency counts) are OPEN. They are never filled with a placeholder. Design note: `verification/df-design-v1.md` (for HoQ ruling, not code).

Two separate checks:

1. Integrity (`checkDfTable`, part of `runChecks`, fails check:ph0): table digest, every table id is a df-null K entry, adjacency cells 2652 and df = cells − 1, binned `proposed_cells` 1000 and df = `proposed_df` = bins − 1, support r matches the K list, bins cover [0, r) with no empty bin, expected ≥ 5.
2. Readiness (`dfReadiness` / `evidence-entry.mjs`): every df-null K entry has a df after the table is applied. check:ph0 prints `harness readiness: READY (rule 8 df fixed 76 of 76 ...)` and does not fail; with all 76 df fixed (round 14, wave 3 and 4 filled from WAVE3-R12-RESULTS.json 1dc1cbb0 and WAVE4-R12-RESULTS.json f3002d22) rule 8 no longer blocks the evidence-run entry, the other entry guards (preload, grant, key, supervisor, run authority) still apply. `assertEvidenceRunReady()` throws while anything is open; every evidence-run start must call it first. The refusal paths are exercised through the refuse-only seam `OPEN_RNG_FORCE_NOT_READY=1` (it can only refuse; no value opens a NOT-READY tree) and through a K list with one more df-null entry.

## Evidence-gate preconditions EG-1, EG-2, EG-3 (HoQ addendum 1 4195afbc; HoQ b15a2ff5 report)

- **EG-1 (`collector.mjs`).** M-153 B4–B12 is enforced on what the collector counts. The harness wraps the public call in a witness before the collector sees it. A collection is accepted only if collector n = number of records = witness returns / w (w = 1, 2 for pair/successive tuples, or the K entry's `window`), every record is one public-call outcome of the primitive (one integer in [min,max), one index, one permutation, one distinct k-set), and n ≥ 10^9. Inner draws, tries, bytes and Lehmer digits go to a diagnostic byte log and never feed n. The self-check runs the collector over synthetic primitives (LCG, no entropy) that log Fisher–Yates steps, rejected tries, bytes and digits. Collector mutants that count any of these (B4–B12) are killed.
- **EG-2 (`counts.mjs`).**
  - BigCrush: the 160 test names in row order (from the pinned TestU01 1.2.3 `bbattery.c` BigCrush, digest `02ddf54c…`).
  - Dieharder: the 114 `-a` rows in order with pinned ntup where the source fixes it (from the pinned 3.31.1 source, digest `9c5f7a5d…`; 110 counted).
  - The BigCrush u32 input must have a sha256 different from raw, and u32 p-values identical to raw are red.
  - No duplicated STS sequence.
  - Both lists are derived from source, not from a run (ANTATT until the first harness run).
- **EG-3 / G-45 (structural, HoQ report c9d7c93..dbd4e00, addendum 1 A7).** The text contract is removed. Enforcement is at the spawn layer in `tools/ci/entropy-backstop.mjs`: a battery tool (dieharder, tu01-driver, STS assess, PractRand RNG_test), named as the executable or as any argv or shell word, is refused unless it is started by `launchEvidenceTool` inside an open grant; a grant is opened only by the backstop's `openEvidenceGrant`, which runs `assertEvidenceRunReady` itself (root fixed by its own URL) and each launch re-runs it. Interpreters (python, perl, sh, env, ...) are never spawned. No path or directory is exempt. `startEvidenceRun(async ({ launch }) => ...)` is the guarded entry export: it refuses without the backstop preload, runs the guard, opens the grant, hands the callback a launcher bound to it and closes it afterwards. Static half (defence in depth): no interpreter scripts anywhere in the repo (`scriptFileFindings`, by extension and shebang). Fixtures: 19 evasions in check:ph0 (entropy-backstop-check), the READY-world grant path and G45-M1..M10 in `node tools/ci/g39-mutants.mjs`.

- **Batch E (HoQ 4c7adda0/f575fe1f H-3, H-4, H-5; b15a2ff5 D16, D17).** Every check HoQ found unproven now has a red fixture and a mutant: p = 1 + ε, BigCrush row order and header ntests, tu01 row width, duplicate plan, frozen-rule and tool-pins digests, rule-text cross-check and tool-pins field compare (each with the tampered file's own digest, so only the check under test sees it), checkArchiveFile and the archive size, upper-case hex, a df-null list over 76 (no hidden cap) and a wrong k-tests sha. The tu01 parser rejects empty, blank, hex, signed and non-decimal index or p fields as malformed (H-4). Self-test 140 fixtures, 81/81 mutants.

## Wave-1 calibration (A6) on the labkit reference stream (CTO commit H; HoQ addendum 1 A7 R-W1-METHOD)

Verification, NOT a counted evidence run: no battery tool is started and the evidence gate stays CLOSED.

- **Adapter** `verification/labkit/aes-ctr-ref.mjs`: AES-256-CTR over zero plaintext, pinned key
  `KEY_HEX` = sha256("open-rng-engine labkit reference AES-256-CTR key v1"), IV = BE32(stream) || BE32(rep) || 0^64,
  u32 = little-endian keystream words, `below(r)` by rejection. KATs: NIST SP 800-38A F.5.5 CTR-AES256 (4 blocks)
  and its own vectors (first words, 1 MiB digest, below()); the file digest is pinned in
  `test/labkit-calibration.test.mjs`. It is outside `src/` and the engine code path; rule 27 refuses a src import
  of it and the backstop's src scope is unchanged (same test). It never draws OS entropy.
- **Harness** `verification/calibration/{laws,wave1-entries,wave1-calibrate}.mjs`: the 26 accepted EBC entries
  (12 coupon, 12 duplicates with b per §6.2 / A7: [1,53) 8192, [0,54) 8448, [0,2^32+1) 8192, others 4096; adjacency
  mod-4/div-4), R = 1000 replications, n >= 10^6 outcomes per replication, Pearson X² over the §6.1-lumped exact
  law at M_cal, KS of the 1000 p-values vs U(0,1) at α = 0.001, flags at 0.01 inside [2, 22] of 1000, KS MDD
  D_crit = 0.0617 (A6). Laws: coupon/duplicates double DP with positive terms only [CL-1], adjacency EXACT BigInt;
  brute-force enumeration fixtures in the test.
- **Run**: `node verification/calibration/wave1-calibrate.mjs` (8 worker threads) writes
  `verification/calibration/wave1-results.json` (per entry: stream index, reps, M_cal, cells, df, min E,
  min outcomes, KS D, KS p, flag count, PASS/FAIL, sha256 of the p-value vector).

- **Batch I (HoQ report 5f7f4ad7, addendum 1 A7 MINORs).** G-47: EG-1 red fixtures for HM-01/02/03/05/06 with mutants MU-82..86. G-49: HM-07 (STS dedupe keyed on every test: sequences equal in Frequency only stay distinct, green), HM-10 (BigCrush header battery and stream checked), HM-11 (u32-vs-raw compared on every row; row 0 equal stays green) with MU-87..89. G-50: TestU01 header `ntests`/`words` must be plain decimal (0xa0 and +160 red, MU-90); Dieharder p-values must match `0`, `1`, `0.<digits>[e±n]` or `1.0…` (+0.50000000, -0 and .5 red, MU-91). Self-test 157 fixtures, 91/91 mutants. G-46 (`process.execve`) and G-48 (node:wasi / /dev/urandom documented) are in tools/ci/README.md; G-51 (QR-33 runs after segment 0, QM-8) is in tools/ci/rule22-exports-map.mjs.

- **Batch J1 (HoQ report eeb0184f G-54, G-55, G-57, G-60).** collector.mjs: `collectCounted` (preload marker + open grant, result stamped by the backstop) and `checkCollected(..., { grant })` rejecting unstamped or forged-stamp results; fixtures G-54 x3, MU-92 (the preload-only stamp and grant paths are mutated in g39: G54-M4/M5). `tool-binaries.json`: built-binary pins (path, sha256, source pin = tool-pins-v1.1.json), empty until a binary is built. Self-test 160 fixtures, 92/92 mutants.

- **Batch J2 (HoQ eeb0184f G-56, Quant OPEN-f1).** `verification/statistic/wave1-statistic.mjs` is THE wave-1 EBC statistic: exact BigInt laws (coupon DP over distinct counts with an exact 1e-12 complement tail, duplicates collision DP over m^b with the exact tail, adjacency generating function), exact §6.1 lumping, reductions that read public-call outcomes through an injected `next()` (no stream inside; the module imports nothing), Pearson X^2 and the A6 rule. `wave1-evidence.mjs` feeds it collector records (stamped, G-54); `verification/calibration/wave1-source.mjs` feeds it the labkit reference stream. The test binds both to the same module and function objects. The old calibration-only laws.mjs / wave1-entries.mjs / wave1-outcomes.mjs are removed (they remain at 93a3a0a).

## J4 (CTO batch J, HoQ G-57/G-58)

- `node tools/ci/j-calib-mutants.mjs`: calibration-harness and labkit-adapter mutants HM-29..35, 37, 39, 40.
  Each runs on a scratch copy with every binding digest re-pinned (results-j statistic/harness/adapter, H2
  adapter, test adapter pin), so only behavioural tests can kill it. Exit 0 iff baseline green and all killed.
- g39 G57-M3 (HM-24): the pin lookup without the real-path compare is killed by RW-symlink-renamed (a symlink
  named like the tool whose real file is a byte-identical unpinned copy named `sh`) and RW-unpinned-path.

## K3a (HoQ A9 fix 1+2: G-64 MAJOR, G-65)

- Counting authority: `verification/harness/evidence-launcher.mjs` `runCounted(runner)`. It starts the runner
  under the backstop preload with `ENTROPY_BACKSTOP_CHANNEL=1`, writes a fresh 32-byte secret to its stdin and
  reads fd 3. The backstop consumes the secret at preload (before runner code) and deletes the flag; only
  `reportEvidenceResult` (collector `reportCounted`) writes HMAC-SHA256 lines over id, n, content digest and grant
  token, and only for a result stamped inside an open grant. The launcher counts only verified lines and only
  if the run exits 0. A plain `node runner.mjs`, with or without a forged marker (HoQ A2/A3), counts nothing.
- Static ban: `tools/ci/marker-ban.mjs` (test/g64-marker-ban.test.mjs) flags any file outside the backstop and
  test/ that names the marker and defines or assigns a global property.
- G-65: the stamp stores a sha256 of `[id, n, records]`; every lookup recomputes it (HoQ A7 now refused).
- SUPERSEDED by K3g below: HoQ A11 showed this residual is an accepted-count forgery (/proc/self/mem steal of
  the HMAC key, 3 forged lines counted), in scope for G-64.
- g39: LW-* launcher cases; G64-M1..M4, G65-M1 killed. j-calib-mutants: MB-1, MB-2.

## K3g (HoQ A11: G-64 MAJOR, /proc/self/mem)

- Finding (reproduced, test/g64-proc-mem.test.mjs): any secret the guarded process holds is readable from its
  own /proc/self/mem. The A11 scan (test/fixtures/g64-proc-mem-steal.txt) forges lines that verify under a
  child-held key on this box (3 of about 6,700 candidates, the same count HoQ reported). So a key handed to the
  child can never be the authority.
- Design: there is NO secret. The launcher (parent) is the only counting authority, and it counts only what it
  holds and checks itself:
  (1) it runs `assertEvidenceRunReady` on its own tree before it spawns anything;
  (2) the runner gets fd 3 and `ENTROPY_BACKSTOP_CHANNEL=1`, and stdin is closed;
  (3) every fd-3 line must carry the full result (id, n, records). The launcher takes the K entry from its own
      K list (k-tests-v1.1.json or the caller's kTests, never from the line), re-runs the collector checks
      (n = number of records, record shape, n floor) and computes the content digest itself; any claimed n,
      digest, grant or MAC is ignored;
  (4) a digest counts once, and only if the run exits 0;
  (5) counted results are registered privately (`launcherCounted`, with the digest re-checked), and
      `evidenceStatistic` accepts nothing else. The A11 probe-B complete forger in a plain process still fools
      the in-process stamp check, but gets nothing past the statistic.
  The child-side stamp/grant (G-54/G-65) remains as honest-path hygiene only.
- Trust base: the launcher process and the repo code it imports before spawning. The runner is untrusted.
- Named residual R-G64-SRC: the launcher verifies what it received, not where the runner got it. A runner can
  deliver fabricated records of the right shape, as it always could by passing collectCounted a fabricated
  call. Closing this needs the trusted side (parent or helper) to make the engine's public calls itself once
  the engine exists (src is stubs). Until then the counted records are not bound to the engine.
- Named residual R-G64-SCALE: records travel through spawnSync (1 GiB buffer). A 10^9-outcome run needs a
  streaming channel with incremental checks before any counted run.
- Mutants:
  - g39: G64-M1 (trust a claimed n without records; killed by LW-forged-line and LW-proc-mem-steal), G64-M3
    (no parent re-check; LW-bad-records), G64-M5 (digest counted twice; LW-double-report), G64-M6 (K entry from
    the line; LW-own-k-entry), plus G64-M2, G64-M4, G65-M1.
  - j-calib: JL-1 (no parent readiness check), GM-6 (statistic trusts the in-process stamp).
