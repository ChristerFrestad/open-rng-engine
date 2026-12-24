// A25-8 T-Q (e5 J4): tqTrigger table cases and mutant kills M-A8-139/140/148/149. NOT RUN until the HoQ T-K slot.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, readFileSync, rmSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { pathToFileURL } from 'node:url';
import * as TQ from '../verification/harness/a25-8-tq.mjs';

const SRC = readFileSync(new URL('../verification/harness/a25-8-tq.mjs', import.meta.url), 'utf8');
const dir = mkdtempSync(join(tmpdir(), 'a25-8-tq-'));
test.after(() => { rmSync(dir, { recursive: true, force: true }); assert.equal(existsSync(dir), false); });

const minK = (M, ratio) => { for (let k = 1; k < 200; k++) if (M.tqTrigger({ k_ref: 0, H_ref: ratio, lambda_max: 0, runs: [{ entry: 'e', k, H: 1 }] }).primary.finding) return k; return null; };

// T-Q-BOUNDARY in exact rationals: H_ref = 19, H_run = 1 (integers, one unit), so pi = 1/20 exactly.
const boundary = (M) => [
  () => { const r = M.binomUpperExact(1, 1, 1, 19); assert.equal(r.num * 20n, r.den); },
  () => { const o = M.tqTrigger({ k_ref: 0, H_ref: 19, lambda_max: 1e3, runs: [{ entry: 'e', k: 1, H: 1 }] }); assert.equal(o.primary.exact, true); assert.equal(o.primary.finding, false); },
  () => { const o = M.tqTrigger({ k_ref: 0, H_ref: 19, lambda_max: 1e3, runs: [{ entry: 'e', k: 2, H: 1 }] }); assert.equal(o.primary.finding, true); },
  // Same boundary split across entries (pooled H_run = 1 + 1, H_ref = 38).
  () => { const o = M.tqTrigger({ k_ref: 0, H_ref: 38, lambda_max: 1e3, runs: [{ entry: 'a', k: 1, H: 1 }, { entry: 'b', k: 0, H: 1 }] }); assert.equal(o.primary.finding, false); },
  // Exact path agrees with the float path away from the boundary (k_ref 1, H 1:1, k_run 4 -> 6/32).
  () => { const o = M.tqTrigger({ k_ref: 1, H_ref: 1, lambda_max: 0, runs: [{ entry: 'a', k: 4, H: 1 }] }); assert.equal(o.primary.exact, true); assert.ok(Math.abs(o.primary.p - 6 / 32) < 1e-15); },
  () => { for (const [b, a, k] of [[1, 10, 32], [1, 2, 8], [1, 1, 5], [2, 1, 3], [19, 1, 2]]) { // H_ref/H_run = 0.1, 0.5, 1, 2, 19
    const fire = (kk) => M.tqTrigger({ k_ref: 0, H_ref: b, lambda_max: 1e3, runs: [{ entry: 'e', k: kk, H: a }] }).primary.finding;
    assert.equal(fire(k), true, `ratio ${b}/${a} k=${k}`); assert.equal(fire(k - 1), false, `ratio ${b}/${a} k=${k - 1}`); } },
];
const probes = (M) => [...boundary(M),
  // Quant §6.5 at k_ref = 0: 32, 8, 5, 3 for H_ref/H_run = 0.1, 0.5, 1, 2.
  () => { for (const [r, k] of [[0.1, 32], [0.5, 8], [1, 5], [2, 3]]) assert.equal(minK(M, r), k, `ratio ${r}`); },
  // Conditional binomial, not a plug-in: k_ref=1, H_ref=1, k_run=4, H_run=1 -> p = P(Binom(5, .5) >= 4) = 6/32.
  () => { const o = M.tqTrigger({ k_ref: 1, H_ref: 1, lambda_max: 0, runs: [{ entry: 'a', k: 4, H: 1 }] }); assert.ok(Math.abs(o.primary.p - 6 / 32) < 1e-12); assert.equal(o.primary.finding, false); },
  // Ceiling on each side of 0.05: P(Poisson(mu) >= 1) = 1 - e^-mu < .05 iff mu < -ln .95 = 0.051293...
  () => { const at = (lam) => M.tqTrigger({ k_ref: 0, H_ref: 1000, lambda_max: lam, runs: [{ entry: 'a', k: 1, H: 1 }] }).ceiling;
    assert.equal(at(0.0512).finding, true); assert.equal(at(0.0514).finding, false); },
  // The ceiling uses H_run, not H_ref.
  () => { const o = M.tqTrigger({ k_ref: 0, H_ref: 1e6, lambda_max: 0.01, runs: [{ entry: 'a', k: 3, H: 10 }] }); assert.ok(Math.abs(o.ceiling.p - TQ.poissonUpper(0.1, 3)) < 1e-12); },
  // Holm: one entry rejects, one doesn't; HOLD scope is that entry only when no pooled trigger fires.
  () => { const o = M.tqTrigger({ k_ref: 50, H_ref: 1000, lambda_max: 1e3, runs: [{ entry: 'hot', k: 12, H: 10 }, { entry: 'cold', k: 0, H: 1000 }] });
    assert.equal(o.primary.finding, false); assert.equal(o.ceiling.finding, false);
    assert.deepEqual(o.entries.map((e) => e.holm_reject), [true, false]); assert.equal(o.hold.all, false); assert.deepEqual(o.hold.entries, ['hot']); },
  // Holm is not skipped: a per-entry p just under .05 among E=2 does not reject (needs <= .025 first).
  () => { assert.deepEqual(TQ.holm([0.04, 0.9]), [false, false]); assert.deepEqual(M.holm([0.04, 0.9]), [false, false]); assert.deepEqual(M.holm([0.02, 0.04]), [true, true]); },
  // Holm at the call site: a per-entry p of 0.04 with E=2 must not reject (k=1, pi=0.04).
  () => { const o = M.tqTrigger({ k_ref: 0, H_ref: 24, lambda_max: 1e3, runs: [{ entry: 'mid', k: 1, H: 1 }, { entry: 'z', k: 0, H: 1 }] });
    assert.ok(Math.abs(o.entries[0].p - 0.04) < 1e-12); assert.equal(o.primary.finding, false); assert.deepEqual(o.entries.map((e) => e.holm_reject), [false, false]); assert.deepEqual(o.hold.entries, []); },
  // Pooled trigger: HOLD scope is every entry. (Build note B-12: the earlier probe used k 3+2 = 5 at H_ref/H_run = 0.5,
  // where Quant §6.5 needs k >= 8 (P(Binom(5, 2/3) = 5) = 0.13); k 5+4 = 9 gives (2/3)^9 = 0.026 < 0.05.)
  () => { const o = M.tqTrigger({ k_ref: 0, H_ref: 1, lambda_max: 1e3, runs: [{ entry: 'a', k: 5, H: 1 }, { entry: 'b', k: 4, H: 1 }] });
    assert.equal(o.primary.finding, true); assert.equal(o.hold.all, true); assert.deepEqual(o.hold.entries, ['a', 'b']); },
  // Never a void, never a cutoff change.
  () => { for (const k of [0, 1, 5, 50]) { const o = M.tqTrigger({ k_ref: 0, H_ref: 1, lambda_max: 0.001, runs: [{ entry: 'a', k, H: 5 }] }); assert.equal(o.void, false); assert.equal(o.cutoff_change, false); } },
  // Placeholders are refused (T-L at GO).
  () => { for (const p of TQ.PLACEHOLDERS) { assert.throws(() => M.tqTrigger({ k_ref: p, H_ref: 1, lambda_max: 1, runs: [{ entry: 'a', k: 0, H: 1 }] })); assert.throws(() => M.tqTrigger({ k_ref: 0, H_ref: 1, lambda_max: p, runs: [{ entry: 'a', k: 0, H: 1 }] })); } },
];
test('T-Q table cases pass', () => { for (const t of probes(TQ)) t(); });
test('T-Q-BOUNDARY (HoQ-R-TQ-BOUNDARY, Quant §6.7 17b73331): ratio 19, k_ref 0, exact rationals', () => { for (const t of boundary(TQ)) t(); });
test('T-Q exposure is summed from hb lines (fixture)', () => {
  const H = 3600000000000n; const b = 'b1';
  const hbs = [{ part: 1, t_mono_ns: 0n, boot_id: b, helper_live: true }, { part: 2, t_mono_ns: 0n, boot_id: b, helper_live: true },
    { part: 1, t_mono_ns: H, boot_id: b, helper_live: true }, { part: 2, t_mono_ns: H / 2n, boot_id: b, helper_live: false },
    { part: 2, t_mono_ns: H, boot_id: b, helper_live: true }, { part: 1, t_mono_ns: 0n, boot_id: 'b2', helper_live: true }, { part: 1, t_mono_ns: H, boot_id: 'b2', helper_live: true }];
  assert.ok(Math.abs(TQ.exposureFromHb(hbs) - 2) < 1e-12);
});

const MUTANTS = [
  ['M-A8-139', "const cond = (k, H) => binomUpper(k_ref + k, H / (H_ref + H), k);", "const cond = (k, H) => poissonUpper((k_ref / Math.max(H_ref, 1e-9)) * H, k);"],
  ['M-A8-140', "    void: false, cutoff_change: false });", "    void: all, cutoff_change: all });"],
  ['M-A8-148', "  const rej = holm(ps); // M-A8-148 anchor", "  const rej = ps.map((p) => p < ALPHA); // M-A8-148 anchor"],
  ['M-A8-158', "p.num * 20n < p.den : p < ALPHA; } // M-A8-158 anchor", "p.num * 20n <= p.den : p <= ALPHA; } // M-A8-158 anchor"],
  ['M-A8-149', "  const pCeil = poissonUpper(lam * H_run, k_run);", "  const pCeil = poissonUpper(lam * H_ref, k_run);"],
];
for (const [id, find, repl] of MUTANTS) test(`${id} is killed`, async () => {
  assert.equal(SRC.split(find).length - 1, 1, `${id}: anchor must occur exactly once`);
  const f = join(dir, `${id}.mjs`); writeFileSync(f, SRC.replace(find, repl));
  const M = await import(pathToFileURL(f).href); let killed = false;
  for (const t of probes(M)) { try { t(); } catch { killed = true; } }
  assert.equal(killed, true, `${id} survived`);
});
