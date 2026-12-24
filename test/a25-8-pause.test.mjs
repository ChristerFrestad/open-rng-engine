// A25-8 build (t1849u): e5.4 T-PAUSE (a)–(j) through the clock seam, on a live (fake) helper that is silent for 3 s.
// mono and wall are real clocks plus test offsets; the offsets jump while the helper is live.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, mkdirSync, rmSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import * as E from './fixtures/a25-8-sup-env.mjs';
import { runSession as RUN0, pauseTick, PAUSE_RULE, TIMING } from '../verification/harness/a25-8-supervisor.mjs';
import { KINDS } from '../verification/harness/a25-8-events.mjs';
import { kRefH, samplesFromEvents, partHours } from '../verification/harness/a25-8-tk.mjs';
import { eventsView } from '../verification/ops/a25-8-resume-watchdog.mjs';
import { readEvents } from '../verification/ops/a25-8-tk-launch.mjs';
import { l2Check } from '../verification/ops/a25-8-l2-watch.mjs';
import { reviewIntervals } from '../verification/harness/a25-8-tk.mjs';

// CoS 04:39: test scratch lives in a per-file mkdtemp under os.tmpdir(), never under the repo root (B8 walk race, r8-npmtest-1)
const SCR = mkdtempSync(join(tmpdir(), 'rng-a25-8-pause-'));
process.on('exit', () => { try { rmSync(SCR, { recursive: true, force: true }); } catch { /* best effort */ } });
const S = 1000000000n, MIN = 60n * S, H2 = 7200n * S;
const PLAN = { M: 3000, N: 2, S: 2, B: 32, workers: 1 };

// steps: [[delay_ms after the slow spawn, dMonoNs (bigint), dWallMs]]
// FLAKE-PAUSE65: gate: the helper is silent until release() (fault 'gate:<path>'), not a 3 s sleep; it writes <gate>.up once
// running (backstop loaded and proved, so a kill cannot race the child's startup).
// atUp: [dMonoNs, dWallMs] applied in one step once the helper is up, so the next tick sees it whatever the timing.
// onReview(step, release) runs inside the emit of the first review clock-gap line, i.e. after that tick read its clocks.
// ticks: a queue of [dMonoNs, dWallMs] or 'release', one entry per tick boundary once the helper is up (test-harness per-tick
// hook, CoS 07:43): the supervisor reads ctx.tickMs right after a tick and before arming the next, so a getter on it runs
// between ticks; each tick therefore observes at most one step, whatever the event-loop timing.
async function session({ d, steps = [], slow = true, boot = 'boot-1', onCtx, runSession = RUN, atUp, onReview, gate = false, ticks, witness } = {}) {
  const plan = E.a8Plan(PLAN);
  let mOff = 0n, wOff = 0;
  const gp = join(d, 'gate'); const release = () => { try { writeFileSync(gp, ''); } catch { /* scratch already removed */ } };
  const base = E.fakeSpawnPart(plan.run_id, { faults: gate ? { 1: `gate:${gp}` } : slow ? { 1: 'slow' } : {} });
  let n = 0;
  const spawnPart = (...a) => {
    n += 1;
    if (n === 1) { for (const [t, dm, dw] of steps) setTimeout(() => { mOff += dm; wOff += dw; }, t); if (atUp) { const iv = setInterval(() => { if (existsSync(`${gp}.up`)) { clearInterval(iv); mOff += atUp[0]; wOff += atUp[1]; } }, 5); } }
    return base(...a);
  };
  const step = (dm, dw) => { mOff += dm; wOff += dw; };
  if (ticks) {
    const q = [...ticks]; const inner0 = onCtx;
    onCtx = (ctx) => {
      inner0?.(ctx); const ms = ctx.tickMs;
      Object.defineProperty(ctx, 'tickMs', { configurable: true, enumerable: true, get() {
        if (q.length && existsSync(`${gp}.up`)) {
          const x = q.shift(); if (x === 'release') release(); else step(x[0], x[1]);
        }
        return ms;
      } });
    };
  }
  if (onReview) {
    const inner = onCtx; let fired = false;
    onCtx = (ctx) => { inner?.(ctx); const em = ctx.emit; ctx.emit = (o, ...x) => { const r = em(o, ...x); if (!fired && o?.kind === 'clock-gap' && o.class === 'review') { fired = true; onReview(step, release); } return r; }; };
  }
  try {
  const r = await runSession({ plan, runDir: join(d, 'run'), mirrorDir: join(d, 'run', 'mirror'), key: E.KEY, grant: E.grantView(), expect: E.expect(), helperExpect: E.helperExpect(), consumersFor: E.consumersFor, kTests: E.K, binding: E.binding, tickMs: 20, onCtx,
    seams: E.seams({ boot: () => boot, spawnPart, mono: () => process.hrtime.bigint() + mOff, wall: () => Date.now() + wOff, ...(witness !== undefined ? { pauseWitness: witness } : {}) }) });
  return r;
  } finally { if (gate) release(); }
}
const ev = (d) => readdirSync(join(d, 'run', 'run')).filter((f) => f.startsWith('EVENTS.s')).sort().flatMap((f) => readFileSync(join(d, 'run', 'run', f), 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l.split('\t')[0])));
const kinds = (d, k) => ev(d).filter((o) => o.kind === k);
let RUN = RUN0;
const CASES = {};
const reg = (name, fn) => { const id = name.match(/\((\w+'?)\)/)[1]; CASES[id] = fn; test(name, () => fn()); };
const fresh = () => mkdtempSync(join(SCR, 'p-'));
// R18 F2 (CoS 20:15 CET): a tick gap > 30 s is a host pause, so silence is now accrued in ticks of <= 29 s (running time).
const T29 = [29n * S, 29000];
const silent = (n) => Array.from({ length: n }, () => T29);

reg('T-PAUSE (a) dw +2 h, dm 0: one pure clock-gap, no re-arm/HFR/FINDING/discard, the run completes', async () => {
  const d = fresh(); const r = await session({ d, steps: [[300, 0n, 7200000]] });
  assert.equal(r.status, 'complete', JSON.stringify(r));
  const g = kinds(d, 'clock-gap'); assert.equal(g.length, 1); assert.equal(g[0].class, 'pure');
  assert.equal(kinds(d, 'hold-for-review').length, 0); assert.equal(kinds(d, 'finding').length, 0); assert.equal(kinds(d, 'discard').length, 0);
  assert.equal(reviewIntervals(ev(d)).length, 0, 'a pure tick gives no exclusion interval (M-A8-173; see also the T-K report tests)');
});

reg("T-PAUSE (a') dw -5 s, dm 0: one pure clock-gap with a negative wall delta, the run completes", async () => {
  const d = fresh(); const r = await session({ d, steps: [[300, 0n, -5000]] });
  assert.equal(r.status, 'complete');
  const g = kinds(d, 'clock-gap'); assert.equal(g.length, 1); assert.equal(g[0].class, 'pure'); assert.ok(Number(g[0].wall_delta_ms) < 0);
});

for (const [name, dm, dw] of [['(b) dw +2 h, dm +2 h', H2, 7200000], ['(c) dm +2 h, dw 0', H2, 0]]) {
  reg(`T-PAUSE ${name}: review clock-gap + HOLD-FOR-REVIEW, no FINDING/discard, the segment commits, nothing new starts`, async () => {
    const d = fresh(); const r = await session({ d, steps: [[300, dm, dw]] });
    assert.equal(r.status, 'hold-for-review', JSON.stringify(r));
    const g = kinds(d, 'clock-gap'); assert.equal(g.length, 1); assert.equal(g[0].class, 'review');
    assert.equal(kinds(d, 'hold-for-review').length, 1); assert.equal(kinds(d, 'finding').length, 0); assert.equal(kinds(d, 'discard').length, 0);
    assert.equal(typeof kinds(d, 'hold-for-review')[0].why, 'string'); assert.match(kinds(d, 'hold-for-review')[0].why, /review clock-gap/);
    const pz = kinds(d, 'pause'); assert.equal(pz.length, 1, 'R18 F2: the tick gap is also a PAUSE line'); assert.equal(pz[0].cap, 'single'); assert.deepEqual(pz[0].extended, [], 'dm >= G: case 2 re-arms, no extension');
    const e = ev(d); const gi = e.findIndex((o) => o.kind === 'clock-gap');
    assert.ok(e.slice(gi).some((o) => o.kind === 'commit'), 'the in-flight segment commits (re-armed, no timeout on the review tick)');
    assert.deepEqual(e.slice(gi).filter((o) => o.kind === 'spawn').map((o) => [o.part, o.seg]), [[0, 0]], 'only the in-flight segment (its spawn line is written at H); no new segment or part after HOLD-FOR-REVIEW (B-1)');
  });
}

// FLAKE-PAUSE65 (CoS 06:55): the two offsets used to be wall-scheduled (200 / 500 ms); an event-loop stall over that
// window let one tick see both (one 961 s review gap -> re-arm, the helper later speaks -> hold-for-review, r9-npmtest-2).
// Now the +11 min lands once the helper is up, the +301 s inside the review tick's clock-gap emit, and the helper is gated silent.
reg('T-PAUSE (d)/(e) review then the helper stays silent past W after the re-arm: HFR, then FINDING + HOLD', async () => {
  const d = fresh();
  // R18 F2: after the 11 min review gap the helper stays silent for 11 x 29 s = 319 s of running time (> W); a single
  // +301 s jump would now be a pause (deadline extended). 'release' only matters if the product never escalates (M-A8-175p).
  const r = await session({ d, gate: true, ticks: [[61n * MIN, 3660000], ...silent(11), 'release'] }); // E-R18-3 (3): a review gap is now > 3600 s
  assert.equal(r.status, 'hold', JSON.stringify(r));
  const e = ev(d);
  const g = e.filter((o) => o.kind === 'clock-gap'); assert.equal(g.length, 1); assert.equal(g[0].class, 'review');
  const iH = e.findIndex((o) => o.kind === 'hold-for-review'), iF = e.findIndex((o) => o.kind === 'finding' && o.cause === 'watchdog-timeout');
  assert.ok(iH >= 0 && iF > iH, 'HFR first, then watchdog FINDING');
});

reg("T-PAUSE (d') both jumps seen by ONE tick (the r9-npmtest-2 interleaving): one 961 s review gap, re-arm, the helper speaks within W, hold-for-review", async () => {
  const d = fresh();
  const r = await session({ d, gate: true, atUp: [61n * MIN + 301n * S, 3961000], onReview: (_s, release) => release() });
  assert.equal(r.status, 'hold-for-review', JSON.stringify(r));
  const g = kinds(d, 'clock-gap'); assert.equal(g.length, 1); assert.equal(g[0].class, 'review'); assert.ok(Number(g[0].mono_delta_ms) >= 3961000);
  assert.equal(kinds(d, 'finding').length, 0, 'one gap = one suspend: the re-arm is the liveness origin and the helper spoke after it');
});

// R18 F2 (CoS 20:15 CET) supersedes the old (f) 'dm +6 min => FINDING' (C1 band): a 6 min supervisor tick gap is a host
// pause and the helper's deadline is extended (no FINDING). CoS 20:30: the run's wall time is < 10 h, so the cumulative cap
// is not evaluated (6 min is > 50 % of a few seconds of run wall) and the run completes: the below side of the 10 h floor.
reg('T-PAUSE (f) dm +6 min (in [W, G)) early in a run: a PAUSE line, deadline extended, no cap before 10 h of run wall, completes', async () => {
  const d = fresh(); const r = await session({ d, gate: true, ticks: [[6n * MIN, 360000], 'release'] });
  assert.equal(r.status, 'complete', JSON.stringify(r));
  assert.equal(kinds(d, 'clock-gap').length, 0);
  const pz = kinds(d, 'pause'); assert.equal(pz.length, 1); assert.equal(pz[0].cap, null); assert.equal(pz[0].extended.length, 1);
  assert.ok(pz[0].gap_ms >= 360000 && pz[0].wall_gap_ms >= 360000);
  assert.ok(pz[0].run_wall_ms < PAUSE_RULE.cum_min_run_wall_s * 1000 && pz[0].cum_pause_ms > PAUSE_RULE.cum_frac * pz[0].run_wall_ms, 'over the cap fraction, but under the 10 h floor');
  assert.equal(kinds(d, 'hold-for-review').length, 0); assert.equal(kinds(d, 'finding').length, 0);
});

reg('T-PAUSE (g) dm < 0 (mono steps back between two ticks): FINDING + HOLD, cause clock-mono-back', async () => {
  // the seam is real mono + offset, so the step must exceed one tick interval (20 ms) to give dm < 0 on the tick
  const d = fresh(); const r = await session({ d, steps: [[300, -1000000000n, 0]] });
  assert.equal(r.status, 'hold');
  assert.ok(kinds(d, 'finding').some((o) => o.cause === 'clock-mono-back'));
});

reg('T-PAUSE (h) four pure gaps in one part: the 4th sets HOLD-FOR-REVIEW (C3)', async () => {
  // FLAKE-PAUSE65 (CoS 07:43): one wall step per tick boundary (was setTimeouts at 200/500/800/1100 ms; a stall merged two
  // pure gaps into one, so only 3 lines and no C3). The helper speaks only after the 4th gap was classified.
  const d = fresh(); const r = await session({ d, gate: true, ticks: [[0n, 7200000], [0n, 7200000], [0n, 7200000], [0n, 7200000], 'release'] });
  assert.equal(r.status, 'hold-for-review', JSON.stringify(r));
  const g = kinds(d, 'clock-gap'); assert.equal(g.length, 4); assert.ok(g.every((x) => x.class === 'pure'));
  const h = kinds(d, 'hold-for-review'); assert.equal(h.length, 1); assert.deepEqual(h[0].clock_gap_seqs, [g[3].seq]);
  assert.equal(typeof h[0].why, 'string'); assert.match(h[0].why, /C3 cap/);
});

reg("T-PAUSE (h') three pure, then a review 4th: HFR, re-arm, a helper still silent W later is FINDING + HOLD", async () => {
  // FLAKE-PAUSE65: per-tick steps (a stall merged the review +2 h and the +301 s into one review gap -> hold-for-review).
  // 'release' after the 11 x 29 s silent ticks (R18 F2: was one +301 s jump, now a pause) only matters if no timeout fired (M-A8-175q).
  const d = fresh(); const r = await session({ d, gate: true, ticks: [[0n, 7200000], [0n, 7200000], [0n, 7200000], [H2, 7200000], ...silent(11), 'release'] });
  assert.equal(r.status, 'hold', JSON.stringify(r));
  const g = kinds(d, 'clock-gap'); assert.equal(g.length, 4); assert.equal(g[3].class, 'review');
  assert.ok(kinds(d, 'hold-for-review').length >= 1);
  assert.ok(kinds(d, 'finding').some((o) => o.cause === 'watchdog-timeout'));
});

reg('T-PAUSE (i) silent 4 min mono, a pure tick, still silent: FINDING when mono staleness reaches W (no re-arm)', async () => {
  // FLAKE-PAUSE65: per-tick steps. R18 F2: the silence is 9 x 29 s = 261 s, a pure tick, then 2 x 29 s (319 s > W).
  const d = fresh(); const r = await session({ d, gate: true, ticks: [...silent(9), [0n, 7200000], ...silent(2), 'release'] });
  assert.equal(r.status, 'hold', JSON.stringify(r));
  assert.equal(kinds(d, 'clock-gap').filter((g) => g.class === 'pure').length, 1);
  assert.ok(kinds(d, 'finding').some((o) => o.cause === 'watchdog-timeout'));
  assert.equal(kinds(d, 'pause').length, 0, 'no supervisor tick gap > 30 s: no pause');
});

// ---------------- R18 F2 (CoS 20:15 CET; DIAG-R17 host VM pause) ----------------
// (k): an injected supervisor tick gap within the caps extends the in-flight deadline and writes a MACed PAUSE line. Without
// the extension the helper would be stale 261 + 61 = 322 s > W. The pure +2 h wall step first gives the run a 2 h wall time.
reg('T-PAUSE (k) R18 F2: an injected 61 s tick gap within the caps extends the deadline, writes PAUSE, the run completes', async () => {
  const d = fresh(); const r = await session({ d, gate: true, ticks: [[0n, 7200000], ...silent(9), [61n * S, 61000], T29, 'release'] });
  assert.equal(r.status, 'complete', JSON.stringify(r));
  const pz = kinds(d, 'pause'); assert.equal(pz.length, 1);
  const p = pz[0];
  assert.equal(p.cap, null); assert.equal(p.extended.length, 1); assert.deepEqual(p.extended, p.parts);
  assert.ok(p.gap_ms >= 61000 && p.gap_ms < 62000, String(p.gap_ms));
  assert.equal(BigInt(p.end_mono_ns) - BigInt(p.start_mono_ns), BigInt(p.gap_ms) * 1000000n + (BigInt(p.end_mono_ns) - BigInt(p.start_mono_ns)) % 1000000n);
  assert.equal(p.end_wall_ms - p.start_wall_ms, p.wall_gap_ms); assert.equal(p.t_wall_ms, p.end_wall_ms);
  assert.ok(p.run_wall_ms > 7200000 && p.cum_pause_ms === p.gap_ms);
  assert.equal(kinds(d, 'finding').length, 0); assert.equal(kinds(d, 'hold-for-review').length, 0);
  // the MAC chain covers it: the next session's readLog verifies every line (the tamper case is in the readers test)
  const r2 = await session({ d, slow: false }); assert.deepEqual([r2.status, r2.why], ['refused', 'complete'], JSON.stringify(r2)); // read + verified, then 'already complete'
});

// ---------------- E-R18-3 (CoS 23:15 CET; CONTROL-RESULT-16) ----------------
// (o): a single 700 s VM pause (in G..3600 s) after 261 s of silence: auto-extended, PAUSE review_band, no review, completes.
reg('T-PAUSE (o) E-R18-3 (3): a single 700 s pause (600-3600 s) is auto-extended and logged review_band, no HFR, completes', async () => {
  const d = fresh(); const r = await session({ d, gate: true, ticks: [[0n, 7200000], ...silent(9), [700n * S, 700000], T29, 'release'] });
  assert.equal(r.status, 'complete', JSON.stringify(r));
  const pz = kinds(d, 'pause'); assert.equal(pz.length, 1); assert.equal(pz[0].review_band, true); assert.equal(pz[0].cap, null); assert.deepEqual(pz[0].extended, pz[0].parts);
  assert.equal(kinds(d, 'clock-gap').filter((g) => g.class === 'review').length, 0); assert.equal(kinds(d, 'hold-for-review').length, 0); assert.equal(kinds(d, 'finding').length, 0);
});
// (o2): just under the edge (3599 s + the real tick interval; an injected 3600 s step plus the real ~20 ms tick is > 3600 s,
// i.e. the (p) side): still auto-extended.
reg('T-PAUSE (o2) E-R18-3 (3): a single 3599 s pause (just under the > 3600 s cap) is still auto-extended', async () => {
  const d = fresh(); const r = await session({ d, gate: true, ticks: [[0n, 7200000], [3599n * S, 3599000], T29, 'release'] });
  assert.equal(r.status, 'complete', JSON.stringify(r));
  const pz = kinds(d, 'pause'); assert.equal(pz.length, 1); assert.equal(pz[0].review_band, true); assert.equal(pz[0].cap, null);
});
// (p): 3601 s: case 2 review + HOLD-FOR-REVIEW (single cap), not extended.
reg('T-PAUSE (p) E-R18-3 (3): a single pause > 3600 s (3601 s) goes to review: review clock-gap + HOLD-FOR-REVIEW', async () => {
  const d = fresh(); const r = await session({ d, gate: true, ticks: [[0n, 7200000], [3601n * S, 3601000], 'release'] });
  assert.equal(r.status, 'hold-for-review', JSON.stringify(r));
  const pz = kinds(d, 'pause'); assert.equal(pz.length, 1); assert.equal(pz[0].cap, 'single'); assert.equal(pz[0].review_band, false); assert.deepEqual(pz[0].extended, []);
  assert.equal(kinds(d, 'clock-gap').filter((g) => g.class === 'review').length, 1);
});
// (q): the (k) timeline, but the witness heartbeat saw no gap: a supervisor stall, NOT discounted -> 261 + 61 s > W -> FINDING.
reg('T-PAUSE (q) E-R18-3 (4): a 61 s tick gap with no witness heartbeat gap is a STALL, not discounted: FINDING + HOLD', async () => {
  const d = fresh(); const r = await session({ d, gate: true, witness: () => 0, ticks: [[0n, 7200000], ...silent(9), [61n * S, 61000], T29, 'release'] });
  assert.equal(r.status, 'hold', JSON.stringify(r));
  assert.equal(kinds(d, 'pause').length, 0); const st = kinds(d, 'stall'); assert.equal(st.length, 1); assert.equal(st[0].witness, 'no-matching-gap'); assert.ok(st[0].gap_ms >= 61000);
  assert.ok(kinds(d, 'finding').some((o) => o.cause === 'watchdog-timeout'));
});
// (q2): no witness seam at all: fail-closed, the same stall.
reg('T-PAUSE (q2) E-R18-3 (4): no witness seam = every tick gap is a STALL (fail-closed)', async () => {
  const d = fresh(); const r = await session({ d, gate: true, witness: null, ticks: [[0n, 7200000], ...silent(9), [61n * S, 61000], T29, 'release'] });
  assert.equal(r.status, 'hold', JSON.stringify(r)); assert.equal(kinds(d, 'stall')[0].witness, 'no-witness'); assert.equal(kinds(d, 'pause').length, 0);
});
// (r): a 700 s stall (no witness gap) counts as silence as before: e5.4 case 2 review + HOLD-FOR-REVIEW.
reg('T-PAUSE (r) E-R18-3 (4): a 700 s tick gap with no witness gap is a STALL and reviews as before (case 2)', async () => {
  const d = fresh(); const r = await session({ d, gate: true, witness: () => 0, ticks: [[0n, 7200000], [700n * S, 700000], 'release'] });
  assert.equal(r.status, 'hold-for-review', JSON.stringify(r)); assert.equal(kinds(d, 'stall').length, 1); assert.equal(kinds(d, 'pause').length, 0);
  assert.equal(kinds(d, 'clock-gap').filter((g) => g.class === 'review').length, 1);
});

// (s): O-R17-5: a 700 s mono gap with no wall movement is not the VM-pause shape: no auto-extension, case 2 review.
reg('T-PAUSE (s) R17 O-R17-5: a 700 s mono gap whose wall clock did not move goes to review (no band auto-extension)', async () => {
  const d = fresh(); const r = await session({ d, gate: true, ticks: [[0n, 7200000], [700n * S, 0], 'release'] });
  assert.equal(r.status, 'hold-for-review', JSON.stringify(r));
  const pz = kinds(d, 'pause'); assert.equal(pz.length, 1); assert.equal(pz[0].wall_agrees, false); assert.equal(pz[0].review_band, false); assert.deepEqual(pz[0].extended, []);
  assert.equal(kinds(d, 'clock-gap').filter((g) => g.class === 'review').length, 1);
});
// (t)/(t2): R18-A finding 3 (CoS 02:55 CET): a VM fork inside a >= 600 s pause moves the wall clock past mono; a wall
// excess explained by a NEW kmsg fork line (seq above the session-start one) is tolerated and logged, no false review.
const forkWitness = (seqs) => { let i = 0; const f = (a, b) => Number((BigInt(b) - BigInt(a)) / 1000000n); f.forkSeq = () => seqs[Math.min(i++, seqs.length - 1)]; return f; };
reg('T-PAUSE (t) R18-A: a VM fork inside a 700 s pause (wall +60 s, new fork line) is auto-extended with fork_tolerated logged, no review', async () => {
  const d = fresh(); const r = await session({ d, gate: true, witness: forkWitness([5, 6]), ticks: [[0n, 7200000], ...silent(9), [700n * S, 760000], T29, 'release'] });
  assert.equal(r.status, 'complete', JSON.stringify(r));
  const pz = kinds(d, 'pause'); assert.equal(pz.length, 1); assert.equal(pz[0].review_band, true); assert.equal(pz[0].wall_agrees, false); assert.deepEqual(pz[0].fork_tolerated, { fork_seq: 6, prev_fork_seq: 5 }); assert.deepEqual(pz[0].extended, pz[0].parts);
  assert.equal(kinds(d, 'clock-gap').filter((g) => g.class === 'review').length, 0); assert.equal(kinds(d, 'hold-for-review').length, 0);
});
reg('T-PAUSE (t2) R18-A: the same wall excess WITHOUT a new fork line (same seq) still goes to review; a wall SHORTFALL is never fork-tolerated', async () => {
  const d = fresh(); const r = await session({ d, gate: true, witness: forkWitness([5, 5]), ticks: [[0n, 7200000], [700n * S, 760000], 'release'] });
  assert.equal(r.status, 'hold-for-review', JSON.stringify(r)); assert.equal(kinds(d, 'pause')[0].fork_tolerated, undefined);
  const d2 = fresh(); const r2 = await session({ d: d2, gate: true, witness: forkWitness([5, 9]), ticks: [[0n, 7200000], [700n * S, 0], 'release'] });
  assert.equal(r2.status, 'hold-for-review', JSON.stringify(r2)); assert.equal(kinds(d2, 'pause')[0].fork_tolerated, undefined);
});
// (q3): R17-B: the witness returns null (no tick after the gap end within its wait): a stall 'no-tick', not discounted.
reg('T-PAUSE (q3) R17-B: a witness with no tick after the gap end (null) is a STALL no-tick, not discounted: FINDING + HOLD', async () => {
  const d = fresh(); const r = await session({ d, gate: true, witness: () => null, ticks: [[0n, 7200000], ...silent(9), [61n * S, 61000], T29, 'release'] });
  assert.equal(r.status, 'hold', JSON.stringify(r)); assert.equal(kinds(d, 'stall')[0].witness, 'no-tick'); assert.equal(kinds(d, 'pause').length, 0);
});

// (m): a real hang with NO supervisor tick gap (every tick <= 29 s) still times out at W of running time.
reg('T-PAUSE (m) R18 F2: a real helper hang with no tick gap (11 x 29 s) is still the watchdog FINDING + HOLD', async () => {
  const d = fresh(); const r = await session({ d, gate: true, ticks: [[0n, 7200000], ...silent(11), 'release'] });
  assert.equal(r.status, 'hold', JSON.stringify(r));
  assert.equal(kinds(d, 'pause').length, 0);
  assert.ok(kinds(d, 'finding').some((o) => o.cause === 'watchdog-timeout'));
});

// (n)/(n2): past the 10 h floor (a pure +10 h wall step), 599 s pauses (each < G, so each only extends). After k pauses the
// run wall is 36000 + 599 k s and the total 599 k s: the total passes 50 % of the run wall at k = 61 (60: 35940 s <= 35970 s).
// (n): 61 pauses => the 61st is the cumulative cap => HOLD-FOR-REVIEW (above 50 %; E-R18-2); (n2): 60 pauses => none (below 50 %).
const P599 = [599n * S, 599000];
reg('T-PAUSE (n) E-R18-2: run wall >= 10 h, cumulative pauses > 50 % of it => HOLD-FOR-REVIEW (not a silent extension)', async () => {
  const d = fresh(); const r = await session({ d, gate: true, ticks: [[0n, 36000000], ...Array.from({ length: 61 }, () => P599), 'release'] });
  assert.equal(r.status, 'hold-for-review', JSON.stringify(r));
  const pz = kinds(d, 'pause'); assert.equal(pz.length, 61);
  assert.deepEqual(pz.map((p) => p.cap), [...Array(60).fill(null), 'cumulative']);
  assert.ok(pz.every((p) => p.run_wall_ms >= PAUSE_RULE.cum_min_run_wall_s * 1000));
  assert.ok(pz[60].cum_pause_ms > PAUSE_RULE.cum_frac * pz[60].run_wall_ms && pz[59].cum_pause_ms <= PAUSE_RULE.cum_frac * pz[59].run_wall_ms);
  assert.deepEqual(kinds(d, 'hold-for-review').map((h) => h.clock_gap_seqs), [[pz[60].seq]]);
  assert.match(kinds(d, 'hold-for-review')[0].why, /pause cap cumulative/);
  assert.equal(kinds(d, 'finding').length, 0, 'every pause extended the deadline');
});
reg('T-PAUSE (n2) E-R18-2: run wall >= 10 h, cumulative pauses at 49.97 % (60 x 599 s) => no cap, the run completes', async () => {
  const d = fresh(); const r = await session({ d, gate: true, ticks: [[0n, 36000000], ...Array.from({ length: 60 }, () => P599), 'release'] });
  assert.equal(r.status, 'complete', JSON.stringify(r));
  const pz = kinds(d, 'pause'); assert.equal(pz.length, 60); assert.ok(pz.every((p) => p.cap === null));
  assert.ok(pz[59].cum_pause_ms > 0.49 * pz[59].run_wall_ms && pz[59].cum_pause_ms <= PAUSE_RULE.cum_frac * pz[59].run_wall_ms, 'just under 50 %');
  assert.equal(kinds(d, 'hold-for-review').length, 0); assert.equal(kinds(d, 'finding').length, 0);
});

test('R18 F2 pauseTick unit: extension by the gap (never past now), single cap, cumulative cap, cap deferred to case 2', () => {
  const mk = (live, cum = 0, start = 0) => { const out = []; const ctx = { session: 1, seams: { pauseWitness: (a, b) => Number((b - a) / 1000000n) }, live, pause: { cum_ms: cum, run_start_wall_ms: start }, hfr: null, emit: (o) => { out.push(o); return { ...o, seq: out.length }; } }; return { ctx, out }; };
  const l1 = { lastMono: 100n * S }, l2 = { lastMono: 10n * S };
  { const { ctx, out } = mk(new Map([['a', l1], ['b', l2]]), 0, 0);
    const m = 200n * S; const o = pauseTick(ctx, 60n * S, 60000, m, 10_000_000, true);
    assert.equal(o.cap, null); assert.equal(l1.lastMono, 160n * S); assert.equal(l2.lastMono, 70n * S); assert.equal(out.filter((x) => x.kind === 'hold-for-review').length, 0);
    assert.equal(ctx.pause.cum_ms, 60000); }
  { const l = { lastMono: 199n * S }; const { ctx } = mk(new Map([['a', l]]), 0, 0); pauseTick(ctx, 60n * S, 60000, 200n * S, 10_000_000, true); assert.equal(l.lastMono, 200n * S, 'never past now'); }
  { const { ctx, out } = mk(new Map(), 0, 0); const o = pauseTick(ctx, 3601n * S, 3601000, 9000n * S, 1e9, true); assert.equal(o.cap, 'single'); assert.deepEqual(out.at(-1).clock_gap_seqs, [1]); assert.match(out.at(-1).why, /pause cap single/); }
  { const { ctx, out } = mk(new Map(), 0, 0); const o = pauseTick(ctx, 3601n * S, 3601000, 9000n * S, 1e9, false); assert.equal(o.cap, 'single'); assert.equal(out.length, 1, 'dm >= G: case 2 sets the HOLD-FOR-REVIEW'); }
  // CoS 20:30 10 h floor, both sides: a cumulative total over 50 % is no cap 1 ms before 10 h of run wall, a cap at 10 h
  { const { ctx, out } = mk(new Map(), 18_000_000, 0); const o = pauseTick(ctx, 51n * S, 51000, 99000n * S, 35_999_999, true); assert.equal(o.cap, null); assert.equal(out.length, 1); }
  { const { ctx, out } = mk(new Map(), 18_000_000, 0); const o = pauseTick(ctx, 51n * S, 51000, 99000n * S, 36_000_000, true); assert.equal(o.cap, 'cumulative'); assert.equal(out.at(-1).kind, 'hold-for-review'); }
  // E-R18-2 50 % boundary at the floor: total exactly 50 % is no cap (strictly greater), 1 ms more is
  { const { ctx } = mk(new Map(), 17_949_000, 0); assert.equal(pauseTick(ctx, 51n * S, 51000, 99000n * S, 36_000_000, true).cap, null); }
  { const { ctx } = mk(new Map(), 17_949_001, 0); assert.equal(pauseTick(ctx, 51n * S, 51000, 99000n * S, 36_000_000, true).cap, 'cumulative'); }
  { const { ctx } = mk(new Map(), 0, 0); assert.equal(pauseTick(ctx, 3601n * S, 3601000, 9000n * S, 3_601_000, true).cap, 'single', 'the single cap applies before 10 h'); }
  assert.deepEqual(TIMING, { tick_s: 5, watch_w_s: 300, gap_g_s: 600, slack_s: 30, back_s: 1, hb_interval_s: 60 }, 'TIMING (plan-pinned) unchanged');
  assert.deepEqual({ ...PAUSE_RULE }, { tick_gap_s: 30, single_cap_s: 3600, cum_frac: 0.5, cum_min_run_wall_s: 36000, witness_frac: 0.5, band_wall_tol_ms: 5000 });
  // R17-B: a witness that did not tick after the gap end (null) is a stall 'no-tick', not discounted
  { const l = { lastMono: 100n * S }; const { ctx, out } = mk(new Map([['a', l]]), 0, 0); ctx.seams.pauseWitness = () => null; assert.equal(pauseTick(ctx, 61n * S, 61000, 200n * S, 1e9, true).kind, 'stall'); assert.equal(out.at(-1).witness, 'no-tick'); assert.equal(l.lastMono, 100n * S); }
  { const { ctx, out } = mk(new Map(), 0, 0); pauseTick(ctx, 700n * S, 700000, 9000n * S, 1e9, true); assert.equal(out.at(-1).wall_agrees, true); pauseTick(ctx, 700n * S, 0, 9000n * S, 1e9, true); assert.equal(out.at(-1).wall_agrees, false); }
  // E-R18-3 (3)/(4) unit: review_band on G..3600 s when extended; a gap the witness did not see (or no witness) is a stall
  { const { ctx } = mk(new Map(), 0, 0); const o = pauseTick(ctx, 700n * S, 700000, 9000n * S, 1e9, true); assert.equal(o.kind, 'pause'); assert.equal(o.review_band, true); assert.equal(o.cap, null); }
  { const { ctx } = mk(new Map(), 0, 0); assert.equal(pauseTick(ctx, 599n * S, 599000, 9000n * S, 1e9, true).review_band, false); }
  { const l = { lastMono: 100n * S }; const { ctx, out } = mk(new Map([['a', l]]), 0, 0); ctx.seams.pauseWitness = () => 30499;
    const o = pauseTick(ctx, 61n * S, 61000, 200n * S, 1e9, true); assert.equal(o.kind, 'stall'); assert.equal(l.lastMono, 100n * S, 'a stall is not discounted');
    assert.equal(ctx.pause.cum_ms, 0); assert.equal(out.at(-1).witness, 'no-matching-gap'); assert.equal(out.at(-1).witness_gap_ms, 30499); }
  { const l = { lastMono: 100n * S }; const { ctx } = mk(new Map([['a', l]]), 0, 0); ctx.seams.pauseWitness = () => 30500; assert.equal(pauseTick(ctx, 61n * S, 61000, 200n * S, 1e9, true).kind, 'pause', 'witness >= 50 % of the gap'); assert.equal(l.lastMono, 161n * S); }
  { const l = { lastMono: 100n * S }; const { ctx, out } = mk(new Map([['a', l]]), 0, 0); delete ctx.seams.pauseWitness; assert.equal(pauseTick(ctx, 61n * S, 61000, 200n * S, 1e9, true).kind, 'stall'); assert.equal(out.at(-1).witness, 'no-witness'); assert.equal(l.lastMono, 100n * S); }
  assert.ok(KINDS.includes('stall'));
  assert.ok(KINDS.includes('pause'));
});

test('R18 F2: EVENTS readers tolerate pause lines; the MAC chain covers them; pauses never count as findings', async () => {
  const d = fresh(); const r = await session({ d, gate: true, ticks: [[0n, 7200000], [61n * S, 61000], 'release'] });
  assert.equal(r.status, 'complete', JSON.stringify(r));
  const local = join(d, 'run', 'run');
  const v = eventsView(local); assert.equal(v.complete, true); assert.equal(v.terminal, null);
  const { events } = readEvents(join(d, 'run')); const pz = events.filter((o) => o.kind === 'pause'); assert.equal(pz.length, 1);
  const pl = readFileSync(join(local, 'EVENTS.s1'), 'utf8').split('\n').filter((l) => l.includes('"kind":"pause"'));
  assert.equal(l2Check(pl[0] + '\n', pz[0].t_wall_ms, pz[0].t_wall_ms), null, 'L2: a fresh pause line is healthy, not a stop');
  const k = kRefH({ count: [{ run_id: 'x', events_sha256: 'y', events }] });
  assert.equal(k.k_ref, 0, 'a pause is not a finding: the start-gate budget is untouched'); assert.equal(k.H_ref, partHours(events));
  assert.doesNotThrow(() => samplesFromEvents(events));
  // tamper the pause line: the next session's MAC/chain read refuses the log
  const f = join(local, 'EVENTS.s1'); const txt = readFileSync(f, 'utf8');
  writeFileSync(f, txt.replace(/"gap_ms":(\d)/, (_m, c) => `"gap_ms":${(Number(c) + 1) % 10}`));
  await assert.rejects(() => session({ d, slow: false }), /EVENTS|mac|chain/i);
});

reg('T-PAUSE (j) after (b) the next session is refused without a lift line and continues with one; C3 count kept (P7, F3)', async () => {
  const d = fresh();
  const r1 = await session({ d, steps: [[300, H2, 7200000]] }); assert.equal(r1.status, 'hold-for-review');
  { const e = ev(d); const i = e.findIndex((o) => o.kind === 'hold-for-review'); assert.ok(e.slice(i).filter((o) => o.kind === 'spawn').length <= 1, 'only the in-flight segment after HOLD-FOR-REVIEW'); }
  const r2 = await session({ d, slow: false }); assert.equal(r2.status, 'hold-for-review', 'refused without a lift line');
  assert.equal(ev(d).filter((o) => o.kind === 'spawn' && o.session === r2.session).length, 0, 'no part or segment starts without a lift line');
  const ruling = join(d, 'ruling.md'); writeFileSync(ruling, 'HoQ test ruling: lift');
  const sha = createHash('sha256').update(readFileSync(ruling)).digest('hex');
  const seqs = kinds(d, 'clock-gap').map((g) => g.seq);
  writeFileSync(join(d, 'run', 'run', 'ctl', 'lift-1.json'), JSON.stringify({ ruling_path: ruling, ruling_sha256: sha, clock_gap_seqs: [seqs[0] + 1] }));
  const r3 = await session({ d, slow: false }); assert.equal(r3.status, 'hold-for-review', 'a lift naming other seqs is refused');
  assert.ok(kinds(d, 'refused').some((o) => /lift clock-gap-seqs/.test(o.why)));
  writeFileSync(join(d, 'run', 'run', 'ctl', 'lift-2.json'), JSON.stringify({ ruling_path: ruling, ruling_sha256: 'f'.repeat(64), clock_gap_seqs: seqs }));
  const r4 = await session({ d, slow: false }); assert.equal(r4.status, 'hold-for-review', 'a lift with a wrong ruling sha is refused');
  writeFileSync(join(d, 'run', 'run', 'ctl', 'lift-3.json'), JSON.stringify({ ruling_path: ruling, ruling_sha256: sha, clock_gap_seqs: seqs }));
  let c3 = null;
  const r5 = await session({ d, slow: false, onCtx: (c) => { c3 = c.c3; } }); assert.equal(r5.status, 'complete', JSON.stringify(r5));
  assert.equal(kinds(d, 'hold-for-review-lift').length, 1);
  assert.ok([...c3.values()].some((v) => v >= 1), 'the lift does not reset the C3 count');
});

// e5.4 mutants M-A8-163..174 (171 is in the T-K report tests): each mutated supervisor copy must fail >= 1 named case.
const SUP_SRC = readFileSync(join(E.ROOT, 'verification/harness/a25-8-supervisor.mjs'), 'utf8');
const HARNESS_URL = new URL('../verification/harness/', import.meta.url).href;
const MUT = [
  { id: 'M-A8-163', kills: ['a'], edits: [["evaluateTimeouts(ctx, m, W);\n    return 'pure';", "evaluateTimeouts(ctx, m + BigInt(dw) * 1000000n - dm, W);\n    return 'pure';"]] }, // deadlines advanced by the wall delta (a wall-time watchdog)
  { id: 'M-A8-163b', kills: ['a'], edits: [["if (dm <= SLACK && (dw > plan.gap_g_s * 1000", "if (false && (dw > plan.gap_g_s * 1000"], ["evaluateTimeouts(ctx, m, W); // case 4", "evaluateTimeouts(ctx, m + BigInt(Math.max(0, dw)) * 1000000n, W); // case 4"]] },
  { id: 'M-A8-164', kills: ['b'], edits: [["for (const l of ctx.live.values()) l.lastMono = m; // re-arm", "evaluateTimeouts(ctx, m, W); for (const l of ctx.live.values()) l.lastMono = m; // re-arm"]] },
  { id: 'M-A8-165', kills: ['a'], edits: [["const g = gapLine('pure');", "const g = { seq: -1, capped: [] };"]] },
  { id: 'M-A8-166', kills: ['b'], edits: [["for (const l of ctx.live.values()) l.lastMono = m; // re-arm", "// no re-arm"]] },
  { id: 'M-A8-167', kills: ['a'], edits: [["const g = gapLine('pure');", "const g = gapLine('pure'); ctx.emit({ kind: 'discard', stream: 'S01', part: 0, seg: 0, cause: 'gap', unseen: 'bound', boot_ids: [] });"]] },
  { id: 'M-A8-168', kills: ['b'], edits: [["if (dm >= G) { // case 2", "if (false) { // case 2"], ["if (dm <= SLACK && (dw", "if ((dm <= SLACK || dm >= G) && (dw"]] },
  { id: 'M-A8-169', kills: ['g'], edits: [["if (dm < 0n) {", "if (dm < 0n && false) {"]] },
  { id: 'M-A8-170', kills: ['h'], edits: [["if (n >= C3_CAP) capped.push(k);", ""]] },
  { id: 'M-A8-172', kills: ['i'], edits: [["const g = gapLine('pure');", "const g = gapLine('pure'); for (const l of ctx.live.values()) l.lastMono = m;"]] },
  { id: 'M-A8-173', kills: ['a'], edits: [["const g = gapLine('pure');", "const g = gapLine('review');"]] }, // a pure tick logged as an excluding (review) tick; also killed in the T-K report tests
  { id: 'M-A8-175p', kills: ['d'], edits: [["evaluateTimeouts(ctx, m, W); // case 4", "if (!ctx.hfr) evaluateTimeouts(ctx, m, W); // case 4"]] }, // FLAKE-PAUSE65: HFR->HOLD escalation missed after the re-arm
  { id: 'M-A8-175q', kills: ["h'"], edits: [["evaluateTimeouts(ctx, m, W); // case 4", "if (!ctx.hfr) evaluateTimeouts(ctx, m, W); // case 4"]] }, // FLAKE-PAUSE65: same edit as 175p, killed on its own by (h') (C3 then review)
  { id: 'M-A8-176h', kills: ['h'], edits: [["if (n >= C3_CAP) capped.push(k);", "if (n > C3_CAP) capped.push(k);"]] }, // FLAKE-PAUSE65: C3 off by one (5th line, not the 4th)
  { id: 'M-A8-176i', kills: ['i'], edits: [["if (m - l.lastMono > W && !l.timedOut) {", "if (m - l.lastMono > W + W && !l.timedOut) {"]] }, // FLAKE-PAUSE65: watchdog at 2W, not W
  { id: 'M-A8-174a', kills: ['j'], edits: [["if (ctx.hfr) { emit({ kind: 'refused', why: 'hold-for-review', session });", "if (ctx.hfr && false) { emit({ kind: 'refused', why: 'hold-for-review', session });"], ["const canStart = () => !ctx.haltRun && !ctx.hfr && !ctx.stopReq;", "const canStart = () => !ctx.haltRun && !ctx.stopReq;"], ["if (ctx.hfr) { p.status = 'paused'; return; }", "if (false) { p.status = 'paused'; return; }"]] }, // all three HFR start gates removed (each alone is covered by the others)
  { id: 'M-A8-R18a', kills: ['k'], edits: [["if (extend) for (const l of ctx.live.values())", "if (false) for (const l of ctx.live.values())"]] }, // R18 F2: no extension on a tick gap
  { id: 'M-A8-R18e', kills: ['f'], edits: [["runWall >= PAUSE_RULE.cum_min_run_wall_s * 1000 && cum >", "cum >"]] }, // CoS 20:30: no 10 h floor
  { id: 'M-A8-R18f', kills: ['n2'], edits: [["cum_frac: 0.50, cum_min", "cum_frac: 0.10, cum_min"]] }, // E-R18-2: the old 10 % cap
  { id: 'M-A8-R18g', kills: ['n'], edits: [["cum_frac: 0.50, cum_min", "cum_frac: 0.90, cum_min"]] }, // E-R18-2: a cap that never trips in the test
  { id: 'M-A8-R18b', kills: ['n'], edits: [["if (cap && extend) setHfr(ctx, [o.seq], `pause cap ${cap}`);", ""]] }, // R18 F2: caps silently extend
  { id: 'M-A8-R18c', kills: ['m'], edits: [["if (dm > BigInt(PAUSE_RULE.tick_gap_s) * NS) { // R18 F2", "if (dm > 0n) { // R18 F2"]] }, // R18 F2: a pause read from ordinary ticks (a hang extended away)
  { id: 'M-A8-R18d', kills: ['k'], edits: [["if (dm > BigInt(PAUSE_RULE.tick_gap_s) * NS) { // R18 F2", "if (false) { // R18 F2"]] }, // R18 F2: no pause detection
  { id: 'M-A8-R20a', kills: ['o'], edits: [["if (pz.kind === 'pause' && dm >= G", "if (false && dm >= G"]] }, // E-R18-3 (3): 600-3600 s back to review
  { id: 'M-A8-R20b', kills: ['q'], edits: [["const vm = typeof wit === 'number' && wit >=", "const vm = true || typeof wit === 'number' && wit >="]] }, // E-R18-3 (4): a stall discounted as a pause
  { id: 'M-A8-R20c', kills: ['p'], edits: [["&& dm >= G && dm <= SINGLE && wallOk)", "&& dm >= G && wallOk)"]] }, // E-R18-3 (3): > 3600 s auto-extended too
  { id: 'M-A8-R20d', kills: ['o'], edits: [["const pz = pauseTick(ctx, dm, dw, m, w, dm <= SINGLE && (dm < G || wallOk));", "const pz = pauseTick(ctx, dm, dw, m, w, dm < G);"]] },
  { id: 'M-A8-R21a', kills: ['s'], edits: [["&& dm >= G && dm <= SINGLE && wallOk)", "&& dm >= G && dm <= SINGLE)"], ["dm <= SINGLE && (dm < G || wallOk));", "dm <= SINGLE);"]] }, // O-R17-5: band without the wall check
  { id: 'M-A8-R21b', kills: ['q3'], edits: [["const vm = typeof wit === 'number' && wit >=", "const vm = (wit === null || typeof wit === 'number') && (wit ?? 1e15) >="]] }, // R17-B: a no-tick witness read as a pause // E-R18-3 (3): band logged but the deadline not extended
  { id: 'M-A8-174b', kills: ['j'], edits: [["ctx.emit({ kind: 'hold-for-review-lift',", "ctx.c3.clear(); ctx.emit({ kind: 'hold-for-review-lift',"]] },
];
for (const m of MUT) {
  test(`e5.4 mutant ${m.id} is killed by T-PAUSE (${m.kills.join(',')})`, async () => {
    let src = SUP_SRC;
    for (const [a, b] of m.edits) { assert.equal(src.split(a).length, 2, `${m.id}: site not unique: ${a}`); src = src.replace(a, b); }
    const dir = mkdtempSync(join(SCR, 'm-')); const f = join(dir, 'sup.mjs');
    writeFileSync(f, src.replace(/from '\.\//g, `from '${HARNESS_URL}`));
    const mod = await import(f);
    RUN = mod.runSession;
    let killed = false;
    try { for (const k of m.kills) { try { await CASES[k](); } catch { killed = true; } } } finally { RUN = RUN0; }
    assert.ok(killed, `${m.id} survived`);
  });
}
