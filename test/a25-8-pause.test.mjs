// A25-8 build (t1849u): e5.4 T-PAUSE (a)–(j) through the clock seam, on a live (fake) helper that is silent for 3 s.
// mono and wall are real clocks plus test offsets; the offsets jump while the helper is live.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, mkdirSync, rmSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import * as E from './fixtures/a25-8-sup-env.mjs';
import { runSession as RUN0 } from '../verification/harness/a25-8-supervisor.mjs';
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
async function session({ d, steps = [], slow = true, boot = 'boot-1', onCtx, runSession = RUN, atUp, onReview, gate = false, ticks } = {}) {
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
    seams: E.seams({ boot: () => boot, spawnPart, mono: () => process.hrtime.bigint() + mOff, wall: () => Date.now() + wOff }) });
  return r;
  } finally { if (gate) release(); }
}
const ev = (d) => readdirSync(join(d, 'run', 'run')).filter((f) => f.startsWith('EVENTS.s')).sort().flatMap((f) => readFileSync(join(d, 'run', 'run', f), 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l.split('\t')[0])));
const kinds = (d, k) => ev(d).filter((o) => o.kind === k);
let RUN = RUN0;
const CASES = {};
const reg = (name, fn) => { const id = name.match(/\((\w+'?)\)/)[1]; CASES[id] = fn; test(name, () => fn()); };
const fresh = () => mkdtempSync(join(SCR, 'p-'));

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
  // The release at +2 s only matters if the product never escalates (M-A8-175p): the supervisor's next tick is a 20 ms timer
  // armed after this one, so it always runs before this 2 s timer and sees the re-armed helper silent for 301 s > W.
  const r = await session({ d, gate: true, atUp: [11n * MIN, 660000], onReview: (step, release) => { step(301n * S, 301000); setTimeout(release, 2000); } });
  assert.equal(r.status, 'hold', JSON.stringify(r));
  const e = ev(d);
  const g = e.filter((o) => o.kind === 'clock-gap'); assert.equal(g.length, 1); assert.equal(g[0].class, 'review');
  const iH = e.findIndex((o) => o.kind === 'hold-for-review'), iF = e.findIndex((o) => o.kind === 'finding' && o.cause === 'watchdog-timeout');
  assert.ok(iH >= 0 && iF > iH, 'HFR first, then watchdog FINDING');
});

reg("T-PAUSE (d') both jumps seen by ONE tick (the r9-npmtest-2 interleaving): one 961 s review gap, re-arm, the helper speaks within W, hold-for-review", async () => {
  const d = fresh();
  const r = await session({ d, gate: true, atUp: [11n * MIN + 301n * S, 961000], onReview: (_s, release) => release() });
  assert.equal(r.status, 'hold-for-review', JSON.stringify(r));
  const g = kinds(d, 'clock-gap'); assert.equal(g.length, 1); assert.equal(g[0].class, 'review'); assert.ok(Number(g[0].mono_delta_ms) >= 961000);
  assert.equal(kinds(d, 'finding').length, 0, 'one gap = one suspend: the re-arm is the liveness origin and the helper spoke after it');
});

reg('T-PAUSE (f) dm +6 min (in [W, G)), helper silent: FINDING + HOLD (fail-closed band C1)', async () => {
  const d = fresh(); const r = await session({ d, steps: [[300, 6n * MIN, 360000]] });
  assert.equal(r.status, 'hold');
  assert.equal(kinds(d, 'clock-gap').length, 0);
  assert.ok(kinds(d, 'finding').some((o) => o.cause === 'watchdog-timeout'));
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
});

reg("T-PAUSE (h') three pure, then a review 4th: HFR, re-arm, a helper still silent W later is FINDING + HOLD", async () => {
  // FLAKE-PAUSE65: per-tick steps (a stall merged the review +2 h and the +301 s into one review gap -> hold-for-review).
  // 'release' after the +301 s tick only matters if no timeout fired there (M-A8-175q).
  const d = fresh(); const r = await session({ d, gate: true, ticks: [[0n, 7200000], [0n, 7200000], [0n, 7200000], [H2, 7200000], [301n * S, 301000], 'release'] });
  assert.equal(r.status, 'hold', JSON.stringify(r));
  const g = kinds(d, 'clock-gap'); assert.equal(g.length, 4); assert.equal(g[3].class, 'review');
  assert.ok(kinds(d, 'hold-for-review').length >= 1);
  assert.ok(kinds(d, 'finding').some((o) => o.cause === 'watchdog-timeout'));
});

reg('T-PAUSE (i) silent 4 min mono, a pure tick, still silent: FINDING when mono staleness reaches W (no re-arm)', async () => {
  // FLAKE-PAUSE65: per-tick steps (a stall merged the +240 s and the pure +2 h wall jump: dm 240 s > SLACK, so no pure line).
  const d = fresh(); const r = await session({ d, gate: true, ticks: [[240n * S, 240000], [0n, 7200000], [61n * S, 61000], 'release'] });
  assert.equal(r.status, 'hold', JSON.stringify(r));
  assert.equal(kinds(d, 'clock-gap').filter((g) => g.class === 'pure').length, 1);
  assert.ok(kinds(d, 'finding').some((o) => o.cause === 'watchdog-timeout'));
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
