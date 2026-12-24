// A25-8 build (t1849u): T-K runner for prereg 697dfdaf (O3). Plan shape, start gate, n_min report (M-A8-171/173),
// stop rule (exposure-only), orchestration on a fake execution, and tk-sample lines from a real (fake-helper) run.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, rmSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import * as E from './fixtures/a25-8-sup-env.mjs';
import * as TK from '../verification/harness/a25-8-tk.mjs';
import { runSession, validateA8Plan } from '../verification/harness/a25-8-supervisor.mjs';

// CoS 04:39: test scratch lives in a per-file mkdtemp under os.tmpdir(), never under the repo root (B8 walk race, r8-npmtest-1)
const SCR = mkdtempSync(join(tmpdir(), 'rng-a25-8-tk-'));
process.on('exit', () => { try { rmSync(SCR, { recursive: true, force: true }); } catch { /* best effort */ } });
const SRC = readFileSync(join(E.ROOT, 'verification/harness/a25-8-tk.mjs'), 'utf8');
const HARNESS_URL = new URL('../verification/harness/', import.meta.url).href;

test('T-K plan: 13 entries x 5 WAL-on/off pairs interleaved, then the sizing fill per entry; every plan valid and uncounted', () => {
  const tk = TK.buildTkPlan({ kTests: E.K });
  const grid = tk.executions.filter((x) => x.kind === 'grid'); assert.equal(grid.length, 130);
  for (const e of TK.TK_ENTRIES) {
    const g = grid.filter((x) => x.entry === e.key); assert.deepEqual(g.map((x) => x.wal), [true, false, true, false, true, false, true, false, true, false]);
    const f = tk.executions.filter((x) => x.kind === 'fill' && x.entry === e.key); assert.equal(f.reduce((a, x) => a + x.segs, 0), e.fill, e.key);
  }
  assert.equal(TK.TK_ENTRIES.reduce((a, e) => a + e.fill, 0), 360);
  const firstFill = tk.executions.findIndex((x) => x.kind === 'fill'); assert.equal(firstFill, 130, 'grid first');
  for (const x of tk.executions) { assert.deepEqual(validateA8Plan(x.plan), [], x.idx); assert.equal(x.plan.counted, false); assert.equal(x.plan.fault_injection, false); assert.equal(x.plan.streams[0].parts.length, 8); }
  assert.deepEqual(TK.buildTkPlan({ kTests: E.K }).executions.map((x) => x.plan.plan_digest), tk.executions.map((x) => x.plan.plan_digest), 'deterministic');
  const ord = TK.seededOrder(50, 'ab'); assert.deepEqual([...ord].sort((a, b) => a - b), Array.from({ length: 50 }, (_, i) => i));
  assert.notDeepEqual(ord, TK.seededOrder(50, 'ac'));
});

test('T-K INJ list: separate run_id class, fault_injection:true, 8 offsets x 3 classes of replay', () => {
  const inj = TK.injList({ kTests: E.K });
  const rep = inj.filter((x) => x.kind === 'replay'); assert.equal(rep.length, 24);
  for (const x of rep) { assert.equal(x.plan.fault_injection, true); assert.match(x.plan.run_id, /^tki-/); assert.deepEqual(validateA8Plan(x.plan), []); }
  assert.deepEqual([...new Set(rep.map((x) => x.entry))], TK.INJ_REPLAY_CLASSES);
});

test('T-K start gate (5e38732f): k_ref 2 at H_ref 715.9 is GO (disclosed), k_ref 3 is HOLD-FOR-REVIEW', () => {
  assert.ok(Math.abs(TK.LAMBDA_MAX * TK.H_REF_TARGET - 0.5) < 1e-3);
  const g2 = TK.startGate({ k_ref: 2, H_ref: 715.9 }); assert.equal(g2.decision, 'GO'); assert.equal(g2.disclose, true);
  const g3 = TK.startGate({ k_ref: 3, H_ref: 715.9 }); assert.equal(g3.decision, 'HOLD-FOR-REVIEW'); assert.ok(Math.abs(g3.p - 0.0144) < 1e-3);
  assert.equal(TK.startGate({ k_ref: 0, H_ref: 715.9 }).decision, 'GO');
  assert.throws(() => TK.startGate({ k_ref: 1.5, H_ref: 1 }));
});

const fs = (n, ex = 0) => Array.from({ length: n }, (_, i) => ({ ns: 1000 + i, review: i < ex }));
const good = () => ({ fsync: fs(400), pairs: Array.from({ length: 5 }, () => ({ on_ns: 1010, off_ns: 1000, review: false })), walSegs: [{ consecutive: true, review: false }, { consecutive: true, review: false }, { consecutive: true, review: false }],
  replay: Array.from({ length: 24 }, () => ({ ns: 1, review: false })), rss: [{ ckpt_write: true, review: false }, { ckpt_write: true, review: false }] });
const reportProbes = (M) => [
  () => assert.equal(M.metricsReport(good()).pass, true),
  () => { const s = good(); s.fsync = fs(310, 20); const r = M.metricsReport(s); assert.equal(r.rows.fsync.status, 'HOLD', 'n kept 290 < 299 is HOLD (M-A8-171)'); assert.equal(r.rows.fsync.n_excluded, 20); },
  () => { const s = good(); s.fsync = fs(500, 110); assert.equal(M.metricsReport(s).rows.fsync.status, 'HOLD', 'excluded 0.22 > 0.20'); },
  () => { const s = good(); s.fsync = fs(400, 50); assert.equal(M.metricsReport(s).rows.fsync.status, 'PASS'); },
  () => { const s = good(); s.pairs[2].on_ns = 1021; assert.equal(M.metricsReport(s).rows.overhead.status, 'HOLD', 'a pair > 2%'); },
  () => { const s = good(); s.pairs.pop(); assert.equal(M.metricsReport(s).rows.overhead.status, 'HOLD', '4 pairs'); },
  () => { const s = good(); s.pairs[0].review = true; assert.equal(M.metricsReport(s).rows.overhead.status, 'HOLD', 'a review pair is re-run, not dropped'); },
  () => { const s = good(); s.walSegs.pop(); assert.equal(M.metricsReport(s).rows.wal_bytes.status, 'HOLD'); },
  () => { const s = good(); s.replay[0].review = true; assert.equal(M.metricsReport(s).rows.replay.status, 'HOLD', 'replay max excluded 0'); },
  () => { const s = good(); s.rss = s.rss.map((x) => ({ ...x, ckpt_write: false })); assert.equal(M.metricsReport(s).rows.rss.status, 'HOLD'); },
  // M-A8-173: a pure clock-gap overlapping a segment excludes nothing; a review one excludes that segment.
  () => { const seg = { kind: 'tk-sample', sample: 'segment', part: 'S01/0', seg: 0, t0_mono_ns: '100', t1_mono_ns: '200', wal: true, wal_bytes: 1, mirror_wal_bytes: 1, vmhwm_kb: 1, ckpt_write: true, fsync_ns: ['5', '6'] };
    const pure = M.samplesFromEvents([{ kind: 'clock-gap', class: 'pure', t_mono_ns: '150', mono_delta_ms: '0', seq: 3 }, seg]); assert.ok(pure.fsync.every((x) => !x.review));
    const rev = M.samplesFromEvents([{ kind: 'clock-gap', class: 'review', t_mono_ns: '150', mono_delta_ms: '0', seq: 3 }, seg]); assert.ok(rev.fsync.every((x) => x.review)); assert.deepEqual(rev.excluded_by, [3]); },
];
test('T-K n_min report (prereg §4): HOLD below n_min after exclusion, above max excluded, pairs re-run; P5 exclusions', () => { for (const p of reportProbes(TK)) p(); });
for (const [id, a, b] of [
  ['M-A8-171a', 'const ok = r.kept.length >= NMIN.fsync.min_batches', 'const ok = r.n >= NMIN.fsync.min_batches'],
  ['M-A8-171b', "rows.fsync = { status: ok ? 'PASS' : 'HOLD'", "rows.fsync = { status: 'PASS'"],
  ['M-A8-173', "o.kind === 'clock-gap' && o.class === 'review'", "o.kind === 'clock-gap'"],
]) {
  test(`T-K mutant ${id} is killed by the report probes`, async () => {
    assert.equal(SRC.split(a).length, 2, id);
    const dir = mkdtempSync(join(SCR, 'm-')); const f = join(dir, 'tk.mjs'); writeFileSync(f, SRC.replace(a, b).replace(/from '\.\//g, `from '${HARNESS_URL}`));
    const M = await import(f); let killed = false; for (const p of reportProbes(M)) { try { p(); } catch { killed = true; } }
    assert.ok(killed, `${id} survived`);
  });
}

test('T-K stop rule is exposure-only: it takes no outcome or k_ref, and runTk never reads k_ref', () => {
  const rep = TK.tkReport({});
  assert.deepEqual(rep.unreachable, [], 'O-4: the fill-2 entries have an N/A wal_bytes row, not an unreachable one');
  assert.equal(rep.entries['randomInt/1'].wal_bytes.status, 'N/A'); assert.equal(rep.entries['weightedPick/1'].wal_bytes.status, 'N/A');
  assert.equal(rep.entries['sample/1'].wal_bytes.status, 'HOLD', 'only the two ruled entries are N/A');
  assert.equal(TK.stopRule({ H_measured: 715.8, report: { pass: true } }), 'continue');
  assert.equal(TK.stopRule({ H_measured: 715.9, report: { pass: false } }), 'continue');
  assert.equal(TK.stopRule({ H_measured: 715.9, report: { pass: true } }), 'stop');
  const body = SRC.slice(SRC.indexOf('export async function runTk'));
  for (const bad of ['kRefH', 'k_ref', "'finding'", 'statistics', 'payload']) assert.ok(!body.includes(bad), bad);
});

// A fake execution: 8 parts, hb lines worth hPer part-hours, one tk-sample segment per part with fsync samples.
function fakeExec(hPer, { review = () => false, pause = () => false } = {}) {
  let n = 0;
  return async (plan) => {
    n += 1; const ns = BigInt(Math.round((hPer / 8) * 3.6e12)); const ev = [];
    const parts = plan.streams[0].parts.map((_, j) => ({ part: `S01/${j}`, helper_live: true }));
    ev.push({ kind: 'session', session: 1, boot_id: 'b' }, { kind: 'hb', boot_id: 'b', t_mono_ns: '0', parts }, { kind: 'hb', boot_id: 'b', t_mono_ns: String(ns), parts });
    if (review(n)) ev.push({ kind: 'clock-gap', class: 'review', t_mono_ns: '50', mono_delta_ms: '0', seq: 9 });
    if (pause(n)) ev.push({ kind: 'pause', session: 1, start_mono_ns: '40', end_mono_ns: '60', gap_ms: 0, seq: 10 }); // E-R18-3 (2)
    for (const p of parts) for (let s = 0; s < plan.tk.segs; s++) ev.push({ kind: 'tk-sample', sample: 'segment', part: p.part, seg: s, t0_mono_ns: String(s * 100), t1_mono_ns: String(s * 100 + 99), wal: plan.wal, wal_bytes: 10, mirror_wal_bytes: 10, vmhwm_kb: 1, ckpt_write: true, fsync_ns: Array.from({ length: Math.min(40, Math.ceil(plan.tk.seg_outcomes / plan.wal_batch_outcomes.S01)) }, (_, i) => String(1000 + (i % 7))) });
    return { run_id: plan.run_id, events: ev, events_sha256: 'x' };
  };
}
const NO_FILL2 = TK.TK_ENTRIES.filter((e) => e.fill >= 3);
test('O-4: the frozen sizing completes COUNT with wal_bytes N/A for randomInt/1 and weightedPick/1, reporting the measured two-segment peak', async () => {
  const r = await TK.runTk({ kTests: E.K, runExecution: fakeExec(3) });
  assert.equal(r.status, 'COUNT-DONE', r.why); assert.ok(r.H >= 715.9);
  for (const k of TK.O4_NA_WAL_BYTES) { const w = r.report.entries[k].wal_bytes; assert.equal(w.status, 'N/A'); assert.ok(w.n_two_segment >= 1); assert.equal(w.peak_two_segment_bytes, 10); }
  assert.equal(r.report.entries['sample/1'].wal_bytes.status, 'PASS');
});
test('M-2: the pre-start check refuses an unmeetable row before any execution; the frozen sizing passes it', async () => {
  const tk = TK.buildTkPlan({ kTests: E.K });
  const ok = TK.preflight(tk, TK.TK_ENTRIES, TK.injList({ kTests: E.K }));
  assert.equal(ok.ok, true, ok.refused.join(','));
  const bad = TK.TK_ENTRIES.map((e) => (e.key === 'sample/1' ? { ...e, fill: 2 } : e)); // 3 consecutive WAL-on segments never reachable
  let ran = 0;
  const r = await TK.runTk({ kTests: E.K, entries: bad, runExecution: async () => { ran += 1; throw new Error('must not run'); } });
  assert.equal(r.status, 'REFUSED'); assert.match(r.why, /sample\/1:wal_bytes/); assert.equal(ran, 0);
  const few = TK.TK_ENTRIES.map((e) => (e.key === 'shuffle-52/1' ? { ...e, grid: 8 } : e));
  assert.match((await TK.runTk({ kTests: E.K, entries: few, runExecution: async () => { ran += 1; } })).why, /shuffle-52\/1:overhead/); assert.equal(ran, 0);
  assert.deepEqual(TK.preflight(tk, TK.TK_ENTRIES, []).refused, ['INJ:replay 0 classes, 0 offsets']);
});
test('T-K orchestration: stops at >= 715.9 ph with n_min met; a short plan gets whole extra fill rounds; a review pair is re-run', async () => {
  const run = (o) => TK.runTk({ kTests: E.K, ...o, entries: NO_FILL2 });
  const r = await run({ runExecution: fakeExec(3.2) });
  assert.equal(r.status, 'COUNT-DONE', JSON.stringify(r.report)); assert.ok(r.H >= 715.9); assert.equal(r.extra_rounds, 0);
  assert.ok(Object.values(r.report.entries).every((x) => x.overhead.n === 5));
  const short = await run({ runExecution: fakeExec(2) });
  assert.equal(short.status, 'COUNT-DONE'); assert.ok(short.extra_rounds >= 1); assert.ok(short.H >= 715.9);
  const rr = await run({ runExecution: fakeExec(3.2, { review: (n) => n === 1 }) });
  assert.equal(rr.count.filter((x) => x.kind === 'grid').length, NO_FILL2.length * 10 + 2, 'the pair spanning a review tick is re-run (2 extra executions)');
  const stuck = await run({ runExecution: fakeExec(0.01), maxExtraRounds: 1 });
  assert.equal(stuck.status, 'HOLD');
});

test('T-K k_ref/H_ref: FINDING lines of COUNT executions count; INJ only for a foreign cause (R-FI 3), with H 0', () => {
  const hb = (t) => ({ kind: 'hb', boot_id: 'b', t_mono_ns: String(t), parts: [{ part: 'S01/0', helper_live: true }] });
  const count = [{ run_id: 'c1', events_sha256: 'a', events: [hb(0), hb(3.6e12), { kind: 'finding', cause: 'watchdog-timeout' }] }, { run_id: 'c2', events_sha256: 'b', events: [hb(0), hb(7.2e12)] }];
  const inj = [{ run_id: 'i1', events_sha256: 'c', events: [hb(0), hb(3.6e12), { kind: 'finding', cause: 'injected' }, { kind: 'finding', cause: 'oom-kill-increase' }], injectedCause: (o) => o.cause === 'injected' }];
  const r = TK.kRefH({ count, inj });
  assert.equal(r.k_ref, 2); assert.ok(Math.abs(r.H_ref - 3) < 1e-9); assert.equal(r.reference_list.length, 3); assert.equal(r.reference_list[2].inj, true);
});

test('T-K samples from a real supervisor run (fake helper): one tk-sample per committed segment, fsync per batch, hb exposure', async () => {
  const d = mkdtempSync(join(SCR, 'r-'));
  const plan = E.a8Plan({ M: 3000, N: 2, S: 3, B: 32, extra: { tk: { entry: 'test', segs: 3 } } });
  const r = await runSession({ plan, runDir: join(d, 'run'), mirrorDir: join(d, 'run', 'mirror'), key: E.KEY, grant: E.grantView(), expect: E.expect(), helperExpect: E.helperExpect(), consumersFor: E.consumersFor, kTests: E.K, binding: E.binding, tickMs: 20, seams: E.seams({ spawnPart: E.fakeSpawnPart(plan.run_id) }) });
  assert.equal(r.status, 'complete');
  const ev = readdirSync(join(d, 'run', 'run')).filter((f) => f.startsWith('EVENTS.s')).flatMap((f) => readFileSync(join(d, 'run', 'run', f), 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l.split('\t')[0])));
  const s = TK.samplesFromEvents(ev);
  assert.equal(ev.filter((o) => o.kind === 'tk-sample').length, 6);
  const batches = plan.streams[0].segs.flat().reduce((a, g) => a + Math.ceil(g / 32), 0);
  assert.equal(s.fsync.length, batches); assert.equal(s.walSegs.filter((x) => x.consecutive).length, 2);
  assert.ok(TK.partHours(ev) >= 0);
  // R17-D: one final hb per committed segment (its part only, helper live, t_mono_ns = the segment's t1), after its tk-sample
  const fin = ev.filter((o) => o.kind === 'hb' && o.final === true); const segs = ev.filter((o) => o.kind === 'tk-sample' && o.sample === 'segment');
  assert.equal(fin.length, segs.length);
  for (const g of segs) { const f = fin.find((o) => o.parts[0].part === g.part && o.t_mono_ns === g.t1_mono_ns); assert.ok(f, `final hb for ${g.part} seg ${g.seg}`); assert.equal(f.parts.length, 1); assert.equal(f.parts[0].helper_live, true); assert.ok(ev.indexOf(f) > ev.indexOf(g)); }
  // the counted exposure now reaches each part's last segment end (the tail after the last periodic hb is counted)
  const noFin = ev.filter((o) => !(o.kind === 'hb' && o.final === true));
  assert.ok(TK.partHours(ev) > TK.partHours(noFin), `${TK.partHours(ev)} > ${TK.partHours(noFin)}`);
  const recs = TK.hbRecords(ev); for (const g of segs.filter((x) => x.seg === 2)) assert.equal(recs.filter((h) => h.part === g.part).at(-1).t_mono_ns, BigInt(g.t1_mono_ns));
  // R18-A finding 2: one start hb per part-segment when its helper is live (spawn line), before that segment's tk-sample
  const st = ev.filter((o) => o.kind === 'hb' && o.start === true); assert.equal(st.length, segs.length);
  for (const g of segs) { const f = st.find((o) => o.parts[0].part === g.part && BigInt(o.t_mono_ns) >= BigInt(g.t0_mono_ns) && BigInt(o.t_mono_ns) <= BigInt(g.t1_mono_ns)); assert.ok(f, `start hb ${g.part}/${g.seg}`); assert.equal(f.parts[0].helper_live, true); assert.ok(ev.indexOf(f) < ev.indexOf(g)); }
  assert.ok(segs.every((g) => 'witness_gaps' in g), 'R18-A finding 1: every tk-sample segment carries witness_gaps (null without a witness seam)');
});
test('R18-A finding 1: every witness-ring gap on the segments (pause line or not) is subtracted from the execution wall, unioned with the pause lines (no double count)', () => {
  const seg = (t0, t1, seg, wg) => ({ kind: 'tk-sample', sample: 'segment', part: 'S01/0', seg, t0_mono_ns: String(t0), t1_mono_ns: String(t1), wal: true, wal_bytes: 1, mirror_wal_bytes: 1, vmhwm_kb: 1, ckpt_write: true, fsync_ns: [1], fsync_end_ns: ['105'], witness_gaps: wg });
  // a 5 s freeze (no pause line) [150, 155] and a pause [300, 400] whose witness interval [302, 400] is also a ring gap [302, 400]
  const ev = [{ kind: 'session', session: 1 }, { ...pauseLine(295n, 405n), witness_intervals: [['302', '400']] }, seg(100, 299, 0, [['150', '155']]), seg(299, 500, 1, [['302', '400']])];
  const s = TK.samplesFromEvents(ev);
  assert.equal(s.wall_ns, 400 - 5 - 98, 'both gaps once'); assert.equal(s.excluded.witness_gaps, 2); assert.equal(s.excluded.pause_hit_wall, true);
  const only = TK.samplesFromEvents([seg(100, 299, 0, [['150', '155'], ['290', '310']])]); assert.equal(only.wall_ns, 199 - 5 - 9, 'clipped to the execution');
  assert.deepEqual(TK.unionIv([[1n, 5n, 0, 1], [3n, 9n, 0, 1], [3n, 9n, 0, 2], [10n, 11n, 0, 1]]), [[1n, 9n, null, 1], [10n, 11n, null, 1], [3n, 9n, null, 2]]);
});


// ---------------- E-R18-3 (CoS 23:15 CET; CONTROL-RESULT-16 F-R16-1 / F-R16-2) ----------------
const SEC = 1000000000n;
const hbAt = (t, part = 'S01/0') => ({ kind: 'hb', boot_id: 'b', t_mono_ns: String(t), parts: [{ part, helper_live: true }] });
const pauseLine = (a, b, seq = 7) => ({ kind: 'pause', session: 1, start_mono_ns: String(a), end_mono_ns: String(b), gap_ms: Number((b - a) / 1000000n), seq });
test('E-R18-3 (1) F-R16-1: H excludes pause time; control probe 600 s running + 300 s pause = 0.1667 part-h (was 0.25)', () => {
  const ev = [hbAt(0n), pauseLine(300n * SEC, 600n * SEC), hbAt(900n * SEC)];
  assert.ok(Math.abs(TK.partHours(ev) - 600 / 3600) < 1e-12, String(TK.partHours(ev)));
  assert.ok(Math.abs(TK.partHours(ev.filter((o) => o.kind !== 'pause')) - 0.25) < 1e-12, 'without the pause line: the old inflated 0.25');
  // every part is reduced by the overlap, a pause partly outside an hb delta only by its overlap, a stall line is no pause
  const two = [hbAt(0n, 'a'), hbAt(0n, 'b'), pauseLine(800n * SEC, 1200n * SEC), hbAt(900n * SEC, 'a'), hbAt(900n * SEC, 'b')];
  assert.ok(Math.abs(TK.partHours(two) - 2 * 800 / 3600) < 1e-12);
  const st = [hbAt(0n), { kind: 'stall', start_mono_ns: String(300n * SEC), end_mono_ns: String(600n * SEC), gap_ms: 300000 }, hbAt(900n * SEC)];
  assert.ok(Math.abs(TK.partHours(st) - 0.25) < 1e-12, 'a stall is not discounted');
  assert.deepEqual(TK.pauseIntervals(ev), [[300n * SEC, 600n * SEC, 7, 1]], "O-R17-3: [a, b, seq, session]");
});
test('E-R18-3 (1): the start-gate example (k_ref = 3) uses running-time H: true H 784 -> p 0.018 HOLD; the pause-inflated H (f = 0.35) would be GO', () => {
  const T = 784 / 0.65; const tNs = BigInt(Math.round(T * 3.6e12)); const pNs = BigInt(Math.round(T * 0.35 * 3.6e12));
  const events = [hbAt(0n), pauseLine(1n, 1n + pNs), hbAt(tNs), { kind: 'finding' }, { kind: 'finding' }, { kind: 'finding' }];
  const k = TK.kRefH({ count: [{ run_id: 'x', events_sha256: 'y', events }] });
  assert.equal(k.k_ref, 3); assert.ok(Math.abs(k.H_ref - 784) < 1e-6, String(k.H_ref));
  const g = TK.startGate(k); assert.ok(Math.abs(g.mu - 0.5476) < 1e-3, String(g.mu)); assert.ok(Math.abs(g.p - 0.018) < 1e-3, String(g.p)); assert.equal(g.decision, 'HOLD-FOR-REVIEW');
  const raw = TK.startGate({ k_ref: 3, H_ref: T }); assert.ok(Math.abs(raw.p - 0.054) < 2e-3, String(raw.p)); assert.equal(raw.decision, 'GO', 'the old inflated H flips it');
});
test('R17-A (CoS ruling R17; F-R17-2): a pause drops only the time-valued fsync batches it hit (outside the frozen exclusion counts); rss, wal_bytes and replay keep their samples; R17-C: the pause running time (witness intervals) is subtracted from the wall, no pair re-run', async () => {
  const seg = (t0, t1, seg = 0, ends = null) => ({ kind: 'tk-sample', sample: 'segment', part: 'S01/0', seg, t0_mono_ns: String(t0), t1_mono_ns: String(t1), wal: true, wal_bytes: 1, mirror_wal_bytes: 1, vmhwm_kb: 1, ckpt_write: true, fsync_ns: [1, 2, 3], ...(ends ? { fsync_end_ns: ends } : {}) });
  // per batch: the pause [150, 160] hits only the batch ending at 155 (its [153, 155]); the other two are kept
  const s = TK.samplesFromEvents([pauseLine(150n, 160n), seg(100, 199, 0, ['120', '155', '190']), seg(200, 299, 1), { kind: 'tk-sample', sample: 'replay', ns: 5, t0_mono_ns: '155', t1_mono_ns: '170' }]);
  assert.equal(s.review, false, 'a pause is not a measurement exclusion'); assert.deepEqual(s.fsync.map((x) => [x.ns, x.review]), [[1, false], [3, false], [1, false], [2, false], [3, false]]);
  assert.deepEqual(s.excluded, { segments: 0, fsync: 0, replay: 0, pauses: 1, pause_dropped_fsync: 1, pause_hit_wall: true, pause_wall_ms: 0, witness_gaps: 0 });
  assert.equal(s.wall_ns, 299 - 100 - 10, 'R17-C: the pause [150, 160] is subtracted from the execution wall'); assert.equal(s.pause_wall_ns, 10);
  assert.deepEqual(s.rss.map((x) => x.review), [false, false], 'rss kept (non-time row)'); assert.deepEqual(s.walSegs.map((x) => x.review), [false, false], 'wal_bytes kept');
  assert.deepEqual(s.replay.map((x) => x.review), [false], 'replay kept (non-time row, CoS ruling R17)');
  // no fsync_end_ns (older lines): the segment's [t0, t1] decides, all of its batches dropped
  const old = TK.samplesFromEvents([pauseLine(150n, 160n), seg(100, 199)]); assert.equal(old.fsync.length, 0); assert.equal(old.excluded.pause_dropped_fsync, 3);
  // the frozen fsync row: pause-dropped batches are in neither the numerator nor the denominator
  const m = TK.metricsReport({ fsync: s.fsync, pairs: [], walSegs: [], rss: [], replay: [] }).rows.fsync; assert.equal(m.n, 5); assert.equal(m.n_excluded, 0); assert.equal(m.excluded_frac, 0);
  // a review interval is still a measurement exclusion, counted as before
  const rv = TK.samplesFromEvents([{ kind: 'clock-gap', class: 'review', t_mono_ns: '150', mono_delta_ms: '0', seq: 3 }, seg(100, 199, 0, ['120', '155', '190'])]);
  assert.deepEqual(rv.fsync.map((x) => x.review), [true, true, true]); assert.equal(rv.excluded.fsync, 3); assert.equal(rv.review, true);
  const none = TK.samplesFromEvents([seg(100, 199)]); assert.deepEqual(none.excluded, { segments: 0, fsync: 0, replay: 0, pauses: 0, pause_dropped_fsync: 0, pause_hit_wall: false, pause_wall_ms: 0, witness_gaps: 0 }); assert.equal(none.wall_ns, 99);
  // R17-C: a pause line with the witness's own intervals uses THOSE (not the wider supervisor tick interval [140, 160])
  const wl = { ...pauseLine(140n, 160n), witness_intervals: [['152', '158']] };
  assert.deepEqual(TK.pauseIntervals([wl]), [[152n, 158n, 7, 1]]);
  const sw = TK.samplesFromEvents([wl, seg(100, 199, 0, ['120', '146', '155'])]);
  assert.equal(sw.wall_ns, 99 - 6, 'witness interval subtracted'); assert.deepEqual(sw.fsync.map((x) => x.ns), [1, 2], 'the batch [143, 146] is inside the supervisor interval but not the witness interval: kept');
  assert.equal(sw.excluded.pause_dropped_fsync, 1);
  const prog = [];
  const r = await TK.runTk({ kTests: E.K, entries: NO_FILL2, runExecution: fakeExec(3.2, { pause: (n) => n === 1 }), onProgress: (x) => prog.push(x) });
  assert.equal(r.status, 'COUNT-DONE');
  assert.equal(r.count.filter((x) => x.kind === 'grid').length, NO_FILL2.length * 10, 'R17-C: a pause never re-runs a pair (the other side keeps the pair above the fsync n_min)');
  assert.equal(r.count[0].excluded.pauses, 1); assert.equal(r.count[0].excluded.segments, 0); assert.ok(r.count[0].excluded.pause_dropped_fsync >= 1); assert.equal(r.count[0].excluded.pause_hit_wall, true);
  assert.equal(r.count.filter((x) => x.excluded.pair_rerun).length, 0);
  assert.ok(prog.every((x) => x.excluded && Number.isInteger(x.excluded.pause_dropped_fsync)), 'a per-execution count in every progress record');
  assert.ok(Object.values(r.report.entries).every((x) => x.overhead.n === 5 && x.fsync.n_excluded === 0 && x.rss.status === 'PASS'), 'n_min met; no frozen exclusion from the pause');
  assert.deepEqual(r.pause_reruns, {});
});
test('R17-C safety net: a pair whose kept fsync batches fell below NMIN.fsync.min_batches through pause drops is re-run ONCE (own plans, planned order); a second shortfall = HOLD-FOR-REVIEW', async () => {
  assert.equal(TK.PAUSE_RERUN_CAP, 1);
  const plans = []; const fe = fakeExec(3.2, { pause: (n) => n <= 2 });
  const r = await TK.runTk({ kTests: E.K, entries: NO_FILL2, runExecution: (p, o) => { plans.push(p); return fe(p, o); } });
  assert.equal(r.status, 'COUNT-DONE', r.why); assert.equal(r.count.filter((x) => x.kind === 'grid').length, NO_FILL2.length * 10 + 2);
  const rr = r.count.filter((x) => x.excluded.pair_rerun); assert.equal(rr.length, 1); assert.equal(rr[0].excluded.pair_rerun_cause, 'pause-fsync-shortfall'); assert.equal(rr[0].excluded.pause_reruns, 1);
  assert.equal(rr[0].excluded.pair_fsync_kept, 0); assert.ok(rr[0].excluded.pair_fsync_dropped >= TK.NMIN.fsync.min_batches);
  assert.deepEqual(plans.slice(2, 4).map((p) => [p.wal, p.run_id.replace(/-e\d+$/, '')]), plans.slice(0, 2).map((p) => [p.wal, p.run_id.replace(/-e\d+$/, '')]), 'each side re-runs with its own plan, in the planned order');
  assert.deepEqual(r.pause_reruns, { [`${NO_FILL2[0].key}#0`]: 1 });
  const h = await TK.runTk({ kTests: E.K, entries: NO_FILL2, runExecution: fakeExec(3.2, { pause: () => true }) });
  assert.equal(h.status, 'HOLD-FOR-REVIEW'); assert.match(h.why, /pause fsync shortfall again: pair .*#0 kept 0 < 299 fsync batches after 1 re-run \(R17-C\)/);
  assert.equal(h.count.filter((x) => x.kind === 'grid').length, 4, '1 pair + 1 re-run, then review');
});
// Grid-only n_min: extra fill never adds overhead pairs (pairs are collected only from kind==='grid').
// fsync, wal_bytes and rss samples are taken from every COUNT execution, including fill, so extra fill CAN repair those rows.
function fakeExecSlowOn(hPer) {
  const inner = fakeExec(hPer);
  return async (plan) => {
    const r = await inner(plan);
    if (plan.wal) r.events = r.events.map((o) => (o.kind === 'tk-sample' && o.sample === 'segment' ? { ...o, t1_mono_ns: String(Number(o.t1_mono_ns) + 20) } : o));
    return r;
  };
}
function fakeExecNoFsync(hPer) {
  const inner = fakeExec(hPer);
  return async (plan) => {
    const r = await inner(plan);
    r.events = r.events.map((o) => (o.kind === 'tk-sample' && o.sample === 'segment' ? { ...o, fsync_ns: [] } : o));
    return r;
  };
}
test('stop rule: H met and only grid-only overhead fails -> HOLD at once with extra_rounds 0; H below target still adds fill; H met and all rows pass stops', async () => {
  const run = (o) => TK.runTk({ kTests: E.K, ...o, entries: NO_FILL2 });
  const hold = await run({ runExecution: fakeExecSlowOn(3.2) });
  assert.equal(hold.status, 'HOLD', hold.why);
  assert.equal(hold.extra_rounds, 0);
  assert.ok(hold.H >= TK.H_REF_TARGET);
  assert.match(hold.why, /extra fill cannot repair/);
  assert.match(hold.why, /overhead/);
  assert.ok(Object.values(hold.report.entries).some((x) => x.overhead.status === 'HOLD'));
  const short = await run({ runExecution: fakeExec(2) });
  assert.equal(short.status, 'COUNT-DONE'); assert.ok(short.extra_rounds >= 1); assert.ok(short.H >= TK.H_REF_TARGET);
  const ok = await run({ runExecution: fakeExec(3.2) });
  assert.equal(ok.status, 'COUNT-DONE', ok.why); assert.equal(ok.extra_rounds, 0); assert.ok(ok.H >= TK.H_REF_TARGET);
});
test('extraFillCanRepair: wal_bytes/rss with n_excluded > 0, unreachable rows, and overhead are not fill-repairable; fsync shortfall still is', () => {
  const hold = (extra = {}) => ({ status: 'HOLD', n_excluded: 0, ...extra });
  const pass = { status: 'PASS', n_excluded: 0 };
  const na = { status: 'N/A' };
  const base = () => ({ fsync: pass, overhead: pass, wal_bytes: pass, rss: pass });
  assert.equal(TK.extraFillCanRepair({ entries: { 'shuffle-52/1': { ...base(), fsync: hold() } } }), true);
  assert.equal(TK.extraFillCanRepair({ entries: { 'shuffle-52/1': { ...base(), wal_bytes: hold() } } }), true);
  assert.equal(TK.extraFillCanRepair({ entries: { 'shuffle-52/1': { ...base(), rss: hold() } } }), true);
  assert.equal(TK.extraFillCanRepair({ entries: { 'shuffle-52/1': { ...base(), overhead: hold() } } }), false);
  assert.equal(TK.extraFillCanRepair({ entries: { 'shuffle-52/1': { ...base(), wal_bytes: hold({ n_excluded: 2 }) } } }), false);
  assert.equal(TK.extraFillCanRepair({ entries: { 'shuffle-52/1': { ...base(), rss: hold({ n_excluded: 1 }) } } }), false);
  assert.equal(TK.extraFillCanRepair({ entries: { 'sample/1': { ...base(), wal_bytes: hold({ unreachable: true }) }, 'shuffle-52/1': { ...base(), overhead: hold() } } }), false);
  assert.equal(TK.extraFillCanRepair({ entries: { 'randomInt/1': { ...base(), wal_bytes: na } } }), false);
});
test('stop rule: H met and a fill-repairable row (fsync) fails -> extra fill is still appended', async () => {
  const r = await TK.runTk({ kTests: E.K, entries: NO_FILL2, runExecution: fakeExecNoFsync(3.2), maxExtraRounds: 1 });
  assert.equal(r.status, 'HOLD');
  const planned = TK.buildTkPlan({ kTests: E.K, entries: NO_FILL2 }).executions.length;
  assert.ok(r.count.length > planned, 'fsync is not grid-only: extra fill must still be appended');
  assert.ok(Object.values(r.report.entries).every((x) => x.fsync.status === 'HOLD'));
});
test('kRefH identity is (ord, EVENTS sha): extra fill may reuse run_id, reference_list stays unique by ord+sha', () => {
  const hb = (t) => ({ kind: 'hb', boot_id: 'b', t_mono_ns: String(t), parts: [{ part: 'S01/0', helper_live: true }] });
  const count = [
    { run_id: 'tkc-e0130', ord: 130, events_sha256: 'a'.repeat(64), events: [hb(0), hb(3.6e12)] },
    { run_id: 'tkc-e0130', ord: 255, events_sha256: 'b'.repeat(64), events: [hb(0), hb(3.6e12)] },
  ];
  const r = TK.kRefH({ count });
  assert.equal(r.reference_list.length, 2);
  assert.equal(new Set(r.reference_list.map((x) => x.run_id)).size, 1, 'run_id reuse is allowed');
  assert.equal(new Set(r.reference_list.map((x) => `${x.ord}:${x.events_sha256}`)).size, 2, 'identity is (ord, EVENTS sha)');
  assert.deepEqual(r.reference_list.map((x) => x.ord), [130, 255]);
});
test('extra fill rounds keep the frozen plan digest and reuse fill run_ids (distinct run-dirs by ordinal)', async () => {
  const frozen = TK.buildTkPlan({ kTests: E.K });
  assert.ok(frozen.plan_digest.startsWith('62cac455'));
  const tk = TK.buildTkPlan({ kTests: E.K, entries: NO_FILL2 });
  const ids = [];
  const inner = fakeExec(2);
  const r = await TK.runTk({ kTests: E.K, entries: NO_FILL2, runExecution: async (plan) => { ids.push(plan.run_id); return inner(plan); } });
  assert.ok(r.extra_rounds >= 1);
  const fillIds = tk.executions.filter((x) => x.kind === 'fill').map((x) => x.plan.run_id);
  assert.ok(ids.length > tk.executions.length);
  assert.deepEqual(ids.slice(tk.executions.length, tk.executions.length + fillIds.length), fillIds, 'extra fill reuses the original fill run_ids');
});

test('R17 O-R17-3: pause and review intervals only meet hb deltas and samples of their own session', () => {
  const seg = (t0, t1) => ({ kind: 'tk-sample', sample: 'segment', part: 'S01/0', seg: 0, t0_mono_ns: String(t0), t1_mono_ns: String(t1), wal: true, wal_bytes: 1, mirror_wal_bytes: 1, vmhwm_kb: 1, ckpt_write: true, fsync_ns: [1] });
  const ev = [{ kind: 'session', session: 1, boot_id: 'b1' }, hbAt(0n), pauseLine(300n * SEC, 600n * SEC), hbAt(900n * SEC),
    { kind: 'resume', session: 2, boot_id: 'b2' }, { ...hbAt(0n), boot_id: 'b2' }, { ...hbAt(900n * SEC), boot_id: 'b2' }, seg(400n * SEC, 500n * SEC)];
  assert.ok(Math.abs(TK.partHours(ev) - (600 + 900) / 3600) < 1e-12, `session 1's pause is subtracted only from session 1 (${TK.partHours(ev)})`);
  const s2only = ev.map((o) => (o.kind === 'pause' ? { ...o, session: 2 } : o)); assert.ok(Math.abs(TK.partHours(s2only) - (900 + 600) / 3600) < 1e-12, 'the same pause tagged session 2 hits session 2 only');
  const s = TK.samplesFromEvents(ev); assert.equal(s.fsync.length, 1, 'a session-2 sample is not dropped by a session-1 pause'); assert.equal(s.excluded.pause_dropped_fsync, 0);
  assert.deepEqual(TK.sessionTags([{ kind: 'x' }, { kind: 'session', session: 4 }, { kind: 'y' }]), [null, 4, 4]);
});
