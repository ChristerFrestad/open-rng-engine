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
function fakeExec(hPer, { review = () => false } = {}) {
  let n = 0;
  return async (plan) => {
    n += 1; const ns = BigInt(Math.round((hPer / 8) * 3.6e12)); const ev = [];
    const parts = plan.streams[0].parts.map((_, j) => ({ part: `S01/${j}`, helper_live: true }));
    ev.push({ kind: 'session', session: 1, boot_id: 'b' }, { kind: 'hb', boot_id: 'b', t_mono_ns: '0', parts }, { kind: 'hb', boot_id: 'b', t_mono_ns: String(ns), parts });
    if (review(n)) ev.push({ kind: 'clock-gap', class: 'review', t_mono_ns: '50', mono_delta_ms: '0', seq: 9 });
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
});
