// TK-DISK (2026-12-16): WAL retirement after finalize, the pre-start disk guard (clean stop, resumable), the in-flight
// emergency stop, the status command and the smoke tool's scaling. Fakes only: no key is drawn, no helper is spawned.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, readFileSync, writeFileSync, existsSync, mkdirSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import * as L from '../verification/ops/a25-8-tk-launch.mjs';
import * as D from '../verification/ops/a25-8-disk.mjs';
import { smokeEntry, smoke, SMOKE_LABEL } from '../verification/ops/a25-8-tk-smoke.mjs';
import { TK_ENTRIES } from '../verification/harness/a25-8-tk.mjs';

const SCR = mkdtempSync(join(tmpdir(), 'rng-a25-8-disk-'));
process.on('exit', () => { try { rmSync(SCR, { recursive: true, force: true }); } catch { /* best effort */ } });
const HEAD = 'a'.repeat(40);
const cleanGit = (head = HEAD, porcelain = '') => (cmd, args) => ({ status: 0, stdout: args[0] === 'rev-parse' ? `${head}\n` : porcelain, stderr: '' });
const ph0Ok = () => ({ exit: 0, readiness_line: 'harness readiness: READY (rule 8 df fixed 76 of 76 df-null entries, 0 open; x)', output_sha256: 'f'.repeat(64), tmpdir: '/x' });
const cloneOk = () => ({ ok: true, why: [] });
const dirs = (n) => { const d = mkdtempSync(join(SCR, `${n}-`)); return { d, runDir: join(d, 'run-root'), mirrorDir: join(d, 'mirror-root') }; };
async function launched(n, env = {}) {
  const x = dirs(n);
  await L.start({ runDir: x.runDir, mirrorDir: x.mirrorDir, env, deps: { cloneState: cloneOk, spawnSync: cleanGit(), checkPh0: ph0Ok, noSpawn: true, bootId: () => 'b1' } });
  return x;
}
const W = (x, deps = {}, extra = {}) => L.work({ runDir: x.runDir, env: {}, ...extra, deps: { cloneState: cloneOk, spawnSync: cleanGit(), readiness: () => ({ ready: true }), bootId: () => 'b1', ...deps } });
const GiB = 2 ** 30;
const walPlan = (run_id, segs = [[10, 7]], ob = 4, B = 4) => ({ run_id, plan_digest: `d-${run_id}`, wal: true, wal_batch_outcomes: { S01: B }, streams: [{ id: 'S01', outcome_bytes: ob, segs }] });

// A fake run CLI with the real on-disk shape. A finalized execution has composition.json, no key file, its WAL in
// <ex>/run/wal and <mirror-ex>/wal (as the supervisor layout), and returns complete + finalized + key_destroyed.
function fakeCli({ walBytes = 1000, hold = null } = {}) {
  const calls = []; let draws = 0;
  const fn = async (o) => {
    calls.push({ cmd: o.cmd, dir: o.runDir });
    const cfgPath = join(o.runDir, 'a25-8-run.json');
    if (o.cmd === 'start') { assert.equal(existsSync(cfgPath), false); draws += 1; writeFileSync(cfgPath, JSON.stringify({ mirror_dir: o.mirrorDir })); }
    const mirror = JSON.parse(readFileSync(cfgPath, 'utf8')).mirror_dir;
    for (const d of [join(o.runDir, 'run', 'wal'), join(mirror, 'wal'), join(o.runDir, 'run', 'ckpt')]) mkdirSync(d, { recursive: true });
    if (hold) { const r = await hold(o); if (r) return r; }
    writeFileSync(join(o.runDir, 'run', 'wal', 'S01.p0.s0.e1'), Buffer.alloc(walBytes));
    writeFileSync(join(mirror, 'wal', 'S01.p0.s0.e1'), Buffer.alloc(walBytes));
    writeFileSync(join(o.runDir, 'run', 'ckpt', 'S01.p0.g1.ckpt'), 'ck');
    writeFileSync(join(o.runDir, 'run', 'composition.json'), '{}');
    writeFileSync(join(o.runDir, 'run', 'EVENTS.s1'), `${JSON.stringify({ kind: 'session', boot_id: 'b1' })}\tmac\n`);
    return { status: 'complete', finalized: true, key_destroyed: true, composition_sha256: 'c'.repeat(64) };
  };
  return { fn, calls, get draws() { return draws; } };
}
const fakeTk = (plans) => async ({ runExecution }) => {
  const count = [];
  for (const p of plans) { const r = await runExecution(p); count.push({ ...r, kind: 'fill', entry: 'e' }); }
  return { status: 'COUNT-DONE', H: 1, report: { pass: true }, count, extra_rounds: 0 };
};

test('walBytesForPlan: per part and segment, outcomes x outcome_bytes plus one 84-byte frame per batch; WAL-off is 0; bad plans throw', () => {
  assert.equal(D.WAL_FRAME_BYTES, 84);
  // segment 10 with B=4 -> 3 batches; segment 7 -> 2 batches: 17*4 + 5*84
  assert.equal(D.walBytesForPlan(walPlan('a')), 17 * 4 + 5 * 84);
  assert.equal(D.walBytesForPlan({ ...walPlan('b'), wal: false }), 0);
  assert.throws(() => D.walBytesForPlan({ wal: true }), /needs streams/);
  assert.throws(() => D.walBytesForPlan({ ...walPlan('c'), wal_batch_outcomes: {} }), /wal_batch_outcomes/);
  assert.throws(() => D.walBytesForPlan({ ...walPlan('d', [[-1]]) }), /segment length/);
});

test('the frozen T-K plan is unchanged (sha 65153cc2, digest 62cac455) and its WAL sizes match the 2026-12-04 diagnosis', () => {
  const m = L.materialize(L.loadKTests());
  assert.equal(m.sha256, '65153cc2' + m.sha256.slice(8)); assert.ok(m.plan_digest.startsWith('62cac455'));
  const w = m.tk.executions.map((x) => D.walBytesForPlan(x.plan));
  const max = Math.max(...w);
  assert.equal(w.indexOf(max), 130, 'the largest execution is idx 130 (shuffle-1000/2, 3 segments)');
  assert.ok(max > 11.7 * GiB && max < 11.8 * GiB, `max ${max}`);
  const sum = w.reduce((a, b) => a + b, 0);
  assert.ok(sum > 1400 * GiB && sum < 1420 * GiB, 'all 255 executions without retirement: ~1.41 TiB per copy (the ENOSPC cause)');
  assert.ok(2 * max + D.DEFAULT_RESERVE_BYTES < D.DEFAULT_BUDGET_BYTES, 'the 180 GB default holds the largest execution in both copies');
});

test('checkBudget: budget over run + mirror, free space per filesystem, an in-flight execution needs only its missing WAL', () => {
  const plan = walPlan('x', [[1000]], 1, 1000); const proj = D.walBytesForPlan(plan); // 1084
  const base = { runDir: '/r', mirrorDir: '/m', plan, exDir: '/r/ex/0000', mirExDir: '/m/ex/0000', reserveBytes: 100 };
  const du = (sizes) => (d) => sizes[d] ?? 0;
  const ok = D.checkBudget({ ...base, budgetBytes: 10_000, du: du({ '/r': 5000, '/m': 2000 }), free: () => 1e9, dev: () => 1 });
  assert.equal(ok.ok, true); assert.equal(ok.projected_wal_bytes, proj);
  const over = D.checkBudget({ ...base, budgetBytes: 7000 + 2 * proj + 99, du: du({ '/r': 5000, '/m': 2000 }), free: () => 1e9, dev: () => 1 });
  assert.equal(over.ok, false); assert.equal(over.why, 'budget');
  const exact = D.checkBudget({ ...base, budgetBytes: 7000 + 2 * proj + 100, du: du({ '/r': 5000, '/m': 2000 }), free: () => 1e9, dev: () => 1 });
  assert.equal(exact.ok, true, 'used + need + reserve == budget passes');
  const fs1 = D.checkBudget({ ...base, budgetBytes: 1e9, du: du({}), free: () => 2 * proj + 99, dev: () => 1 });
  assert.equal(fs1.why, 'free-space', 'same filesystem: both copies must fit');
  const fs2 = D.checkBudget({ ...base, budgetBytes: 1e9, du: du({}), free: (d) => (d === '/m' ? proj + 99 : 1e9), dev: (d) => (d === '/m' ? 2 : 1) });
  assert.equal(fs2.why, 'free-space', 'mirror on another filesystem: its own free space counts');
  const inflight = D.checkBudget({ ...base, budgetBytes: 1e9, du: du({ '/r/ex/0000/run/wal': 1000, '/m/ex/0000/wal': 1084 }), free: () => 84 + 100, dev: () => 1 });
  assert.equal(inflight.ok, true); assert.equal(inflight.need_local, 84); assert.equal(inflight.need_mirror, 0);
  const nested = D.checkBudget({ ...base, mirrorDir: '/r/mirror', mirExDir: '/r/mirror/ex/0000', budgetBytes: 1e9, du: du({ '/r': 10, '/r/mirror': 10 }), free: () => 1e9, dev: () => 1 });
  assert.equal(nested.used_bytes, 10, 'a mirror inside the run dir is not counted twice');
});

test('retireWal: only after complete + finalized + key destroyed; the record is fsynced before the unlink; checkpoints, composition and events stay; idempotent', () => {
  const x = dirs('retire'); const ex = join(x.runDir, 'ex', '0000'), mir = join(x.mirrorDir, 'ex', '0000');
  for (const d of [join(ex, 'run', 'wal'), join(mir, 'wal'), join(ex, 'run', 'ckpt')]) mkdirSync(d, { recursive: true });
  writeFileSync(join(ex, 'run', 'wal', 'S01.p0.s0.e1'), Buffer.alloc(300)); writeFileSync(join(ex, 'run', 'wal', 'S01.p1.s0.e1'), Buffer.alloc(200));
  writeFileSync(join(mir, 'wal', 'S01.p0.s0.e1'), Buffer.alloc(300));
  writeFileSync(join(ex, 'run', 'ckpt', 'S01.p0.g1.ckpt'), 'ck'); writeFileSync(join(ex, 'run', 'composition.json'), '{}');
  const fin = { status: 'complete', finalized: true, key_destroyed: true, composition_sha256: 'c'.repeat(64) };
  for (const bad of [{ ...fin, finalized: false }, { ...fin, key_destroyed: false }, { ...fin, status: 'hold' }, null]) {
    assert.throws(() => D.retireWal({ root: x.runDir, ord: 0, run_id: 'r0', exDir: ex, mirExDir: mir, result: bad }), /only after complete/);
  }
  assert.equal(readdirSync(join(ex, 'run', 'wal')).length, 2, 'nothing removed on a refusal');
  const r = D.retireWal({ root: x.runDir, ord: 0, run_id: 'r0', exDir: ex, mirExDir: mir, result: fin });
  assert.deepEqual(r, { retired: 3, bytes: 800 });
  assert.deepEqual(readdirSync(join(ex, 'run', 'wal')), []); assert.deepEqual(readdirSync(join(mir, 'wal')), []);
  assert.ok(existsSync(join(ex, 'run', 'ckpt', 'S01.p0.g1.ckpt')) && existsSync(join(ex, 'run', 'composition.json')));
  const rec = readFileSync(join(x.runDir, D.RETIRED_FILE), 'utf8').trim().split('\n').map((l) => JSON.parse(l));
  assert.equal(rec.length, 1); assert.equal(rec[0].bytes, 800); assert.equal(rec[0].composition_sha256, 'c'.repeat(64));
  assert.deepEqual(rec[0].files.map((f) => `${f.where}/${f.name}:${f.bytes}`), ['run/S01.p0.s0.e1:300', 'run/S01.p1.s0.e1:200', 'mirror/S01.p0.s0.e1:300']);
  assert.deepEqual(D.retireWal({ root: x.runDir, ord: 0, run_id: 'r0', exDir: ex, mirExDir: mir, result: fin }), { retired: 0, bytes: 0 });
  assert.equal(readFileSync(join(x.runDir, D.RETIRED_FILE), 'utf8').trim().split('\n').length, 1, 'a second call writes nothing');
});

test('start records the disk budget (180 GB default, TK_DISK_BUDGET_GB) and refuses a budget below 2 x the largest execution WAL + reserve', async () => {
  const x = await launched('budget-default');
  const rec = JSON.parse(readFileSync(join(x.runDir, 'launch-record.json'), 'utf8'));
  assert.equal(rec.disk_budget_bytes, 180e9); assert.equal(rec.disk_reserve_bytes, D.DEFAULT_RESERVE_BYTES); assert.ok(rec.max_execution_wal_bytes > 11.7 * GiB);
  const y = await launched('budget-env', { TK_DISK_BUDGET_GB: '150' });
  assert.equal(JSON.parse(readFileSync(join(y.runDir, 'launch-record.json'), 'utf8')).disk_budget_bytes, 150e9);
  const z = dirs('budget-low');
  await assert.rejects(L.start({ runDir: z.runDir, mirrorDir: z.mirrorDir, env: { TK_DISK_BUDGET_GB: '20' }, deps: { cloneState: cloneOk, spawnSync: cleanGit(), checkPh0: ph0Ok, noSpawn: true, bootId: () => 'b1' } }), /disk budget .* below 2 x the largest execution WAL/);
  assert.equal(existsSync(join(z.runDir, 'launch-record.json')), false);
  await assert.rejects(L.start({ runDir: z.runDir, mirrorDir: z.mirrorDir, env: { TK_DISK_BUDGET_GB: '1e3' }, deps: { cloneState: cloneOk, spawnSync: cleanGit(), checkPh0: ph0Ok, noSpawn: true, bootId: () => 'b1' } }), /bad disk budget/);
  assert.throws(() => L.parseArgs(['resume', '--run-dir', '/r', '--disk-budget-gb', '-5']), /bad disk budget/);
  assert.equal(L.parseArgs(['resume', '--run-dir', '/r', '--disk-budget-gb', '190']).diskBudgetGb, '190');
});

test('worker: finalized executions have their WAL retired at once (run + mirror), so disk use stays at about one execution', async () => {
  const x = await launched('retire-run'); const cli = fakeCli({ walBytes: 5000 });
  const plans = [0, 1, 2].map((i) => walPlan(`r${i}`, [[100]], 50, 100)); // 5084 B projected each
  const r = await W(x, { startOrResume: cli.fn, runTk: fakeTk(plans) });
  assert.equal(r.status, 'COUNT-DONE');
  for (const o of ['0000', '0001', '0002']) {
    assert.deepEqual(readdirSync(join(x.runDir, 'ex', o, 'run', 'wal')), []); assert.deepEqual(readdirSync(join(x.mirrorDir, 'ex', o, 'wal')), []);
    assert.ok(existsSync(join(x.runDir, 'ex', o, 'run', 'composition.json')));
  }
  const rec = readFileSync(join(x.runDir, D.RETIRED_FILE), 'utf8').trim().split('\n').map((l) => JSON.parse(l));
  assert.deepEqual(rec.map((l) => [l.ord, l.bytes]), [[0, 10000], [1, 10000], [2, 10000]]);
  assert.match(readFileSync(join(x.runDir, 'launcher.log'), 'utf8'), /exec 2 r2 wal retired: 2 files, 10000 bytes/);
});

test('worker: the pre-start guard stops cleanly BEFORE a key draw (stopped-disk-guard, lock released, no HOLD); resume with room finishes without redrawing', async () => {
  const x = await launched('guard'); const cli = fakeCli({ walBytes: 10 });
  const plans = [0, 1, 2].map((i) => walPlan(`r${i}`, [[100]], 50, 100));
  let calls = 0;
  const check = (o) => { calls += 1; return calls === 2 ? { ok: false, why: 'budget', used_bytes: 1, projected_wal_bytes: D.walBytesForPlan(o.plan) } : { ok: true }; };
  const r = await W(x, { startOrResume: cli.fn, runTk: fakeTk(plans), disk: { check } });
  assert.equal(r.status, 'STOPPED-DISK-GUARD'); assert.match(r.why, /DISK-GUARD: execution 1 \(r1\) not started: budget/);
  assert.equal(cli.draws, 1, 'only execution 0 drew a key');
  assert.equal(existsSync(join(x.runDir, 'ex', '0001')), false, 'nothing was written for the refused execution');
  const st = JSON.parse(readFileSync(join(x.runDir, 'tk-state.json'), 'utf8'));
  assert.equal(st.status, 'stopped-disk-guard'); assert.equal(st.detail.why, 'budget');
  assert.equal(existsSync(join(x.runDir, 'TK-LOCK')), false, 'lock released');
  assert.equal(existsSync(join(x.runDir, 'tk-result.json')), false);
  const seams = { readBootId: () => 'b1', readBtime: () => Math.floor(Date.now() / 1000) - 60, pidAlive: () => false, spawnDetached: () => { throw new Error('must not spawn'); } };
  const wk = L.tkWake({ runDir: x.runDir, cpus: '2-7', seams });
  assert.equal(wk.act, false); assert.equal(wk.why, 'tk-stopped-disk-guard'); assert.match(wk.alert, /disk guard/);
  // the operator frees space (or raises the budget) and resumes: ord 0 is only read, 1 and 2 start, one draw each
  const cli2 = fakeCli({ walBytes: 10 });
  const r2 = await W(x, { startOrResume: cli2.fn, runTk: fakeTk(plans) }, { diskBudgetGb: '190' });
  assert.equal(r2.status, 'COUNT-DONE'); assert.deepEqual(cli2.calls.map((c) => c.cmd), ['resume', 'start', 'start']); assert.equal(cli2.draws, 2);
  const sess = readFileSync(join(x.runDir, 'sessions.jsonl'), 'utf8').trim().split('\n').map((l) => JSON.parse(l));
  assert.equal(sess[1].disk_budget_bytes, 190e9); assert.equal(sess[1].disk_budget_override, true); assert.equal(sess[0].disk_budget_bytes, 180e9);
});

test('worker: the real guard refuses an execution whose WAL cannot fit the recorded budget (no key drawn)', async () => {
  const x = await launched('guard-real');
  const cli = fakeCli();
  const huge = walPlan('big', [[200e9]], 1, 2 ** 31); // 200 GB of WAL per copy
  const r = await W(x, { startOrResume: cli.fn, runTk: fakeTk([huge]) });
  assert.equal(r.status, 'STOPPED-DISK-GUARD'); assert.match(r.why, /not started: budget/); assert.equal(cli.draws, 0);
});

test('worker: the in-flight emergency guard asks the supervisor for an operator stop (disk-space) once and ends as stopped-disk-guard', async () => {
  const x = await launched('emergency');
  let release; const gate = new Promise((res) => { release = res; });
  const cli = fakeCli({ hold: async () => { await gate; return { status: 'hold', why: 'operator-stop' }; } });
  const stops = [];
  const r = await W(x, { startOrResume: cli.fn, runTk: fakeTk([walPlan('r0', [[10]], 1, 10)]), diskMonitorMs: 5,
    monitorTick: () => ({ stop: true, why: 'free-space-local', used_bytes: 1, free_local: 0 }),
    requestStop: async (o) => { stops.push(o); setTimeout(release, 20); return 'ctl'; } });
  assert.equal(r.status, 'STOPPED-DISK-GUARD'); assert.match(r.why, /emergency stop of execution 0 \(free-space-local\)/);
  assert.equal(stops.length, 1); assert.deepEqual({ role: stops[0].role, reason: stops[0].reason }, { role: 'supervisor', reason: 'disk-space' });
  assert.equal(stops[0].runDir, join(x.runDir, 'ex', '0000'));
  assert.equal(JSON.parse(readFileSync(join(x.runDir, 'tk-state.json'), 'utf8')).status, 'stopped-disk-guard');
});

test('monitorTick: over budget or under the free-space floor on either filesystem', () => {
  const du = (m) => (d) => m[d] ?? 0;
  assert.equal(D.monitorTick({ runDir: '/r', mirrorDir: '/m', budgetBytes: 100, floorBytes: 10, du: du({ '/r': 60, '/m': 40 }), free: () => 1e6 }).stop, false);
  assert.equal(D.monitorTick({ runDir: '/r', mirrorDir: '/m', budgetBytes: 100, floorBytes: 10, du: du({ '/r': 61, '/m': 40 }), free: () => 1e6 }).why, 'budget');
  assert.equal(D.monitorTick({ runDir: '/r', mirrorDir: '/m', budgetBytes: 100, floorBytes: 10, du: du({}), free: (d) => (d === '/r' ? 9 : 1e6) }).why, 'free-space-local');
  assert.equal(D.monitorTick({ runDir: '/r', mirrorDir: '/m', budgetBytes: 100, floorBytes: 10, du: du({}), free: (d) => (d === '/m' ? 9 : 1e6) }).why, 'free-space-mirror');
});

test('status: keyless summary of progress, ETA estimate, disk use, retired WAL and the last checkpoint', async () => {
  const x = await launched('status'); const cli = fakeCli({ walBytes: 4000 });
  await W(x, { startOrResume: cli.fn, runTk: fakeTk([walPlan('r0'), walPlan('r1')]) });
  const s = L.tkStatus({ runDir: x.runDir });
  assert.equal(s.state, 'done'); assert.equal(s.planned_executions, 255); assert.equal(s.finalized_executions, 2);
  assert.equal(s.wal_retired_bytes, 16000); assert.equal(s.disk_budget_bytes, 180e9); assert.equal(s.last_checkpoint.ord, 1);
  assert.ok(s.disk_used_bytes > 0 && s.disk_used_bytes < 1e6);
  const t = L.statusText(s);
  for (const re of [/^T-K status: done/m, /executions: 2 of 255 planned finalized/, /exposure H: .* of 715\.9 part-hours/, /ETA for the planned executions \(estimate/, /disk: .* used of 180\.0 GB budget/, /last checkpoint: ord 1 S01\.p0\.g1\.ckpt/]) assert.match(t, re);
  assert.equal(L.tkStatus({ runDir: join(x.d, 'none') }).state, 'no-run');
  assert.equal(L.parseArgs(['status', '--run-dir', '/r']).cmd, 'status');
});

test('smoke: scales part_outcomes only, labels every row as not evidence, refuses a T-K run-dir or a non-empty dir', async () => {
  const e = TK_ENTRIES.find((k) => k.key === 'shuffle-1000/2');
  const s = smokeEntry(e, 1000);
  assert.equal(s.part_outcomes, Math.ceil(e.part_outcomes / 1000)); assert.equal(s.S, e.S); assert.equal(s.B, e.B); assert.equal(s.rep, e.rep);
  assert.equal(e.part_outcomes, 31250000, 'the frozen entry is not mutated');
  assert.throws(() => smokeEntry(e, 0), /scale/);
  const x = await launched('smoke-tk');
  await assert.rejects(smoke({ dir: x.runDir, startOrResume: async () => { throw new Error('must not run'); } }), /T-K run-dir/);
  const d = join(SCR, 'smoke-nonempty'); mkdirSync(d); writeFileSync(join(d, 'x'), '');
  await assert.rejects(smoke({ dir: d, startOrResume: async () => { throw new Error('must not run'); } }), /new or empty/);
  const ok = join(SCR, 'smoke-ok'); const cli = fakeCli({ walBytes: 123 });
  const rows = await smoke({ dir: ok, scale: 100000, entries: ['randomInt/1', 'shuffle-52/1'], startOrResume: cli.fn, stamp: 't' });
  assert.equal(rows.length, 2); assert.ok(rows.every((r) => r.label === SMOKE_LABEL && r.finalized === true && r.wal_retired === 246 && r.wal_projected > 0));
  assert.match(rows[0].run_id, /^smoke-t-e0000$/);
});

import { fitEntries, projectTk, PROJECTION_LABEL } from '../verification/ops/a25-8-tk-project.mjs';

const smokeRow = (entry, outcomes, wall_ms) => ({ label: SMOKE_LABEL, entry, finalized: true, outcomes, wall_ms });
test('projection: a two-scale fit recovers fixed cost and per-outcome wall; one scale is an upper bound', () => {
  const f = fitEntries([smokeRow('e', 1000, 1500), smokeRow('e', 3000, 3500), smokeRow('g', 1000, 800)]);
  assert.equal(f.e.fit, 'two-scale'); assert.ok(Math.abs(f.e.a - 500) < 1e-9); assert.ok(Math.abs(f.e.b - 1) < 1e-12);
  assert.deepEqual(f.g, { a: 0, b: 0.8, fit: 'one-scale' });
  assert.throws(() => fitEntries([{ ...smokeRow('e', 1, 1), label: 'x' }]), /smoke label/);
  assert.throws(() => fitEntries([{ ...smokeRow('e', 1, 1), finalized: false }]), /not finalized/);
});
test('projection: the frozen 255-execution plan, H against the stop target, extra fill rounds capped at 3', () => {
  const m = L.materialize(L.loadKTests());
  const keys = [...new Set(m.tk.executions.map((x) => x.entry))];
  const slow = Object.fromEntries(keys.map((k) => [k, { a: 0, b: 1e-3, fit: 'one-scale' }]));
  const p = projectTk({ fit: slow, executions: m.tk.executions });
  assert.equal(p.label, PROJECTION_LABEL); assert.equal(p.executions, 255); assert.equal(p.w_parts, 8);
  assert.ok(p.planned.h_part_hours > 0 && Math.abs(p.planned.h_part_hours - 8 * p.planned.wall_h) < 1e-6);
  const need = Math.ceil(715.9 / p.planned.h_part_hours);
  if (p.planned.h_part_hours >= 715.9) assert.equal(p.extra_fill_rounds, 0);
  const fast = Object.fromEntries(keys.map((k) => [k, { a: 0, b: 1e-9, fit: 'one-scale' }]));
  const q = projectTk({ fit: fast, executions: m.tk.executions });
  assert.equal(q.extra_fill_rounds, 3); assert.equal(q.hold_risk, true); assert.equal(q.stop_h_met, false);
  assert.ok(need >= 1);
  assert.throws(() => projectTk({ fit: {}, executions: m.tk.executions }), /no smoke rows/);
});


test('stop: --at must carry a zone; the request file records at, drain and the request time; due only once at_ms has passed; unreadable = due now', async () => {
  const x = await launched('stopreq');
  assert.throws(() => L.requestTkStop({ runDir: x.runDir, at: '2026-12-17T08:00:00' }), /with a zone/);
  const o = L.requestTkStop({ runDir: x.runDir, at: '2026-12-17T08:00:00+01:00', now: 0 });
  assert.equal(o.at_ms, Date.parse('2026-12-17T07:00:00Z')); assert.equal(o.drain, false);
  assert.equal(L.stopDue(x.runDir, o.at_ms - 1), null); assert.equal(L.stopDue(x.runDir, o.at_ms).at_ms, o.at_ms);
  writeFileSync(join(x.runDir, L.STOP_REQUEST), 'not json');
  assert.equal(L.stopDue(x.runDir, 0).unreadable, true);
  const d = dirs('no-record'); assert.throws(() => L.requestTkStop({ runDir: d.runDir }), /no launch record/);
  assert.equal(L.parseArgs(['stop', '--run-dir', '/r', '--at', '2026-12-17T08:00:00+01:00', '--drain']).drain, true);
  assert.throws(() => L.parseArgs(['resume', '--run-dir', '/r', '--at', 'x']), /belong to stop/);
});

test('worker: a due stop between executions starts nothing (no key drawn), ends stopped-operator; the watchdog does not resume it; resume consumes the request and finishes with no redraw', async () => {
  const x = await launched('opstop-between');
  const cli = fakeCli(); let now = 1000;
  const plans = [walPlan('s0', [[10]], 1, 10), walPlan('s1', [[10]], 1, 10)];
  let calls = 0;
  const stopAfterFirst = () => (calls++ >= 1 ? { at_ms: 0, at_iso: 'x', drain: false } : null);
  const r = await W(x, { startOrResume: cli.fn, runTk: fakeTk(plans), stopCheck: stopAfterFirst, now: () => now });
  assert.equal(r.status, 'STOPPED-OPERATOR'); assert.match(r.why, /execution 1 \(s1\) not started: operator stop/);
  assert.equal(cli.draws, 1); assert.equal(existsSync(join(x.runDir, 'ex', '0001', 'plan.json')), false);
  assert.equal(JSON.parse(readFileSync(join(x.runDir, 'tk-state.json'), 'utf8')).status, 'stopped-operator');
  assert.ok(existsSync(join(x.runDir, L.STATUS_FILE)));
  const wd = L.tkWake({ runDir: x.runDir, cpus: '2-7', seams: { readBootId: () => 'b1', readBtime: () => 1, pidAlive: () => false, spawnDetached: () => assert.fail('no spawn') } });
  assert.deepEqual([wd.act, wd.why, wd.alert], [false, 'tk-stopped-operator', null]);
  L.requestTkStop({ runDir: x.runDir, now: 5 });
  now = 2000;
  const r2 = await W(x, { startOrResume: cli.fn, runTk: fakeTk(plans), now: () => now });
  assert.equal(r2.status, 'COUNT-DONE'); assert.equal(cli.draws, 2);
  assert.equal(existsSync(join(x.runDir, L.STOP_REQUEST)), false); assert.ok(existsSync(join(x.runDir, 'stop-request.consumed-2000.json')));
  assert.deepEqual(cli.calls.map((c) => c.cmd), ['start', 'resume', 'start']); // the finalized execution is only re-read
});

test('worker: a due stop with an execution in flight asks the supervisor for the operator stop (host-maintenance) once, ends stopped-operator, and a scheduled request survives a watchdog-style resume until due', async () => {
  const x = await launched('opstop-inflight');
  let release; const gate = new Promise((res) => { release = res; });
  const cli = fakeCli({ hold: async () => { await gate; return { status: 'hold', why: 'operator-stop' }; } });
  const stops = []; let due = false;
  const r = await W(x, { startOrResume: cli.fn, runTk: fakeTk([walPlan('f0', [[10]], 1, 10)]), ctlMs: 5,
    stopCheck: () => { const v = due ? { at_ms: 1, at_iso: 't', drain: false } : null; due = true; return v; },
    requestStop: async (o) => { stops.push(o); setTimeout(release, 20); return 'ctl'; } });
  assert.equal(r.status, 'STOPPED-OPERATOR'); assert.match(r.why, /stopped in flight/);
  assert.equal(stops.length, 1); assert.deepEqual({ role: stops[0].role, reason: stops[0].reason, runDir: stops[0].runDir }, { role: 'supervisor', reason: 'host-maintenance', runDir: join(x.runDir, 'ex', '0000') });
  const y = await launched('opstop-future');
  L.requestTkStop({ runDir: y.runDir, at: '2099-01-01T08:00:00+01:00' });
  writeFileSync(join(y.runDir, 'tk-state.json'), JSON.stringify({ status: 'running' }));
  const r3 = await W(y, { startOrResume: fakeCli().fn, runTk: fakeTk([walPlan('g0', [[10]], 1, 10)]) });
  assert.equal(r3.status, 'COUNT-DONE'); assert.ok(existsSync(join(y.runDir, L.STOP_REQUEST)), 'a not-yet-due request is kept');
});

test('worker: drain lets the execution in flight finish and stops before the next one', async () => {
  const x = await launched('opstop-drain');
  const cli = fakeCli(); const stops = [];
  const plans = [walPlan('d0', [[10]], 1, 10), walPlan('d1', [[10]], 1, 10)];
  let n = 0;
  const r = await W(x, { startOrResume: cli.fn, runTk: fakeTk(plans), ctlMs: 1, requestStop: async (o) => { stops.push(o); },
    stopCheck: () => (n++ >= 1 ? { at_ms: 0, at_iso: 'x', drain: true } : null) });
  assert.equal(r.status, 'STOPPED-OPERATOR'); assert.equal(stops.length, 0); assert.equal(cli.draws, 1);
});

test('status: the status file carries progress, throughput, disk, restarts, error lines, last checkpoint and the stop request', async () => {
  const x = await launched('statusfile');
  await W(x, { startOrResume: fakeCli().fn, runTk: fakeTk([walPlan('t0', [[10]], 1, 10)]) });
  const s = JSON.parse(readFileSync(join(x.runDir, L.STATUS_FILE), 'utf8'));
  for (const k of ['state', 'H_part_hours', 'throughput_part_hours_per_hour', 'executions_per_hour', 'disk_used_bytes', 'free_bytes', 'restarts', 'error_lines', 'last_checkpoint', 'stop_request', 'status_written_iso']) assert.ok(k in s, k);
  assert.equal(s.state, 'done'); assert.equal(s.restarts, 0); assert.ok(s.last_checkpoint);
  assert.match(L.statusText(L.tkStatus({ runDir: x.runDir })), /restarts 0/);
});

test('status: H_part_hours stays numeric while running after an execution start write, and is recovered from finalized EVENTS if progress was dropped', async () => {
  const x = await launched('h-progress');
  const hb = (t) => ({ kind: 'hb', boot_id: 'b1', t_mono_ns: String(t), parts: [{ part: 'S01/0', helper_live: true }] });
  const cli = fakeCli({ walBytes: 100 });
  const orig = cli.fn;
  cli.fn = async (o) => {
    const r = await orig(o);
    writeFileSync(join(o.runDir, 'run', 'EVENTS.s1'), `${JSON.stringify({ kind: 'session', boot_id: 'b1' })}\tmac\n${JSON.stringify(hb(0))}\tmac\n${JSON.stringify(hb(3.6e12))}\tmac\n`);
    return r;
  };
  let sawStart = false;
  const sor = async (o) => {
    if (sawStart) {
      const mid = L.tkStatus({ runDir: x.runDir });
      assert.equal(typeof mid.H_part_hours, 'number', `execution-start state write dropped progress: ${JSON.stringify(mid)}`);
    }
    return cli.fn(o);
  };
  const tk = async ({ runExecution, onProgress }) => {
    const r0 = await runExecution(walPlan('h0', [[10]], 1, 10));
    onProgress({ idx: 0, kind: 'fill', entry: 'e', H: 1, excluded: { segments: 0, fsync: 0, replay: 0, pauses: 0, pair_rerun: false } });
    sawStart = true;
    const r1 = await runExecution(walPlan('h1', [[10]], 1, 10));
    return { status: 'COUNT-DONE', H: 2, report: { pass: true }, count: [{ ...r0, kind: 'fill', entry: 'e' }, { ...r1, kind: 'fill', entry: 'e' }], extra_rounds: 0 };
  };
  await W(x, { startOrResume: sor, runTk: tk });
  const st = JSON.parse(readFileSync(join(x.runDir, 'tk-state.json'), 'utf8'));
  writeFileSync(join(x.runDir, 'tk-state.json'), JSON.stringify({ status: 'running', boot_id: st.boot_id, pid: st.pid, updated_ms: st.updated_ms }));
  const recovered = L.tkStatus({ runDir: x.runDir });
  assert.equal(typeof recovered.H_part_hours, 'number');
  assert.ok(recovered.H_part_hours > 0, `expected exposure from finalized EVENTS, got ${recovered.H_part_hours}`);
});

test('in-flight operator stop: SIGTERM does not skip grant cleanup; tk-state and status.json are stopped-operator; defined exit; no G-60', async () => {
  const x = await launched('opstop-sigterm');
  const driver = join(SCR, 'opstop-sigterm-driver.mjs');
  writeFileSync(driver, `
    import { writeFileSync, mkdirSync, existsSync } from 'node:fs';
    import { join } from 'node:path';
    import * as E from ${JSON.stringify(join(process.cwd(), 'test/fixtures/a25-8-sup-env.mjs'))};
    import * as SUP from ${JSON.stringify(join(process.cwd(), 'verification/harness/a25-8-supervisor.mjs'))};
    import { startOrResume } from ${JSON.stringify(join(process.cwd(), 'verification/ops/a25-8-run.mjs'))};
    import { evidenceRunKey, writeKeyFile, readKeyFile, destroyKeyFile } from ${JSON.stringify(join(process.cwd(), 'verification/harness/a25-8-key.mjs'))};
    import * as L from ${JSON.stringify(join(process.cwd(), 'verification/ops/a25-8-tk-launch.mjs'))};
    const runDir = ${JSON.stringify(x.runDir)};
    let grantOpen = false, grantClosed = false;
    const deps = {
      withGrant: async (fn) => { grantOpen = true; try { return await fn({ open: true, n: 1 }); } finally { grantOpen = false; grantClosed = true; } },
      drawKey: (g) => Buffer.from(evidenceRunKey(g, { env: {}, ev: { token: () => 'tok-opstop' } })),
      writeKey: writeKeyFile, readKey: readKeyFile, destroyKey: destroyKeyFile,
      grantView: () => E.grantView(),
      runSession: async (o) => SUP.runSession({ ...o, tickMs: 20 }),
      readFinalState: SUP.readFinalState, supervisorSigterm: SUP.supervisorSigterm, bootId: () => 'boot-1',
      bind: (plan, dir) => ({ binding: E.binding, expect: E.expect(), helperExpect: E.helperExpect(), kTests: E.K, consumersFor: E.consumersFor,
        seams: E.seams({ spawnPart: E.fakeSpawnPart(plan.run_id, { faults: { 1: 'slow' } }) }) }),
    };
    const stopWhenLive = setInterval(() => {
      const ctl = join(runDir, 'ex', '0000', 'run', 'ctl');
      if (!existsSync(ctl)) return;
      const f = join(ctl, 'stop-1.json');
      if (!existsSync(f)) writeFileSync(f, JSON.stringify({ target_role: 'supervisor', reason: 'host-maintenance', part: null }));
    }, 20);
    const r = await L.work({ runDir, env: {}, deps: {
      cloneState: () => ({ ok: true, why: [] }),
      spawnSync: (cmd, args) => ({ status: 0, stdout: args[0] === 'rev-parse' ? ${JSON.stringify(HEAD + '\n')} : '', stderr: '' }),
      readiness: () => ({ ready: true }), bootId: () => 'b1', startHeartbeat: () => ({ stop() {} }),
      startOrResume: (o) => startOrResume(o, deps),
      runTk: async ({ runExecution }) => {
        const plan = E.a8Plan({ run_id: 'op0', M: 3000, N: 2, S: 2, B: 32 });
        await runExecution(plan);
        return { status: 'COUNT-DONE', H: 1, report: { pass: true }, count: [], extra_rounds: 0 };
      },
    }});
    clearInterval(stopWhenLive);
    writeFileSync(join(runDir, 'driver-out.json'), JSON.stringify({ r, grantOpen, grantClosed, exitCode: process.exitCode ?? 0 }));
    if (r && r.status === 'STOPPED-OPERATOR') process.exitCode = 5;
  `);
  const p = spawnSync(process.execPath, [driver], { encoding: 'utf8', env: { ...process.env, NODE_OPTIONS: '' }, timeout: 60000 });
  assert.doesNotMatch(`${p.stdout}${p.stderr}`, /G-60/);
  assert.equal(p.status, 5, `exit ${p.status} signal ${p.signal}\n${p.stdout}\n${p.stderr}`);
  const out = JSON.parse(readFileSync(join(x.runDir, 'driver-out.json'), 'utf8'));
  assert.equal(out.grantClosed, true, 'evidence grant finally must run');
  assert.equal(out.grantOpen, false);
  assert.equal(out.r.status, 'STOPPED-OPERATOR');
  assert.equal(JSON.parse(readFileSync(join(x.runDir, 'tk-state.json'), 'utf8')).status, 'stopped-operator');
  assert.equal(JSON.parse(readFileSync(join(x.runDir, L.STATUS_FILE), 'utf8')).state, 'stopped-operator');
});
