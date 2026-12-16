// CoS 18:10 (L): the T-K launcher (verification/ops/a25-8-tk-launch.mjs). Fake git / check:ph0 / run CLI / runTk seams;
// nothing here starts T-K, draws a real key or touches the repo tree. Scratch lives under os.tmpdir() (the gate's TMPDIR).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { lstatSync, symlinkSync, realpathSync, rmSync as rm2 } from 'node:fs';
import { mkdtempSync, rmSync, readFileSync, writeFileSync, existsSync, mkdirSync, readdirSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import * as E from './fixtures/a25-8-sup-env.mjs';
import * as L from '../verification/ops/a25-8-tk-launch.mjs';
import { evidenceRunKey, writeKeyFile, readKeyFile, destroyKeyFile } from '../verification/harness/a25-8-key.mjs';
import * as SUP from '../verification/harness/a25-8-supervisor.mjs';
import { startOrResume } from '../verification/ops/a25-8-run.mjs';
import { runTk } from '../verification/harness/a25-8-tk.mjs';
import { resumeCommand } from '../verification/ops/a25-8-resume-watchdog.mjs';

const SCR = mkdtempSync(join(tmpdir(), 'rng-a25-8-tkl-'));
process.on('exit', () => { try { rmSync(SCR, { recursive: true, force: true }); } catch { /* best effort */ } });
const sha = (t) => createHash('sha256').update(t).digest('hex');
const HEAD = 'a'.repeat(40);
const cleanGit = (head = HEAD, porcelain = '') => (cmd, args) => ({ status: 0, stdout: args[0] === 'rev-parse' ? `${head}\n` : porcelain, stderr: '' });
const ph0Ok = () => ({ exit: 0, readiness_line: 'harness readiness: READY (rule 8 df fixed 76 of 76 df-null entries, 0 open; x)', output_sha256: 'f'.repeat(64), tmpdir: '/x' });
const dirs = (n) => { const d = mkdtempSync(join(SCR, `${n}-`)); return { d, runDir: join(d, 'run-root'), mirrorDir: join(d, 'mirror-root') }; };
const cloneOk = () => ({ ok: true, why: [] }); // the D22-5 clone state is faked here; the real check is tested below
const tree = (dir) => (existsSync(dir) ? readdirSync(dir, { recursive: true }).sort() : null);

test('canonicalJson sorts keys at every depth and refuses BigInt / non-finite numbers', () => {
  assert.equal(L.canonicalJson({ b: 1, a: { d: [3, { z: 1, y: 2 }], c: null } }), '{"a":{"c":null,"d":[3,{"y":2,"z":1}]},"b":1}');
  assert.throws(() => L.canonicalJson({ a: 1n }), /BigInt/);
  assert.throws(() => L.canonicalJson({ a: NaN }), /non-finite/);
  assert.equal(L.canonicalJson(L.planDocument({ plan_digest: 'd', executions: [] })), L.canonicalJson(L.planDocument({ executions: [], plan_digest: 'd' })));
});

test('dry-run prints the plan and writes NOTHING (api and CLI)', () => {
  const { d, runDir, mirrorDir } = dirs('dry');
  const before = tree(d);
  const r = L.dryRun({ runDir, mirrorDir });
  assert.equal(r.dry_run, true); assert.equal(r.writes, 'nothing'); assert.equal(r.executions, 255); assert.equal(r.w_parts, 8); assert.equal(r.preflight_ok, true);
  assert.match(r.plan_sha256, /^[0-9a-f]{64}$/); assert.match(r.plan_digest, /^[0-9a-f]{64}$/);
  assert.deepEqual(tree(d), before); assert.equal(existsSync(runDir), false); assert.equal(existsSync(mirrorDir), false);
  const c = spawnSync(process.execPath, ['verification/ops/a25-8-tk-launch.mjs', 'dry-run', '--run-dir', runDir, '--mirror-dir', mirrorDir], { encoding: 'utf8', cwd: E.ROOT });
  assert.equal(c.status, 0, c.stderr); assert.equal(JSON.parse(c.stdout).plan_sha256, r.plan_sha256);
  assert.deepEqual(tree(d), before); assert.equal(existsSync(runDir), false);
});

test('start refuses (and writes nothing) when: the seam env var is defined (even 0 or empty), the tree is dirty, check:ph0 is not READY, a /tmp path, an existing record', async () => {
  for (const v of ['0', '1', '']) {
    const { d, runDir, mirrorDir } = dirs('env'); const before = tree(d);
    await assert.rejects(L.start({ runDir, mirrorDir, env: { OPEN_RNG_FORCE_NOT_READY: v }, deps: { cloneState: cloneOk, spawnSync: cleanGit(), checkPh0: ph0Ok, noSpawn: true } }), /OPEN_RNG_FORCE_NOT_READY is defined/, v);
    assert.deepEqual(tree(d), before); assert.equal(existsSync(runDir), false);
  }
  { const { d, runDir, mirrorDir } = dirs('dirty'); const before = tree(d);
    await assert.rejects(L.start({ runDir, mirrorDir, env: {}, deps: { cloneState: cloneOk, spawnSync: cleanGit(HEAD, ' M src/x.ts\n?? stray.txt\n'), checkPh0: ph0Ok, noSpawn: true } }), /tree is not clean \(2 path/);
    assert.deepEqual(tree(d), before); assert.equal(existsSync(runDir), false); }
  { const { runDir, mirrorDir } = dirs('nm'); // node_modules lines are excepted, as in post-suite-clean
    const s = L.gitState('/x', cleanGit(HEAD, '!! node_modules/\n!! a/node_modules/b\n')); assert.equal(s.clean, true); void runDir; void mirrorDir; }
  const bad = [
    ['exit 1', () => { throw new Error('a25-8-tk-launch: refused: check:ph0 is not green (exit 1)'); }, /check:ph0 is not green/],
  ];
  for (const [n, ph0, re] of bad) { const { d, runDir, mirrorDir } = dirs('ph0'); const before = tree(d);
    await assert.rejects(L.start({ runDir, mirrorDir, env: {}, deps: { cloneState: cloneOk, spawnSync: cleanGit(), checkPh0: ph0, noSpawn: true } }), re, n); assert.deepEqual(tree(d), before); assert.equal(existsSync(runDir), false); }
  // the real checkPh0 judging a fake npm: exit 0 without the READY line, READY with an open df, non-zero exit, a spawn error
  const tb = join(SCR, 'ph0-tmp'); mkdirSync(tb);
  const run = (status, stdout, error) => () => ({ status, stdout, stderr: '', error });
  assert.throws(() => L.checkPh0(E.ROOT, { tmpBase: tb, run: run(0, 'harness readiness: NOT-READY (rule 8 df fixed 61 of 76 df-null entries, 15 open;') }), /did not report READY/);
  assert.throws(() => L.checkPh0(E.ROOT, { tmpBase: tb, run: run(0, 'harness readiness: READY (rule 8 df fixed 70 of 76 df-null entries, 0 open;') }), /did not report READY/);
  assert.throws(() => L.checkPh0(E.ROOT, { tmpBase: tb, run: run(1, 'harness readiness: READY (rule 8 df fixed 76 of 76 df-null entries, 0 open;') }), /not green \(exit 1\)/);
  assert.throws(() => L.checkPh0(E.ROOT, { tmpBase: tb, run: run(null, '', new Error('ENOENT')) }), /could not run/);
  const g = L.checkPh0(E.ROOT, { tmpBase: tb, run: run(0, 'a\nharness readiness: READY (rule 8 df fixed 76 of 76 df-null entries, 0 open; z)\nb') });
  assert.equal(g.exit, 0); assert.match(g.readiness_line, /^harness readiness: READY/); assert.deepEqual(readdirSync(tb), [], 'the dedicated TMPDIR is removed');
  { const { runDir, mirrorDir } = dirs('slash'); await assert.rejects(L.start({ runDir: '/tmp/tk-x', mirrorDir, env: {}, deps: { cloneState: cloneOk, spawnSync: cleanGit(), checkPh0: ph0Ok, noSpawn: true } }), /nothing under \/tmp/); void runDir; }
});

test('start (fakes): plan file + launch record written BEFORE any key draw; record cites plan sha256 + digest, force_not_ready_env unset, head, ph0; worker detached at cores 2-7, nice 19, ionice idle, SCHED_IDLE, with the preload', async () => {
  const { runDir, mirrorDir } = dirs('ok'); let spawned = null;
  const r = await L.start({ runDir, mirrorDir, env: { TMPDIR: '/dedicated' }, deps: { cloneState: cloneOk, spawnSync: cleanGit(), checkPh0: ph0Ok, bootId: () => 'boot-x', spawn: (c, a, o) => { spawned = { c, a, o }; return { pid: 4242, unref() {} }; } } });
  assert.equal(r.worker_pid, 4242);
  const rec = JSON.parse(readFileSync(join(runDir, 'launch-record.json'), 'utf8'));
  const planText = readFileSync(join(runDir, 'tk-plan.json'), 'utf8');
  assert.equal(rec.plan_sha256, sha(planText)); assert.equal(rec.plan_digest, JSON.parse(planText).plan_digest); assert.equal(rec.executions, 255);
  assert.equal(rec.force_not_ready_env, 'unset'); assert.equal(rec.head, HEAD); assert.equal(rec.tree_clean, true); assert.equal(rec.ph0.exit, 0); assert.equal(rec.boot_id, 'boot-x'); assert.equal(rec.run_dir, runDir); assert.equal(rec.mirror_dir, mirrorDir);
  assert.equal(rec.cpus, '2-7'); assert.equal(rec.w_parts, 8);
  assert.deepEqual(readdirSync(runDir).filter((f) => !['tk-plan.json', 'launch-record.json', 'launcher.log'].includes(f)), [], 'no key, no execution dir, no state before the worker');
  assert.equal(spawned.c, 'taskset'); assert.deepEqual(spawned.a.slice(0, 11), ['-c', '2-7', 'nice', '-n', '19', 'ionice', '-c', '3', 'chrt', '-i', '0']);
  assert.ok(spawned.a.includes('--import') && spawned.a.some((x) => x.endsWith('tools/ci/entropy-backstop.mjs'))); assert.equal(spawned.a.at(-5), 'run'); assert.equal(spawned.o.detached, true);
  await assert.rejects(L.start({ runDir, mirrorDir, env: {}, deps: { cloneState: cloneOk, spawnSync: cleanGit(), checkPh0: ph0Ok, noSpawn: true } }), /already has a launch record/);
});

async function launched(n, extra = {}) {
  const x = dirs(n);
  await L.start({ runDir: x.runDir, mirrorDir: x.mirrorDir, env: {}, deps: { cloneState: cloneOk, spawnSync: cleanGit(), checkPh0: ph0Ok, noSpawn: true, bootId: () => 'b1' } });
  return { ...x, ...extra };
}
const W = (x, deps = {}, env = {}) => L.work({ runDir: x.runDir, env, deps: { cloneState: cloneOk, spawnSync: cleanGit(), readiness: () => ({ ready: true }), bootId: () => 'b1', ...deps } });

test('run/resume refuses: seam env defined, HEAD != launch record, dirty tree, not READY, plan differs from tk-plan.json, a live launcher', async () => {
  const x = await launched('refuse'); const noRun = { runTk: async () => { throw new Error('must not run'); }, startOrResume: async () => { throw new Error('must not start'); } };
  await assert.rejects(W(x, noRun, { OPEN_RNG_FORCE_NOT_READY: '0' }), /is defined/);
  await assert.rejects(W(x, { ...noRun, spawnSync: cleanGit('b'.repeat(40)) }), /HEAD b+ != launch record head a+/);
  await assert.rejects(W(x, { ...noRun, spawnSync: cleanGit(HEAD, '?? x\n') }), /not clean/);
  await assert.rejects(W(x, { ...noRun, readiness: () => ({ ready: false }) }), /not READY/);
  await assert.rejects(W({ runDir: join(x.d, 'none') }, noRun), /no launch record/);
  const planPath = join(x.runDir, 'tk-plan.json'); const good = readFileSync(planPath, 'utf8');
  writeFileSync(planPath, good.replace('"w_parts":8', '"w_parts":6'));
  await assert.rejects(W(x, noRun), /differs from the recorded tk-plan/);
  writeFileSync(planPath, good);
  writeFileSync(join(x.runDir, 'TK-LOCK'), JSON.stringify({ pid: process.pid, boot_id: 'b1' }));
  await assert.rejects(W(x, noRun), /another launcher is alive/);
  assert.equal(existsSync(join(x.runDir, 'ex')), false); assert.equal(existsSync(join(x.runDir, 'keys')), false);
});

// A fake run CLI with the real on-disk shape: start writes a25-8-run.json (after a counted "draw"), resume reads it, a "finalized"
// execution has EVENTS and is complete.
function fakeCli(plan = {}) {
  const calls = []; let draws = 0; const failOrd = new Set(plan.failOrd ?? []);
  const fn = async (o) => {
    calls.push({ cmd: o.cmd, dir: o.runDir });
    if (o.cmd === 'start') { assert.equal(existsSync(join(o.runDir, 'a25-8-run.json')), false); draws += 1; mkdirSync(join(o.runDir, 'keys'), { recursive: true }); writeFileSync(join(o.runDir, 'keys', 'k.key'), 'x'); writeFileSync(join(o.runDir, 'a25-8-run.json'), JSON.stringify({ force_not_ready_env: 'unset' })); }
    else assert.ok(existsSync(join(o.runDir, 'a25-8-run.json')));
    const ord = Number(o.runDir.split('/').pop());
    if (failOrd.has(ord) && !plan.healed) return { status: 'hold', why: 'test' };
    mkdirSync(join(o.runDir, 'run'), { recursive: true });
    writeFileSync(join(o.runDir, 'run', 'EVENTS.s1'), `${JSON.stringify({ kind: 'session', boot_id: 'b1' })}\tmac\n`);
    return { status: 'complete', finalized: true, key_destroyed: true, composition_sha256: 'c'.repeat(64) };
  };
  return { fn, calls, get draws() { return draws; } };
}
const fakeTk = (n, seen = []) => async ({ runExecution }) => {
  const count = [];
  for (let i = 0; i < n; i++) { const r = await runExecution({ run_id: `r${i}`, plan_digest: `d${i}` }); seen.push(r.run_id); count.push({ ...r, kind: 'grid', entry: 'e' }); }
  return { status: 'COUNT-DONE', H: 1, report: { pass: true }, count, extra_rounds: 0 };
};

test('resume from on-disk state never redraws: a HOLD in execution 2 stops the run; the next run RESUMES 0..1 (finalized, only read), starts nothing twice, and completes', async () => {
  const x = await launched('resume'); const cli = fakeCli({ failOrd: [2] }); const seen = [];
  await assert.rejects(W(x, { startOrResume: cli.fn, runTk: fakeTk(4, seen) }), /HOLD: execution 2 \(r2\) ended .*"hold"/);
  assert.deepEqual(cli.calls.map((c) => c.cmd), ['start', 'start', 'start']); assert.equal(cli.draws, 3);
  const st = JSON.parse(readFileSync(join(x.runDir, 'tk-state.json'), 'utf8')); assert.equal(st.status, 'hold');
  // the HOLD is for review; after the operator heals execution 2 the next worker resumes every execution from disk
  const cli2 = fakeCli({ failOrd: [2], healed: true });
  const r = await W(x, { startOrResume: cli2.fn, runTk: fakeTk(4, seen) });
  assert.equal(r.status, 'COUNT-DONE');
  assert.deepEqual(cli2.calls.map((c) => c.cmd), ['resume', 'resume', 'resume', 'start'], 'ords 0..2 have a run config -> resume; only the never-started ord 3 starts');
  assert.equal(cli2.draws, 1, 'exactly one new draw (ord 3); none for ord 0..2');
  assert.equal(JSON.parse(readFileSync(join(x.runDir, 'tk-state.json'), 'utf8')).status, 'done');
  assert.ok(existsSync(join(x.runDir, 'tk-result.json')));
  assert.equal(readFileSync(join(x.runDir, 'sessions.jsonl'), 'utf8').trim().split('\n').length, 2); assert.equal(existsSync(join(x.runDir, 'TK-LOCK')), false, 'lock released');
});

// R18 F3 (CoS 20:15 CET): the worker writes its own heartbeat in the run-dir (start/stop around every worker session).
test('R18 F3: the worker owns <run-dir>/heartbeat.log (start ... stop for each session, also on a HOLD)', async () => {
  const x = await launched('hb'); const cli = fakeCli({ failOrd: [1] });
  await assert.rejects(W(x, { startOrResume: cli.fn, runTk: fakeTk(2, []) }), /HOLD/);
  const t = readFileSync(join(x.runDir, 'heartbeat.log'), 'utf8').trim().split('\n');
  assert.match(t[0], /^\d{4}-\d\d-\d\dT\S+Z pid=\d+ start interval_ms=1000 gap_ms=2500$/); assert.match(t.at(-1), / stop pauses=0 pause_total_s=0 pause_frac=0 pause_longest_s=0$/);
  assert.deepEqual({ ...L.HB_RULE }, { intervalMs: 1000, gapMs: 2500, okEveryMs: 60000, maxBytes: 1048576 });
});

test('R18 F3: startHeartbeat logs a GAP at once on a monotonic jump, an ok line per okEvery, and rotates past maxBytes (one old copy)', async () => {
  const d = mkdtempSync(join(SCR, 'hb-')); const f = join(d, 'heartbeat.log');
  let t = 0; const hb = L.startHeartbeat(f, { intervalMs: 10, okEveryMs: 1000, maxBytes: 400, mono: () => t, wall: () => 'W' });
  const wait = (ms) => new Promise((r) => setTimeout(r, ms));
  t += 10; await wait(40); t += 5000; await wait(40); t += 1000; await wait(40);
  const early = readFileSync(f, 'utf8');
  assert.match(early, /^W pid=\d+ GAP gap_ms=5000$/m, early); assert.match(early, /^W pid=\d+ ok ticks=\d+ max_gap_ms=5000 pauses=1 /m, early);
  for (let i = 0; i < 12; i++) { t += 3000; await wait(25); }
  const sm = hb.summary(); assert.equal(sm.count, 13); assert.equal(sm.longest_ms, 5000);
  hb.stop();
  const all = (existsSync(`${f}.1`) ? readFileSync(`${f}.1`, 'utf8') : '') + readFileSync(f, 'utf8');
  assert.match(all, /^W pid=\d+ GAP gap_ms=3000$/m); assert.match(all, / stop pauses=\d+ /m);
  assert.ok(existsSync(`${f}.1`), 'rotated'); assert.ok(!existsSync(`${f}.2`), 'one old copy only');
  assert.ok(readFileSync(f).length <= 400 + 200);
});

test('a key file without a run config (a crash inside the first start) is a HOLD: no second key is drawn', async () => {
  const x = await launched('orphan'); const dir = join(x.runDir, 'ex', '0000'); mkdirSync(join(dir, 'keys'), { recursive: true }); writeFileSync(join(dir, 'keys', 'k.key'), 'x');
  const cli = fakeCli();
  await assert.rejects(W(x, { startOrResume: cli.fn, runTk: fakeTk(1) }), /key file but no run config.*refusing to draw a second key/);
  assert.equal(cli.calls.length, 0); assert.equal(cli.draws, 0);
  assert.equal(JSON.parse(readFileSync(join(x.runDir, 'tk-state.json'), 'utf8')).status, 'hold');
});

test('a changed plan for an existing execution dir is a HOLD (the plan file is canonical and written once)', async () => {
  const x = await launched('planchg'); const cli = fakeCli();
  await W(x, { startOrResume: cli.fn, runTk: fakeTk(1) });
  const planFile = join(x.runDir, 'ex', '0000', 'plan.json'); assert.equal(readFileSync(planFile, 'utf8'), L.canonicalJson({ run_id: 'r0', plan_digest: 'd0' }));
  await assert.rejects(W(x, { startOrResume: cli.fn, runTk: async ({ runExecution }) => { await runExecution({ run_id: 'r0', plan_digest: 'OTHER' }); } }), /plan file differs/);
});

test('the real run CLI binding (fake helper, injected grant): start draws ONE key, the next worker RESUMES the same execution and never draws again', async () => {
  const x = await launched('real');
  const plan = E.a8Plan({ M: 3000, N: 2, S: 2, B: 32 }); let draws = 0, grants = 0, drawn = null, killAt = 1; const modes = [];
  const deps = {
    withGrant: async (fn) => { grants += 1; return fn({ open: true, n: grants }); },
    drawKey: (g) => { draws += 1; drawn = Buffer.from(evidenceRunKey(g, { env: {}, ev: { token: (q) => `tok-${q.n}` } })); return Buffer.from(drawn); },
    writeKey: writeKeyFile, readKey: readKeyFile, destroyKey: destroyKeyFile,
    grantView: () => E.grantView(), runSession: async (o) => { if (killAt-- > 0) return { status: 'stopped-for-test' }; return SUP.runSession({ ...o, tickMs: 20 }); },
    readFinalState: SUP.readFinalState, supervisorSigterm: SUP.supervisorSigterm, bootId: () => 'boot-1',
    bind: () => ({ binding: E.binding, expect: E.expect(), helperExpect: E.helperExpect(), kTests: E.K, consumersFor: E.consumersFor, seams: E.seams({ spawnPart: E.fakeSpawnPart(plan.run_id) }) }),
  };
  const sor = (o) => { modes.push(o.cmd); return startOrResume(o, deps); };
  const tk = async ({ runExecution }) => ({ status: 'COUNT-DONE', H: 0, report: null, count: [await runExecution(plan)] });
  await assert.rejects(W(x, { startOrResume: sor, runTk: tk }), /HOLD: execution 0 .*stopped-for-test/);
  assert.deepEqual(modes, ['start']); assert.equal(draws, 1);
  const r = await W(x, { startOrResume: sor, runTk: tk });
  assert.equal(r.status, 'COUNT-DONE'); assert.deepEqual(modes, ['start', 'resume']); assert.equal(draws, 1, 'resume never draws');
  assert.equal(r.count[0].run_id, plan.run_id); assert.match(r.count[0].events_sha256, /^[0-9a-f]{64}$/);
  const rec = JSON.parse(readFileSync(join(x.runDir, 'ex', '0000', 'a25-8-run.json'), 'utf8')); assert.equal(rec.force_not_ready_env, 'unset', 'the run config logs the seam variable as unset');
});

test('real runTk + fake executions on the real plan: the replay after a crash asks for the same plans in the same order (ordinals line up)', async () => {
  const kTests = L.loadKTests(); const rounds = [];
  const mk = (stopAt) => { const seq = []; let n = 0; return { seq, f: async (plan) => { if (stopAt !== null && n >= stopAt) throw new Error('crash'); n += 1; seq.push(plan.run_id); return { run_id: plan.run_id, events: [], events_sha256: 'e'.repeat(64) }; } }; };
  const a = mk(40); await assert.rejects(runTk({ kTests, runExecution: a.f }), /crash/);
  const b = mk(null); const r = await runTk({ kTests, runExecution: b.f });
  assert.deepEqual(b.seq.slice(0, 40), a.seq, 'the first 40 executions are the same plans in the same order');
  assert.equal(r.status, 'HOLD'); assert.match(r.why, /stop rule not met/); void rounds;
  assert.equal(new Set(b.seq).size, 255, 'extra rounds reuse the same plans (distinct run-dirs by ordinal)');
});

test('watchdog (keyless, no preload): no-run / done / alive / same boot / reboot -> resume command with the preload, 2-7, nice 19, ionice idle, SCHED_IDLE; one automatic resume per boot', async () => {
  const x = await launched('wd'); const spawned = [];
  const seams = (boot, alive = false) => ({ readBootId: () => boot, readBtime: () => Math.floor(Date.now() / 1000) - 60, pidAlive: () => alive, spawnDetached: (a) => spawned.push(a) });
  assert.equal(L.tkWake({ runDir: join(x.d, 'none'), cpus: '2-7', seams: seams('b2') }).why, 'no-run');
  assert.equal(L.tkWake({ runDir: x.runDir, cpus: '2-7', seams: seams('b2') }).why, 'no-state', 'a record without a state file: the worker never started');
  const cli = fakeCli(); await W(x, { startOrResume: cli.fn, runTk: async ({ runExecution }) => { await runExecution({ run_id: 'r0', plan_digest: 'd0' }); throw new Error('simulated death'); } }).catch(() => {});
  const stPath = join(x.runDir, 'tk-state.json'); const st = JSON.parse(readFileSync(stPath, 'utf8')); assert.equal(st.status, 'hold');
  writeFileSync(stPath, JSON.stringify({ ...st, status: 'running', updated_ms: Date.now() }));
  assert.equal(L.tkWake({ runDir: x.runDir, cpus: '2-7', seams: seams('b1') }).why, 'same-boot');
  writeFileSync(join(x.runDir, 'TK-LOCK'), JSON.stringify({ pid: 99, boot_id: 'b2' }));
  assert.equal(L.tkWake({ runDir: x.runDir, cpus: '2-7', seams: seams('b2', true) }).why, 'supervisor-alive');
  const dry = L.tkWake({ runDir: x.runDir, cpus: '2-7', seams: seams('b2'), dryRun: true }); assert.equal(dry.act, true); assert.equal(spawned.length, 0); assert.equal(existsSync(join(x.runDir, 'watchdog-resumes.json')), false);
  const go = L.tkWake({ runDir: x.runDir, cpus: '2-7', seams: seams('b2') }); assert.equal(go.act, true); assert.equal(spawned.length, 1);
  const a = spawned[0]; assert.deepEqual(a.slice(0, 11), ['taskset', '-c', '2-7', 'nice', '-n', '19', 'ionice', '-c', '3', 'chrt', '-i']);
  assert.ok(a.includes('--import') && a.some((s) => s.endsWith('tools/ci/entropy-backstop.mjs'))); assert.deepEqual(a.slice(-3), ['resume', '--run-dir', x.runDir]); assert.ok(a.some((s) => s.endsWith('verification/ops/a25-8-tk-launch.mjs')));
  assert.equal(L.tkWake({ runDir: x.runDir, cpus: '2-7', seams: seams('b2') }).why, 'already-resumed-this-boot'); assert.equal(spawned.length, 1);
  writeFileSync(stPath, JSON.stringify({ ...st, status: 'done' })); assert.equal(L.tkWake({ runDir: x.runDir, cpus: '2-7', seams: seams('b3') }).why, 'tk-done');
  assert.throws(() => resumeCommand({ node: 'n', cli: 'c', runDir: '/r', cpus: '2-7;x' }), /bad --cpus/);
});

test('the watchdog commands run WITHOUT the backstop preload (they only decide and spawn; the spawned command carries the preload)', () => {
  const { d, runDir } = dirs('wdcli'); mkdirSync(runDir);
  for (const argv of [['verification/ops/a25-8-tk-launch.mjs', 'watchdog', '--run-dir', runDir, '--cpus', '2-7', '--dry-run'], ['verification/ops/a25-8-resume-watchdog.mjs', '--run-dir', runDir, '--cpus', '2-7', '--dry-run']]) {
    const c = spawnSync(process.execPath, argv, { cwd: E.ROOT, encoding: 'utf8', env: { ...process.env, NODE_OPTIONS: '' } });
    assert.equal(c.status, 0, c.stderr); assert.equal(JSON.parse(c.stdout.split('\n')[0]).act, false);
  }
  assert.deepEqual(tree(d), ['run-root'], 'dry watchdog writes nothing'); void d;
});

test('parseArgs: absolute run-dir, start needs a mirror-dir, watchdog needs cpus, unknown arguments refused; the launcher holds no key code', () => {
  assert.throws(() => L.parseArgs(['run', '--run-dir', 'rel']), /absolute/);
  assert.throws(() => L.parseArgs(['start', '--run-dir', '/r']), /--mirror-dir/);
  assert.throws(() => L.parseArgs(['watchdog', '--run-dir', '/r']), /--cpus/);
  assert.throws(() => L.parseArgs(['run', '--run-dir', '/r', '--x', '1']), /unknown argument/);
  assert.throws(() => L.parseArgs(['nope']), /unknown command/);
  assert.equal(L.parseArgs(['resume', '--run-dir', '/r']).cmd, 'resume');
  const src = readFileSync(join(E.ROOT, 'verification/ops/a25-8-tk-launch.mjs'), 'utf8');
  for (const bad of ['randomBytes', 'randomFillSync', 'getRandomValues', 'evidenceRunKey', 'writeKeyFile', "from 'node:crypto'.*random"]) assert.ok(!new RegExp(bad).test(src), bad);
});

test('every execution plan survives the canonical-JSON round trip unchanged and validates (the plan file the run CLI reads is the computed plan)', () => {
  const m = L.materialize(L.loadKTests());
  assert.equal(m.executions, 255);
  const back = JSON.parse(m.text);
  for (const x of back.executions) { assert.deepEqual(SUP.validateA8Plan(x.plan), [], x.idx); assert.equal(L.canonicalJson(x.plan), L.canonicalJson(JSON.parse(JSON.stringify(m.tk.executions[x.idx].plan)))); assert.equal(x.plan.workers, 8); assert.equal(x.plan.streams[0].parts.length, 8); assert.equal(x.plan.counted, false); assert.equal(x.plan.fault_injection, false); }
  assert.equal(back.plan_digest, m.tk.plan_digest); assert.equal(m.sha256, sha(m.text));
  assert.equal(L.materialize(L.loadKTests()).sha256, m.sha256, 'deterministic: the same plan, byte for byte, on every build');
});

// ---------------------------------------------------------------------------------------------------------------
// CoS 18:55 (3) F-R15-1: start and run/work refuse outside a dedicated pinned evidence clone, before any write or key draw.
const devHead = () => spawnSync('git', ['rev-parse', 'HEAD'], { cwd: E.ROOT, encoding: 'utf8' }).stdout.trim();

test('F-R15-1: start and the worker REFUSE in the dev repo (no .git/evidence-clone.json), before ph0, any write or any key draw', async () => {
  const { d, runDir, mirrorDir } = dirs('devrepo'); const before = tree(d); let ph0Called = false;
  await assert.rejects(L.start({ runDir, mirrorDir, env: {}, deps: { checkPh0: () => { ph0Called = true; return ph0Ok(); }, noSpawn: true } }), /not a dedicated pinned evidence clone \(D22-5\).*no \.git\/evidence-clone\.json/);
  assert.equal(ph0Called, false); assert.deepEqual(tree(d), before); assert.equal(existsSync(runDir), false);
  // the worker: a launch record made with the (faked) clone state, then the real check in the dev repo refuses before the lock / state / keys
  const x = await launched('devrepo-w'); const cli = fakeCli(); const snap = tree(x.runDir);
  await assert.rejects(L.work({ runDir: x.runDir, env: {}, deps: { spawnSync: cleanGit(), readiness: () => ({ ready: true }), bootId: () => 'b1', startOrResume: cli.fn, runTk: async () => { throw new Error('must not run'); } } }), /not a dedicated pinned evidence clone/);
  assert.deepEqual(tree(x.runDir), snap, 'no lock, no state, no session line, no execution dir, no key'); assert.equal(cli.calls.length, 0);
});

test('F-R15-1: prepare-clone makes a pinned clone with a REAL node_modules directory; start and the worker pass there and draw no key; symlinked node_modules / a dirty or moved clone are refused', async () => {
  const head = devHead(); const dir = join(SCR, 'evclone');
  for (const [o, c, dd, re] of [[E.ROOT, head, '/tmp/x-clone', /nothing under \/tmp/], [E.ROOT, 'abc', join(SCR, 'badsha'), /40-hex/], [E.ROOT, head, SCR, /already exists/]]) await assert.rejects(L.prepareClone({ origin: o, commit: c, dir: dd }), re);
  const r = await L.prepareClone({ origin: E.ROOT, commit: head, dir });
  assert.equal(r.head, head); assert.equal(r.pinned_state_ok, true);
  assert.equal(lstatSync(join(dir, 'node_modules')).isDirectory(), true); assert.equal(lstatSync(join(dir, 'node_modules')).isSymbolicLink(), false);
  assert.ok(existsSync(join(dir, '.git', 'evidence-clone.json')));
  // start in the prepared clone: real clone check, real git; fake ph0 and no spawn. Then the worker with a spy CLI: never reaches a key draw.
  const { runDir, mirrorDir } = dirs('inclone');
  const st = await L.start({ root: dir, runDir, mirrorDir, env: {}, deps: { checkPh0: ph0Ok, noSpawn: true } });
  assert.equal(st.record.head, head); assert.equal(st.record.cpus, '2-7');
  const cli = fakeCli();
  const res = await L.work({ root: dir, runDir, env: {}, deps: { readiness: () => ({ ready: true }), startOrResume: cli.fn, runTk: async () => ({ status: 'COUNT-DONE', H: 0, report: null, count: [] }) } });
  assert.equal(res.status, 'COUNT-DONE'); assert.equal(cli.calls.length, 0, 'no start/resume, so no key was drawn');
  assert.deepEqual(readdirSync(runDir).filter((f) => f === 'keys' || f === 'ex'), []);
  // a symlinked node_modules is refused
  const target = join(SCR, 'nm-target'); mkdirSync(target); rm2(join(dir, 'node_modules'), { recursive: true }); symlinkSync(target, join(dir, 'node_modules'));
  await assert.rejects(L.checkClone(dir), /node_modules is not a real directory/);
  rm2(join(dir, 'node_modules')); mkdirSync(join(dir, 'node_modules'));
  await L.checkClone(dir);
  // dirty tree
  writeFileSync(join(dir, 'stray.txt'), 'x'); await assert.rejects(L.checkClone(dir), /tree not clean/); rm2(join(dir, 'stray.txt'));
  // the mark pins HEAD: checking out another commit makes it refuse
  spawnSync('git', ['checkout', '--quiet', '--detach', 'HEAD~1'], { cwd: dir });
  await assert.rejects(L.checkClone(dir), /HEAD moved since the clone was made/);
});

// CoS 18:55 (4) F-R15-2: spawn with cwd + log file; the watchdog says why and alerts.
test('F-R15-2: the watchdog-spawned worker gets cwd = the clone root and stdout/stderr in <run-dir>/launcher.log (a refusal is never silent)', async () => {
  const logFile = join(SCR, 'spawn.log'); let seen = null;
  const c = L.spawnLogged(['taskset', '-c', '2-7', 'x'], { cwd: '/some/clone', logFile, spawn: (cmd, a, o) => { seen = { cmd, a, o }; return { unref() {} }; }, now: () => 'T' });
  void c; assert.equal(seen.o.cwd, '/some/clone'); assert.equal(seen.o.detached, true); assert.equal(seen.o.stdio[0], 'ignore'); assert.equal(typeof seen.o.stdio[1], 'number'); assert.equal(seen.o.stdio[1], seen.o.stdio[2]);
  assert.equal(readFileSync(logFile, 'utf8'), 'T watchdog-spawn: taskset -c 2-7 x\n');
  const real = join(SCR, 'spawn2.log');
  L.spawnLogged([process.execPath, '-e', 'console.log("out-line");console.error("err-line");console.log(process.cwd())'], { cwd: SCR, logFile: real });
  for (let i = 0; i < 100 && !(existsSync(real) && readFileSync(real, 'utf8').includes(realpathSync(SCR))); i++) await new Promise((r) => setTimeout(r, 50));
  const t = readFileSync(real, 'utf8'); assert.match(t, /out-line/); assert.match(t, /err-line/); assert.ok(t.split('\n').includes(realpathSync(SCR)), 'the child ran with cwd = the given root');
  // tkWake passes cwd + logFile to the spawn seam
  const x = await launched('wdlog'); const got = [];
  const cli = fakeCli(); await W(x, { startOrResume: cli.fn, runTk: async ({ runExecution }) => { await runExecution({ run_id: 'r0', plan_digest: 'd0' }); throw new Error('death'); } }).catch(() => {});
  const stPath = join(x.runDir, 'tk-state.json'); const s0 = JSON.parse(readFileSync(stPath, 'utf8')); writeFileSync(stPath, JSON.stringify({ ...s0, status: 'running', updated_ms: Date.now() }));
  const seams = { readBootId: () => 'b2', readBtime: () => Math.floor(Date.now() / 1000) - 60, pidAlive: () => false, spawnDetached: (a, o) => got.push(o) };
  const r = L.tkWake({ runDir: x.runDir, cpus: '2-7', seams, root: '/the/clone' });
  assert.equal(r.act, true); assert.deepEqual(got, [{ cwd: '/the/clone', logFile: join(x.runDir, 'launcher.log') }]); assert.equal(r.alert, null); assert.match(r.explain, /boot id changed/);
});

test('F-R15-2: the watchdog prints the why for every decision and ALERTs (exit 2) when state is running, the lock pid is dead and nothing was launched; also on HOLD and a record without state; cpus must match the record', async () => {
  const x = await launched('alert'); const seams = (boot, alive = false) => ({ readBootId: () => boot, readBtime: () => Math.floor(Date.now() / 1000) - 60, pidAlive: () => alive, spawnDetached: () => {} });
  const w = (b, a) => L.tkWake({ runDir: x.runDir, cpus: '2-7', seams: seams(b, a) });
  assert.match(w('b1').alert, /launch record without tk-state\.json/); assert.equal(w('b1').why, 'no-state');
  const stPath = join(x.runDir, 'tk-state.json'); const base = { status: 'running', boot_id: 'b1', pid: 1, updated_ms: Date.now() };
  writeFileSync(stPath, JSON.stringify(base));
  const same = w('b1'); assert.equal(same.act, false); assert.equal(same.why, 'same-boot'); assert.match(same.alert, /lock pid is dead and nothing was launched \(same-boot/); assert.ok(same.explain.length > 10);
  writeFileSync(join(x.runDir, 'TK-LOCK'), JSON.stringify({ pid: 99, boot_id: 'b1' }));
  const alive = w('b1', true); assert.equal(alive.why, 'supervisor-alive'); assert.equal(alive.alert, null);
  assert.equal(w('b1', false).why, 'same-boot'); assert.ok(w('b1', false).alert, 'lock file present but its pid is dead');
  writeFileSync(join(x.runDir, 'watchdog-resumes.json'), JSON.stringify({ boots: ['b2'] }));
  assert.equal(w('b2').why, 'already-resumed-this-boot'); assert.match(w('b2').alert, /already-resumed-this-boot/);
  writeFileSync(stPath, JSON.stringify({ ...base, status: 'hold', why: 'HOLD: execution 3 ended x' }));
  const h = w('b2'); assert.equal(h.why, 'tk-hold'); assert.match(h.alert, /HOLD: execution 3/);
  writeFileSync(stPath, JSON.stringify({ ...base, status: 'done' })); assert.equal(w('b2').alert, null);
  assert.throws(() => L.tkWake({ runDir: x.runDir, cpus: '0-7', seams: seams('b2') }), /differs from the launch record cpus 2-7/);
  // CLI: exit 2 and an ALERT line; the why line is always printed; no run-dir -> why no-run, exit 0
  writeFileSync(stPath, JSON.stringify({ ...base, boot_id: L.bootId() })); rm2(join(x.runDir, 'TK-LOCK'));
  const cli = spawnSync(process.execPath, ['verification/ops/a25-8-tk-launch.mjs', 'watchdog', '--run-dir', x.runDir, '--cpus', '2-7', '--dry-run'], { cwd: E.ROOT, encoding: 'utf8', env: { ...process.env, NODE_OPTIONS: '' } });
  assert.equal(cli.status, 2, cli.stderr); assert.match(cli.stdout, /^watchdog: why=same-boot act=false \(dry-run\): /m); assert.match(cli.stdout, /^ALERT: T-K state is running but the lock pid is dead/m);
  const none = spawnSync(process.execPath, ['verification/ops/a25-8-tk-launch.mjs', 'watchdog', '--run-dir', join(x.d, 'nope'), '--cpus', '2-7'], { cwd: E.ROOT, encoding: 'utf8' });
  assert.equal(none.status, 0); assert.match(none.stdout, /^watchdog: why=no-run act=false: /m); assert.doesNotMatch(none.stdout, /ALERT/);
  const bad = spawnSync(process.execPath, ['verification/ops/a25-8-tk-launch.mjs', 'watchdog', '--run-dir', x.runDir, '--cpus', '0-7', '--dry-run'], { cwd: E.ROOT, encoding: 'utf8' });
  assert.equal(bad.status, 3); assert.match(bad.stdout, /^ALERT: watchdog could not decide: .*differs from the launch record cpus/m);
});

test('parseArgs accepts prepare-clone; the default cpus is 2-7 and TK_CPUS must be a cpu list', async () => {
  const o = L.parseArgs(['prepare-clone', '--origin', '/o', '--commit', 'a'.repeat(40), '--dir', '/d']); assert.equal(o.cmd, 'prepare-clone'); assert.equal(o.dir, '/d');
  assert.throws(() => L.parseArgs(['prepare-clone', '--origin', '/o']), /needs --origin, --commit and --dir/);
  assert.equal(L.DEFAULT_CPUS, '2-7');
  const { d, runDir, mirrorDir } = dirs('cpus'); const before = tree(d);
  await assert.rejects(L.start({ runDir, mirrorDir, env: { TK_CPUS: '0-7;rm' }, deps: { cloneState: cloneOk, spawnSync: cleanGit(), checkPh0: ph0Ok, noSpawn: true } }), /bad TK_CPUS/); assert.deepEqual(tree(d), before);
});

// E-R18-2 (d): the pause summary (count, total s, fraction, longest) rides on every ok line and stop line, is kept in
// <run-dir>/pause-summary.json (cumulative across worker sessions) and is printed by the watchdog status output.
test('E-R18-2: ok/stop lines carry the pause summary; pause-summary.json is cumulative across sessions; watchdog prints it', async () => {
  const d = mkdtempSync(join(SCR, 'hbs-')); const f = join(d, 'heartbeat.log'); const wait = (ms) => new Promise((r) => setTimeout(r, ms));
  let t = 0; const mk = () => L.startHeartbeat(f, { intervalMs: 10, okEveryMs: 100, mono: () => t, wall: () => 'W' });
  let hb = mk();
  t += 1000; await wait(30); t += 9000; await wait(30); t += 90000; await wait(30); t += 100000; await wait(30); t += 1000; await wait(30);
  // gaps: 9000, 90000, 100000 (1000-ms steps are no gap): count 3, total 199 s, longest 100 s
  hb.stop();
  const lines = readFileSync(f, 'utf8').trim().split('\n');
  assert.match(lines.find((l) => / ok ticks=/.test(l)), / ok ticks=\d+ max_gap_ms=\d+ pauses=\d+ pause_total_s=[\d.]+ pause_frac=[\d.]+ pause_longest_s=[\d.]+$/);
  const stop = lines.at(-1); assert.match(stop, / stop pauses=3 pause_total_s=199 pause_frac=0\.\d+ pause_longest_s=100$/, stop);
  const s1 = JSON.parse(readFileSync(join(d, 'pause-summary.json'), 'utf8'));
  assert.deepEqual([s1.count, s1.total_s, s1.longest_s], [3, 199, 100]); assert.equal(s1.elapsed_ms, 201000); assert.equal(s1.fraction, Math.round((199000 / 201000) * 10000) / 10000);
  // a second worker session adds to it (fraction over the cumulative elapsed time)
  t = 0; hb = mk(); t += 1000; await wait(30); t += 49000; await wait(30); hb.stop();
  const s2 = JSON.parse(readFileSync(join(d, 'pause-summary.json'), 'utf8'));
  assert.deepEqual([s2.count, s2.total_s, s2.longest_s], [4, 248, 100]); assert.equal(s2.elapsed_ms, 251000);
  assert.equal(s2.fraction, Math.round((248000 / 251000) * 10000) / 10000);
  const line = L.pauseSummaryLine(d); assert.match(line, /^pause-summary: pauses=4 total_s=248 fraction=0\.\d+ longest_s=100 elapsed_s=251 updated=W$/);
  assert.equal(L.pauseSummaryLine(join(d, 'nowhere')), null);
  // the watchdog CLI prints it (a run-dir with a record and a done state: act false, exit 0)
  const rd = join(d, 'run'); mkdirSync(rd); writeFileSync(join(rd, 'launch-record.json'), JSON.stringify({ cpus: '2-7' })); writeFileSync(join(rd, 'tk-state.json'), JSON.stringify({ status: 'done' }));
  writeFileSync(join(rd, 'pause-summary.json'), readFileSync(join(d, 'pause-summary.json')));
  const r = spawnSync(process.execPath, [join(process.cwd(), 'verification/ops/a25-8-tk-launch.mjs'), 'watchdog', '--run-dir', rd, '--cpus', '2-7'], { encoding: 'utf8', env: { ...process.env, NODE_OPTIONS: '' } });
  assert.equal(r.status, 0, `${r.stdout}${r.stderr}`); assert.match(r.stdout, /^watchdog: why=tk-done act=false/m); assert.match(r.stdout, /^pause-summary: pauses=4 total_s=248 fraction=0\.\d+ longest_s=100 /m);
  assert.match(r.stdout, /^vm-fork: count=(\d+|null)( error=\S+)? source=\/dev\/kmsg \(named limit L-R16-1\)( last_seq=(\d+|null))?$/m, 'E-R18-3 (5): the status output carries the vm-fork count');
});

// E-R18-3 (5) (CoS 23:15 CET; L-R16-1 named limit): 'virtual machine fork' kernel lines counted read-only at each worker
// session start (sessions.jsonl vm_fork) and in the watchdog status; (2): the per-execution exclusion line in launcher.log.
test('E-R18-3 (5): the vm-fork count is read-only (O_RDONLY|O_NONBLOCK, no write), counted per line, recorded per session', async () => {
  const calls = []; const chunks = ['6,1,2,-;random: crng reseeded due to virtual machine fork', '6,2,3,-;eth0: up', '6,3,4,-;random: crng reseeded due to virtual machine fork'];
  const io = { openSync: (path, flags) => { calls.push(['open', path, flags]); return 42; },
    readSync: (fd, b) => { calls.push(['read', fd]); if (!chunks.length) { const e = new Error('again'); e.code = 'EAGAIN'; throw e; } const n = b.write(chunks.shift()); return n; },
    closeSync: (fd) => calls.push(['close', fd]), writeSync: () => { throw new Error('must not write'); } };
  const txt = L.readKmsg({ path: '/dev/kmsg', io });
  const { constants: C } = await import('node:fs');
  assert.equal(calls[0][2], C.O_RDONLY | C.O_NONBLOCK, 'opened read-only, non-blocking'); assert.equal(calls[0][2] & (C.O_WRONLY | C.O_RDWR | C.O_CREAT | C.O_TRUNC | C.O_APPEND), 0);
  assert.deepEqual(calls.at(-1), ['close', 42]); assert.ok(calls.every((c) => ['open', 'read', 'close'].includes(c[0])));
  assert.deepEqual(L.vmForkCount({ read: () => txt }), { count: 2, last_seq: 3, source: '/dev/kmsg' }); // R18-A finding 3: + last fork seq
  assert.deepEqual(L.vmForkCount({ read: () => { const e = new Error('x'); e.code = 'EACCES'; throw e; } }), { count: null, source: '/dev/kmsg', error: 'EACCES' });
  assert.equal(L.vmForkLine({ count: 2, source: '/dev/kmsg' }), 'vm-fork: count=2 source=/dev/kmsg (named limit L-R16-1)');
  // the real kernel log: reading it twice changes nothing it can see (a count, never a write), and the count never goes down
  const a = L.vmForkCount(), b = L.vmForkCount(); if (a.count !== null) assert.ok(b.count >= a.count);
  // per session: the worker records vm_fork in sessions.jsonl; the exclusion count goes to launcher.log per execution
  const x = await launched('vmfork'); const cli = fakeCli({});
  const ex = { segments: 1, fsync: 3, replay: 0, pauses: 1, pair_rerun: true };
  const tk = async ({ runExecution, onProgress }) => { const r0 = await runExecution({ run_id: 'r0', plan_digest: 'd0' }); onProgress({ idx: 0, kind: 'grid', entry: 'e', H: 1, excluded: ex }); return { status: 'COUNT-DONE', H: 1, report: { pass: true }, count: [{ ...r0, kind: 'grid', entry: 'e', excluded: ex }], extra_rounds: 0 }; };
  const r = await W(x, { startOrResume: cli.fn, runTk: tk, vmForkCount: () => ({ count: 7, source: 'fake' }) });
  assert.equal(r.status, 'COUNT-DONE'); assert.deepEqual(r.count[0].excluded, ex);
  const sess = readFileSync(join(x.runDir, 'sessions.jsonl'), 'utf8').trim().split('\n').map((l) => JSON.parse(l));
  assert.deepEqual(sess.at(-1).vm_fork, { count: 7, source: 'fake' });
  assert.match(readFileSync(join(x.runDir, 'launcher.log'), 'utf8'), /exec idx=0 kind=grid entry=e excluded segments=1 fsync=3 replay=0 pauses=1 pair_rerun=true pause_dropped_fsync=\d+ pause_wall_ms=\d+/);
});

// CoS ruling R17 (2026-12-03 00:45 CET): R17-A pause re-run budget -> review (not HOLD); O-R17-4 dead witness = ALERT.
test('R17-A: a runTk HOLD-FOR-REVIEW (pause re-run budget) writes tk-state hold-for-review; the watchdog alerts and never auto-resumes it', async () => {
  const x = await launched('hfr'); const cli = fakeCli();
  const why = 'pause re-run budget exceeded: pair grid#0 hit by a pause 41 times (cap 40, R17-A)';
  const r = await W(x, { startOrResume: cli.fn, runTk: async () => ({ status: 'HOLD-FOR-REVIEW', why, H: 1, count: [], extra_rounds: 0 }) });
  assert.equal(r.status, 'HOLD-FOR-REVIEW');
  const st = JSON.parse(readFileSync(join(x.runDir, 'tk-state.json'), 'utf8')); assert.equal(st.status, 'hold-for-review'); assert.equal(st.why, why);
  const w = L.tkWake({ runDir: x.runDir, cpus: '2-7', seams: { readBootId: () => 'b1', readBtime: () => 0, pidAlive: () => false, spawnDetached: () => { throw new Error('must not spawn'); } } });
  assert.equal(w.act, false); assert.equal(w.why, 'tk-hold-for-review'); assert.match(w.alert, /hold-for-review: pause re-run budget exceeded/);
});

test('O-R17-4: a witness older than dead_ms on a normal heartbeat tick = ALERT witness-dead (latched, once), recovered when it ticks; the watchdog line and exit 2', async () => {
  const d = mkdtempSync(join(SCR, 'wd-')); const f = join(d, 'heartbeat.log');
  const wait = (ms) => new Promise((r) => setTimeout(r, ms));
  let t = 0, age = 500; const hb = L.startHeartbeat(f, { intervalMs: 10, okEveryMs: 1e9, mono: () => t, wall: () => 'W', witnessAge: () => age, deadMs: 10000 });
  t += 10; await wait(40); age = 12000; t += 10; await wait(40); t += 10; await wait(40);
  assert.equal(hb.summary().witness_dead, true);
  assert.equal(JSON.parse(readFileSync(join(d, 'pause-summary.json'), 'utf8')).witness_dead, true);
  assert.match(L.pauseSummaryLine(d), / witness=DEAD$/);
  age = 300; t += 10; await wait(40); hb.stop();
  const log = readFileSync(f, 'utf8');
  assert.equal((log.match(/ALERT witness-dead age_ms=12000/g) ?? []).length, 1, log); assert.match(log, /witness-recovered age_ms=300/);
  assert.doesNotMatch(L.pauseSummaryLine(d), /witness=DEAD/);
  // a GAP tick (the process itself was frozen) never checks the witness age
  const f2 = join(d, 'hb2.log'); let t2 = 0; const hb2 = L.startHeartbeat(f2, { intervalMs: 10, okEveryMs: 1e9, mono: () => t2, wall: () => 'W', witnessAge: () => 60000, deadMs: 10000 });
  t2 += 9000; await wait(40); hb2.stop(); const l2 = readFileSync(f2, 'utf8'); assert.match(l2, /GAP gap_ms=9000/);
  // the watchdog CLI: a done run-dir whose summary says witness dead -> ALERT, exit 2
  const rd = join(d, 'run'); mkdirSync(rd); writeFileSync(join(rd, 'launch-record.json'), JSON.stringify({ cpus: '2-7' })); writeFileSync(join(rd, 'tk-state.json'), JSON.stringify({ status: 'done' }));
  writeFileSync(join(rd, 'pause-summary.json'), JSON.stringify({ count: 0, total_s: 0, fraction: 0, longest_s: 0, elapsed_ms: 1000, updated_iso: 'W', witness_dead: true }));
  const r = spawnSync(process.execPath, [join(process.cwd(), 'verification/ops/a25-8-tk-launch.mjs'), 'watchdog', '--run-dir', rd, '--cpus', '2-7'], { encoding: 'utf8', env: { ...process.env, NODE_OPTIONS: '' } });
  assert.equal(r.status, 2, `${r.stdout}${r.stderr}`); assert.match(r.stdout, / witness=DEAD$/m); assert.match(r.stdout, /^ALERT: the VM-pause witness thread is dead/m);
});

test('R18-A finding 3: the vm-fork indicator records the kmsg seq of the last fork line; the watchdog prints the delta since the session start', () => {
  const t = ['6,10,1,-;random: crng reseeded due to virtual machine fork', '6,11,2,-;eth0', '6,17,3,-;random: crng reseeded due to virtual machine fork'].join('\n');
  const v = L.vmForkCount({ read: () => t }); assert.deepEqual(v, { count: 2, last_seq: 17, source: '/dev/kmsg' });
  assert.equal(L.forkDelta(v, { count: 2, last_seq: 17 }), 0); assert.equal(L.forkDelta(v, { count: 1, last_seq: 10 }), 1);
  assert.equal(L.forkDelta({ count: 2, last_seq: 30 }, { count: 2, last_seq: 17 }), 1, 'ring rotated: a newer fork line still counts');
  assert.equal(L.forkDelta(v, null), null); assert.equal(L.forkDelta({ count: 3 }, { count: 1 }), 2);
  assert.equal(L.vmForkLine(v, { count: 1, last_seq: 10 }), 'vm-fork: count=2 source=/dev/kmsg (named limit L-R16-1) last_seq=17 delta_since_session_start=1');
  const d = mkdtempSync(join(SCR, 'vf-')); writeFileSync(join(d, 'sessions.jsonl'), `${JSON.stringify({ vm_fork: { count: 1, last_seq: 3 } })}\n${JSON.stringify({ vm_fork: { count: 2, last_seq: 17 } })}\n`);
  assert.deepEqual(L.sessionStartFork(d), { count: 2, last_seq: 17 }); assert.equal(L.sessionStartFork(join(d, 'none')), null);
});
