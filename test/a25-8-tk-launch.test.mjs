// CoS 18:10 (L): the T-K launcher (verification/ops/a25-8-tk-launch.mjs). Fake git / check:ph0 / run CLI / runTk seams;
// nothing here starts T-K, draws a real key or touches the repo tree. Scratch lives under os.tmpdir() (the gate's TMPDIR).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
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
    await assert.rejects(L.start({ runDir, mirrorDir, env: { OPEN_RNG_FORCE_NOT_READY: v }, deps: { spawnSync: cleanGit(), checkPh0: ph0Ok, noSpawn: true } }), /OPEN_RNG_FORCE_NOT_READY is defined/, v);
    assert.deepEqual(tree(d), before); assert.equal(existsSync(runDir), false);
  }
  { const { d, runDir, mirrorDir } = dirs('dirty'); const before = tree(d);
    await assert.rejects(L.start({ runDir, mirrorDir, env: {}, deps: { spawnSync: cleanGit(HEAD, ' M src/x.ts\n?? stray.txt\n'), checkPh0: ph0Ok, noSpawn: true } }), /tree is not clean \(2 path/);
    assert.deepEqual(tree(d), before); assert.equal(existsSync(runDir), false); }
  { const { runDir, mirrorDir } = dirs('nm'); // node_modules lines are excepted, as in post-suite-clean
    const s = L.gitState('/x', cleanGit(HEAD, '!! node_modules/\n!! a/node_modules/b\n')); assert.equal(s.clean, true); void runDir; void mirrorDir; }
  const bad = [
    ['exit 1', () => { throw new Error('a25-8-tk-launch: refused: check:ph0 is not green (exit 1)'); }, /check:ph0 is not green/],
  ];
  for (const [n, ph0, re] of bad) { const { d, runDir, mirrorDir } = dirs('ph0'); const before = tree(d);
    await assert.rejects(L.start({ runDir, mirrorDir, env: {}, deps: { spawnSync: cleanGit(), checkPh0: ph0, noSpawn: true } }), re, n); assert.deepEqual(tree(d), before); assert.equal(existsSync(runDir), false); }
  // the real checkPh0 judging a fake npm: exit 0 without the READY line, READY with an open df, non-zero exit, a spawn error
  const tb = join(SCR, 'ph0-tmp'); mkdirSync(tb);
  const run = (status, stdout, error) => () => ({ status, stdout, stderr: '', error });
  assert.throws(() => L.checkPh0(E.ROOT, { tmpBase: tb, run: run(0, 'harness readiness: NOT-READY (rule 8 df fixed 61 of 76 df-null entries, 15 open;') }), /did not report READY/);
  assert.throws(() => L.checkPh0(E.ROOT, { tmpBase: tb, run: run(0, 'harness readiness: READY (rule 8 df fixed 70 of 76 df-null entries, 0 open;') }), /did not report READY/);
  assert.throws(() => L.checkPh0(E.ROOT, { tmpBase: tb, run: run(1, 'harness readiness: READY (rule 8 df fixed 76 of 76 df-null entries, 0 open;') }), /not green \(exit 1\)/);
  assert.throws(() => L.checkPh0(E.ROOT, { tmpBase: tb, run: run(null, '', new Error('ENOENT')) }), /could not run/);
  const g = L.checkPh0(E.ROOT, { tmpBase: tb, run: run(0, 'a\nharness readiness: READY (rule 8 df fixed 76 of 76 df-null entries, 0 open; z)\nb') });
  assert.equal(g.exit, 0); assert.match(g.readiness_line, /^harness readiness: READY/); assert.deepEqual(readdirSync(tb), [], 'the dedicated TMPDIR is removed');
  { const { runDir, mirrorDir } = dirs('slash'); await assert.rejects(L.start({ runDir: '/tmp/tk-x', mirrorDir, env: {}, deps: { spawnSync: cleanGit(), checkPh0: ph0Ok, noSpawn: true } }), /nothing under \/tmp/); void runDir; }
});

test('start (fakes): plan file + launch record written BEFORE any key draw; record cites plan sha256 + digest, force_not_ready_env unset, head, ph0; worker detached at cores 0-7, nice 19, ionice idle, SCHED_IDLE, with the preload', async () => {
  const { runDir, mirrorDir } = dirs('ok'); let spawned = null;
  const r = await L.start({ runDir, mirrorDir, env: { TMPDIR: '/dedicated' }, deps: { spawnSync: cleanGit(), checkPh0: ph0Ok, bootId: () => 'boot-x', spawn: (c, a, o) => { spawned = { c, a, o }; return { pid: 4242, unref() {} }; } } });
  assert.equal(r.worker_pid, 4242);
  const rec = JSON.parse(readFileSync(join(runDir, 'launch-record.json'), 'utf8'));
  const planText = readFileSync(join(runDir, 'tk-plan.json'), 'utf8');
  assert.equal(rec.plan_sha256, sha(planText)); assert.equal(rec.plan_digest, JSON.parse(planText).plan_digest); assert.equal(rec.executions, 255);
  assert.equal(rec.force_not_ready_env, 'unset'); assert.equal(rec.head, HEAD); assert.equal(rec.tree_clean, true); assert.equal(rec.ph0.exit, 0); assert.equal(rec.boot_id, 'boot-x'); assert.equal(rec.run_dir, runDir); assert.equal(rec.mirror_dir, mirrorDir);
  assert.equal(rec.cpus, '0-7'); assert.equal(rec.w_parts, 8);
  assert.deepEqual(readdirSync(runDir).filter((f) => !['tk-plan.json', 'launch-record.json', 'launcher.log'].includes(f)), [], 'no key, no execution dir, no state before the worker');
  assert.equal(spawned.c, 'taskset'); assert.deepEqual(spawned.a.slice(0, 11), ['-c', '0-7', 'nice', '-n', '19', 'ionice', '-c', '3', 'chrt', '-i', '0']);
  assert.ok(spawned.a.includes('--import') && spawned.a.some((x) => x.endsWith('tools/ci/entropy-backstop.mjs'))); assert.equal(spawned.a.at(-5), 'run'); assert.equal(spawned.o.detached, true);
  await assert.rejects(L.start({ runDir, mirrorDir, env: {}, deps: { spawnSync: cleanGit(), checkPh0: ph0Ok, noSpawn: true } }), /already has a launch record/);
});

async function launched(n, extra = {}) {
  const x = dirs(n);
  await L.start({ runDir: x.runDir, mirrorDir: x.mirrorDir, env: {}, deps: { spawnSync: cleanGit(), checkPh0: ph0Ok, noSpawn: true, bootId: () => 'b1' } });
  return { ...x, ...extra };
}
const W = (x, deps = {}, env = {}) => L.work({ runDir: x.runDir, env, deps: { spawnSync: cleanGit(), readiness: () => ({ ready: true }), bootId: () => 'b1', ...deps } });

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

test('watchdog (keyless, no preload): no-run / done / alive / same boot / reboot -> resume command with the preload, 0-7, nice 19, ionice idle, SCHED_IDLE; one automatic resume per boot', async () => {
  const x = await launched('wd'); const spawned = [];
  const seams = (boot, alive = false) => ({ readBootId: () => boot, readBtime: () => Math.floor(Date.now() / 1000) - 60, pidAlive: () => alive, spawnDetached: (a) => spawned.push(a) });
  assert.equal(L.tkWake({ runDir: join(x.d, 'none'), cpus: '0-7', seams: seams('b2') }).why, 'no-run');
  assert.equal(L.tkWake({ runDir: x.runDir, cpus: '0-7', seams: seams('b2') }).why, 'no-run', 'a record without a state file is not a running run');
  const cli = fakeCli(); await W(x, { startOrResume: cli.fn, runTk: async ({ runExecution }) => { await runExecution({ run_id: 'r0', plan_digest: 'd0' }); throw new Error('simulated death'); } }).catch(() => {});
  const stPath = join(x.runDir, 'tk-state.json'); const st = JSON.parse(readFileSync(stPath, 'utf8')); assert.equal(st.status, 'hold');
  writeFileSync(stPath, JSON.stringify({ ...st, status: 'running', updated_ms: Date.now() }));
  assert.equal(L.tkWake({ runDir: x.runDir, cpus: '0-7', seams: seams('b1') }).why, 'same-boot');
  writeFileSync(join(x.runDir, 'TK-LOCK'), JSON.stringify({ pid: 99, boot_id: 'b2' }));
  assert.equal(L.tkWake({ runDir: x.runDir, cpus: '0-7', seams: seams('b2', true) }).why, 'supervisor-alive');
  const dry = L.tkWake({ runDir: x.runDir, cpus: '0-7', seams: seams('b2'), dryRun: true }); assert.equal(dry.act, true); assert.equal(spawned.length, 0); assert.equal(existsSync(join(x.runDir, 'watchdog-resumes.json')), false);
  const go = L.tkWake({ runDir: x.runDir, cpus: '0-7', seams: seams('b2') }); assert.equal(go.act, true); assert.equal(spawned.length, 1);
  const a = spawned[0]; assert.deepEqual(a.slice(0, 11), ['taskset', '-c', '0-7', 'nice', '-n', '19', 'ionice', '-c', '3', 'chrt', '-i']);
  assert.ok(a.includes('--import') && a.some((s) => s.endsWith('tools/ci/entropy-backstop.mjs'))); assert.deepEqual(a.slice(-3), ['resume', '--run-dir', x.runDir]); assert.ok(a.some((s) => s.endsWith('verification/ops/a25-8-tk-launch.mjs')));
  assert.equal(L.tkWake({ runDir: x.runDir, cpus: '0-7', seams: seams('b2') }).why, 'already-resumed-this-boot'); assert.equal(spawned.length, 1);
  writeFileSync(stPath, JSON.stringify({ ...st, status: 'done' })); assert.equal(L.tkWake({ runDir: x.runDir, cpus: '0-7', seams: seams('b3') }).why, 'tk-done');
  assert.throws(() => resumeCommand({ node: 'n', cli: 'c', runDir: '/r', cpus: '0-7;x' }), /bad --cpus/);
});

test('the watchdog commands run WITHOUT the backstop preload (they only decide and spawn; the spawned command carries the preload)', () => {
  const { d, runDir } = dirs('wdcli'); mkdirSync(runDir);
  for (const argv of [['verification/ops/a25-8-tk-launch.mjs', 'watchdog', '--run-dir', runDir, '--cpus', '0-7', '--dry-run'], ['verification/ops/a25-8-resume-watchdog.mjs', '--run-dir', runDir, '--cpus', '0-7', '--dry-run']]) {
    const c = spawnSync(process.execPath, argv, { cwd: E.ROOT, encoding: 'utf8', env: { ...process.env, NODE_OPTIONS: '' } });
    assert.equal(c.status, 0, c.stderr); assert.equal(JSON.parse(c.stdout).act, false);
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
