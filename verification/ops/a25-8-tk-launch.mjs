#!/usr/bin/env node
// A25-8 T-K launcher (CoS 2026-12-02 18:10 (L)). A THIN binding of buildTkPlan/runTk (a25-8-tk.mjs) to the existing run CLI
// (a25-8-run.mjs startOrResume, which holds the supervisor seams, the grant and the key). It changes no statistics, sampling,
// plan math, seam or gate. NOTHING here is started by a test or by importing this file.
//
// Commands (all take --run-dir ABS, the T-K root; start/dry-run also --mirror-dir ABS):
//   dry-run  print the computed plan (digest, sha256 of its canonical JSON, counts, preflight); writes NOTHING.
//   start    FRONT, run WITHOUT the backstop preload: refuses unless the env var OPEN_RNG_FORCE_NOT_READY is undefined, the repo
//            tree is clean and `npm run check:ph0` is green with `harness readiness: READY (... N of N ..., 0 open`;
//            then writes tk-plan.json (canonical JSON) and launch-record.json BEFORE any key draw, and spawns the WORKER
//            detached (setsid-style) at taskset/nice 19/ionice idle/SCHED_IDLE. Prints the worker pid.
//   run | resume  WORKER, run WITH the preload (the watchdog's resume command adds it): re-checks env, clean tree, HEAD =
//            launch-record head, READY, and that the rebuilt plan has the recorded sha256; takes the root lock; replays runTk,
//            executing each execution once in its own run-dir <root>/ex/<ord> (start when it has no a25-8-run.json, resume
//            when it has; a finalized one is only read), never drawing a key twice. Any non-complete execution is a HOLD.
//   watchdog the keyless boot trigger for T-K (decide() of a25-8-resume-watchdog.mjs, on the active execution + root lock);
//            needs NO preload: it only decides and spawns the worker, whose command line carries the preload.
import { readFileSync, writeFileSync, existsSync, readdirSync, mkdirSync, openSync, closeSync, fsyncSync, renameSync, rmSync, linkSync, unlinkSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { spawn, spawnSync } from 'node:child_process';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildTkPlan, runTk, preflight, injList, PREREG_SHA256, SIZING_SHA256, SEGS_SHA256, W_PARTS } from '../harness/a25-8-tk.mjs';
import { acquireRunLock } from '../harness/a25-8-supervisor.mjs';
import { decide, resumeCommand, pidAlive, eventsView, MARKER, AUTO_RESUME_CAP } from './a25-8-resume-watchdog.mjs';

export const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
export const FORCE_ENV = 'OPEN_RNG_FORCE_NOT_READY';
const SELF = fileURLToPath(import.meta.url);
const sha256 = (b) => createHash('sha256').update(b).digest('hex');
const fail = (m) => { throw new Error(`a25-8-tk-launch: ${m}`); };

// Canonical JSON: keys sorted at every depth; BigInt and non-finite numbers are refused (a plan must not carry them).
export function canonicalJson(v) {
  const c = (x) => {
    if (x === null || typeof x === 'string' || typeof x === 'boolean') return x;
    if (typeof x === 'number') { if (!Number.isFinite(x)) fail('non-finite number in plan'); return x; }
    if (typeof x === 'bigint') fail('BigInt in plan');
    if (Array.isArray(x)) return x.map((e) => (e === undefined ? null : c(e))); // as JSON.stringify: undefined in an array is null
    if (typeof x === 'object') return Object.fromEntries(Object.keys(x).sort().filter((k) => x[k] !== undefined).map((k) => [k, c(x[k])])); // and a key with undefined is dropped
    return fail(`unserialisable ${typeof x} in plan`);
  };
  return JSON.stringify(c(v));
}

// The computed T-K plan as a document: one entry per COUNT execution (INJ is NOT part of this launcher: it needs the kill
// harness; named in CONTROL-REQUEST-15).
export function planDocument(tk) {
  return {
    format: 'a25-8-tk-launch-plan/v1', w_parts: W_PARTS, plan_digest: tk.plan_digest,
    prereg_sha256: PREREG_SHA256, sizing_sha256: SIZING_SHA256, segs_sha256: SEGS_SHA256,
    executions: tk.executions.map((x) => ({ idx: x.idx, kind: x.kind, entry: x.entry, segs: x.segs, wal: x.wal, ...(x.pair !== undefined ? { pair: x.pair } : {}), plan: x.plan })),
  };
}
export function materialize(kTests, deps = {}) {
  const tk = (deps.buildTkPlan ?? buildTkPlan)({ kTests });
  const doc = planDocument(tk);
  const text = canonicalJson(doc);
  return { tk, doc, text, sha256: sha256(text), plan_digest: tk.plan_digest, executions: tk.executions.length };
}
export function loadKTests(root = ROOT) { return JSON.parse(readFileSync(join(root, 'verification/k-tests-v1.1.json'), 'utf8')).tests; }

// ---- refusals ----------------------------------------------------------------------------------------------------
export function checkEnv(env = process.env) {
  if (env[FORCE_ENV] !== undefined) fail(`refused: ${FORCE_ENV} is defined (it must be unset)`);
}
// `git status --porcelain --ignored --untracked-files=all`, node_modules excepted (as tools/ci/post-suite-clean.mjs).
export function gitState(root = ROOT, run = spawnSync) {
  const g = (args) => { const r = run('git', args, { cwd: root, encoding: 'utf8' }); if (r.error || r.status !== 0) fail(`git ${args[0]} failed: ${r.error?.message ?? r.stderr}`); return r.stdout; };
  const head = g(['rev-parse', 'HEAD']).trim();
  const dirty = g(['status', '--porcelain', '--ignored', '--untracked-files=all']).split('\n').filter(Boolean).filter((l) => !/(^|\/)node_modules(\/|$)/.test(l.slice(3)));
  return { head, clean: dirty.length === 0, dirty };
}
export function checkTree(root = ROOT, run = spawnSync) {
  const s = gitState(root, run);
  if (!/^[0-9a-f]{40}$/.test(s.head)) fail('refused: HEAD is not a commit sha');
  if (!s.clean) fail(`refused: the repo tree is not clean (${s.dirty.length} path(s), first: ${s.dirty[0]})`);
  return s;
}
export function readinessNow(root = ROOT, deps = {}) { // in-process READY check (the worker cannot spawn npm under the preload)
  return deps.readiness ? deps.readiness() : import('../harness/evidence-entry.mjs').then((E) => E.harnessReadiness(root));
}
// check:ph0 must be green AND print the READY line with every df fixed and 0 open. run() -> { status, stdout, stderr }.
const READY_RE = /^harness readiness: READY \(rule 8 df fixed (\d+) of (\d+) df-null entries, 0 open;/m;
export function checkPh0(root = ROOT, { tmpBase, run } = {}) {
  const base = tmpBase ?? join(root, '..', 'a25-8-tmp');
  const tmpdir = join(base, `tk-ph0-${process.pid}-${Date.now()}`);
  mkdirSync(tmpdir, { recursive: true }); writeFileSync(join(tmpdir, '.rng-dedicated-tmpdir'), '');
  try {
    const env = { ...process.env, TMPDIR: tmpdir }; delete env[FORCE_ENV];
    const r = (run ?? ((c, a, o) => spawnSync(c, a, o)))('npm', ['run', 'check:ph0'], { cwd: root, env, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
    if (r.error) fail(`refused: check:ph0 could not run (${r.error.message})`);
    const out = `${r.stdout ?? ''}${r.stderr ?? ''}`;
    if (r.status !== 0) fail(`refused: check:ph0 is not green (exit ${r.status})`);
    const m = READY_RE.exec(out);
    if (!m || m[1] !== m[2]) fail('refused: check:ph0 did not report READY with every df fixed and 0 open');
    return { exit: 0, readiness_line: out.split('\n').find((l) => l.startsWith('harness readiness:')), output_sha256: sha256(out), tmpdir };
  } finally { rmSync(tmpdir, { recursive: true, force: true }); }
}

// ---- on-disk state ---------------------------------------------------------------------------------------------------
const P = (root) => ({
  plan: join(root, 'tk-plan.json'), record: join(root, 'launch-record.json'), state: join(root, 'tk-state.json'), lock: join(root, 'TK-LOCK'),
  sessions: join(root, 'sessions.jsonl'), result: join(root, 'tk-result.json'), log: join(root, 'launcher.log'), ex: (ord) => join(root, 'ex', String(ord).padStart(4, '0')),
});
function writeOnce(path, text) { const fd = openSync(path, 'wx', 0o600); try { writeFileSync(fd, text); fsyncSync(fd); } finally { closeSync(fd); } }
function writeAtomic(path, text) { const tmp = `${path}.tmp`; writeFileSync(tmp, text, { mode: 0o600 }); const fd = openSync(tmp, 'r'); try { fsyncSync(fd); } finally { closeSync(fd); } renameSync(tmp, path); }
const readJson = (p) => JSON.parse(readFileSync(p, 'utf8'));
export const bootId = () => readFileSync('/proc/sys/kernel/random/boot_id', 'utf8').trim();
const cet = (d = new Date()) => `${new Intl.DateTimeFormat('sv-SE', { timeZone: 'Europe/Copenhagen', dateStyle: 'short', timeStyle: 'medium' }).format(d)} CET`;

// ---- dry-run ----------------------------------------------------------------------------------------------------------
// Writes nothing (no mkdir, no file). Returns the summary the CLI prints.
export function dryRun({ runDir, mirrorDir, kTests = loadKTests(), deps = {}, env = process.env }) {
  const m = materialize(kTests, deps);
  const pf = preflight(m.tk, undefined, injList({ kTests }));
  const byKind = {}; for (const x of m.tk.executions) byKind[x.kind] = (byKind[x.kind] ?? 0) + 1;
  return {
    dry_run: true, writes: 'nothing', run_dir: runDir ?? null, mirror_dir: mirrorDir ?? null, plan_file: runDir ? P(runDir).plan : null,
    plan_digest: m.plan_digest, plan_sha256: m.sha256, plan_bytes: Buffer.byteLength(m.text), executions: m.executions, by_kind: byKind, w_parts: W_PARTS,
    preflight_ok: pf.ok, preflight_refused: pf.refused, env_unset: env[FORCE_ENV] === undefined, first: m.tk.executions.slice(0, 3).map((x) => ({ idx: x.idx, kind: x.kind, entry: x.entry, segs: x.segs, wal: x.wal, run_id: x.plan.run_id, plan_digest: x.plan.plan_digest })),
    note: 'check:ph0 and the clean-tree check run at start/run, not in dry-run; INJ (fault injection) is not part of this launcher',
  };
}

// ---- front: start -----------------------------------------------------------------------------------------------------
export async function start({ runDir, mirrorDir, tmpBase, deps = {}, env = process.env, root = ROOT }) {
  if (!runDir?.startsWith('/') || !mirrorDir?.startsWith('/')) fail('--run-dir and --mirror-dir must be absolute');
  if (runDir.startsWith('/tmp/') || mirrorDir.startsWith('/tmp/')) fail('refused: nothing under /tmp');
  if (mirrorDir === runDir || mirrorDir.startsWith(`${runDir}/`) || runDir.startsWith(`${mirrorDir}/`)) fail('--mirror-dir must be outside --run-dir');
  const p = P(runDir);
  if (existsSync(p.record) || existsSync(p.plan)) fail('refused: this run-dir already has a launch record; use resume');
  checkEnv(env);
  const git = checkTree(root, deps.spawnSync);
  const ph0 = (deps.checkPh0 ?? checkPh0)(root, { tmpBase, run: deps.run });
  const m = materialize(loadKTests(root), deps);
  const pf = preflight(m.tk, undefined, injList({ kTests: loadKTests(root) }));
  if (!pf.ok) fail(`refused: preflight (n_min rows unmeetable): ${pf.refused.join(', ')}`);
  // Everything below happens BEFORE the first key draw (the worker draws).
  mkdirSync(runDir, { recursive: true, mode: 0o700 }); mkdirSync(mirrorDir, { recursive: true, mode: 0o700 });
  writeOnce(p.plan, m.text);
  const record = {
    schema: 'a25-8-tk-launch-record/v1', head: git.head, tree_clean: true, force_not_ready_env: 'unset', ph0,
    plan_file: p.plan, plan_sha256: m.sha256, plan_digest: m.plan_digest, executions: m.executions, w_parts: W_PARTS,
    prereg_sha256: PREREG_SHA256, sizing_sha256: SIZING_SHA256, segs_sha256: SEGS_SHA256,
    run_dir: runDir, mirror_dir: mirrorDir, tmpdir: env.TMPDIR ?? null, front_pid: process.pid, boot_id: (deps.bootId ?? bootId)(),
    created_iso: new Date().toISOString(), created_cet: cet(), cpus: String(env.TK_CPUS ?? '0-7'),
  };
  writeOnce(p.record, `${canonicalJson(record)}\n`);
  const argv = ['taskset', '-c', record.cpus, 'nice', '-n', '19', 'ionice', '-c', '3', 'chrt', '-i', '0', process.execPath, '--import', join(root, 'tools/ci/entropy-backstop.mjs'), SELF, 'run', '--run-dir', runDir, '--mirror-dir', mirrorDir];
  let pid = null;
  if (!deps.noSpawn) {
    const log = openSync(p.log, 'a', 0o600);
    const c = (deps.spawn ?? spawn)(argv[0], argv.slice(1), { detached: true, stdio: ['ignore', log, log], cwd: root, env: { ...env } });
    c.unref?.(); pid = c.pid ?? null;
  }
  return { started: true, worker_pid: pid, worker_argv: argv, record, launch_record: p.record };
}

// ---- worker: run | resume -----------------------------------------------------------------------------------------
export function executionState(dir) { // keyless, from disk
  const cfg = existsSync(join(dir, 'a25-8-run.json'));
  const keys = existsSync(join(dir, 'keys')) ? readdirSync(join(dir, 'keys')).filter((f) => f.endsWith('.key')) : [];
  return { cfg, keys: keys.length };
}
export function readEvents(dir) {
  const local = join(dir, 'run');
  const files = existsSync(local) ? readdirSync(local).filter((f) => /^EVENTS\.s\d+$/.test(f)).sort((a, b) => Number(a.slice(8)) - Number(b.slice(8))) : [];
  const events = []; const h = createHash('sha256');
  for (const f of files) {
    const text = readFileSync(join(local, f)); h.update(text);
    for (const l of text.toString('utf8').split('\n').filter(Boolean)) { try { events.push(JSON.parse(l.slice(0, l.lastIndexOf('\t')))); } catch { /* torn tail is ignored: keyless advisory read */ } }
  }
  return { events, events_sha256: h.digest('hex') };
}

// One execution = one run-dir <root>/ex/<ord>. Never draws a key when a run config or a key already exists.
export function makeRunExecution({ runDir, mirrorDir, startOrResume, onState, log = () => {} }) {
  const p = P(runDir); let ord = 0;
  return async function runExecution(plan) {
    const my = ord++; const dir = p.ex(my); const mir = join(mirrorDir, 'ex', String(my).padStart(4, '0'));
    const st = executionState(dir);
    const planFile = join(dir, 'plan.json');
    if (!st.cfg && st.keys > 0) fail(`HOLD: execution ${my} has a key file but no run config (a crash inside the first start): refusing to draw a second key`);
    const text = canonicalJson(plan);
    if (existsSync(planFile) && readFileSync(planFile, 'utf8') !== text) fail(`HOLD: execution ${my} plan file differs from the computed plan`);
    if (!existsSync(planFile)) { mkdirSync(dir, { recursive: true, mode: 0o700 }); mkdirSync(mir, { recursive: true, mode: 0o700 }); writeOnce(planFile, text); }
    onState({ status: 'running', ord: my, run_dir: dir, run_id: plan.run_id });
    const cmd = st.cfg ? 'resume' : 'start';
    log(`exec ${my} ${plan.run_id} ${cmd}`);
    const r = await startOrResume(cmd === 'start' ? { cmd, runDir: dir, mirrorDir: mir, plan: planFile } : { cmd, runDir: dir });
    if (!(r && r.status === 'complete' && r.finalized === true)) fail(`HOLD: execution ${my} (${plan.run_id}) ended ${JSON.stringify(r)}`);
    const ev = readEvents(dir);
    return { run_id: plan.run_id, ord: my, events: ev.events, events_sha256: ev.events_sha256, composition_sha256: r.composition_sha256 ?? null };
  };
}

export async function work({ runDir, root = ROOT, env = process.env, deps = {} }) {
  const p = P(runDir);
  if (!existsSync(p.record)) fail('refused: no launch record (start first)');
  checkEnv(env);
  const rec = readJson(p.record);
  const git = checkTree(root, deps.spawnSync);
  if (git.head !== rec.head) fail(`refused: HEAD ${git.head} != launch record head ${rec.head}`);
  const rd = await readinessNow(root, deps);
  if (!rd.ready) fail('refused: harness is not READY');
  const m = materialize(loadKTests(root), deps);
  if (m.sha256 !== rec.plan_sha256 || sha256(readFileSync(p.plan)) !== rec.plan_sha256) fail('refused: the computed plan differs from the recorded tk-plan.json');
  const boot = (deps.bootId ?? bootId)();
  const lk = acquireRunLock(p.lock, boot);
  if (!lk.ok) fail(`refused: another launcher is alive (${lk.why})`);
  const setState = (o) => writeAtomic(p.state, JSON.stringify({ ...o, boot_id: boot, pid: process.pid, updated_ms: Date.now() }));
  try {
    const sess = JSON.stringify({ pid: process.pid, boot_id: boot, start_iso: new Date().toISOString(), start_cet: cet(), head: git.head, force_not_ready_env: 'unset', cpus_allowed: /Cpus_allowed_list:\s*(\S+)/.exec(readFileSync('/proc/self/status', 'utf8'))?.[1] ?? null });
    writeFileSync(p.sessions, `${sess}\n`, { flag: 'a', mode: 0o600 });
    const startOrResume = deps.startOrResume ?? (await import('./a25-8-run.mjs')).startOrResume;
    const runExecution = makeRunExecution({ runDir, mirrorDir: rec.mirror_dir, startOrResume, onState: setState, log: (s) => writeFileSync(p.log, `${new Date().toISOString()} ${s}\n`, { flag: 'a' }) });
    let r;
    try { r = await (deps.runTk ?? runTk)({ kTests: loadKTests(root), runExecution, onProgress: (x) => setState({ status: 'running', progress: x }) }); }
    catch (e) { setState({ status: 'hold', why: String(e.message) }); throw e; }
    const out = { status: r.status, why: r.why ?? null, H: r.H, extra_rounds: r.extra_rounds ?? null, report: r.report ?? null, count: (r.count ?? []).map((c) => ({ run_id: c.run_id, ord: c.ord, events_sha256: c.events_sha256, composition_sha256: c.composition_sha256, kind: c.kind, entry: c.entry })) };
    writeAtomic(p.result, canonicalJson(out));
    setState({ status: r.status === 'COUNT-DONE' ? 'done' : 'hold', why: r.why ?? null });
    return out;
  } finally { lk.unlock?.(); }
}

// ---- watchdog (keyless) -----------------------------------------------------------------------------------------------
export function tkWake({ runDir, cpus, node = process.execPath, seams, dryRun = false }) {
  const p = P(runDir);
  if (!existsSync(p.record) || !existsSync(p.state)) return { act: false, why: 'no-run', dryRun, argv: null };
  const state = readJson(p.state);
  if (state.status !== 'running') return { act: false, why: `tk-${state.status}`, dryRun, argv: null };
  let lock = null; try { lock = readJson(p.lock); } catch { lock = null; }
  const active = state.run_dir && existsSync(join(state.run_dir, 'run')) ? eventsView(join(state.run_dir, 'run')) : { sessions: 0, complete: false, terminal: null, operatorStopped: false, lastSessionBoot: null, lastWallMs: null };
  // Between executions the finished execution reads "complete"; the root is still running, so it is not a terminal view.
  const view = { ...active, sessions: Math.max(active.sessions, 1), complete: false, lastSessionBoot: active.lastSessionBoot ?? state.boot_id,
    lastWallMs: Math.max(active.lastWallMs ?? 0, state.updated_ms ?? 0) || null };
  const mpath = join(runDir, MARKER); let marker = { boots: [] }; try { marker = readJson(mpath); } catch { /* none yet */ }
  const bootNow = seams.readBootId();
  const d = decide({ bootNow, btimeS: seams.readBtime ? seams.readBtime() : null, view, lock, pidAlive: seams.pidAlive, marker });
  const argv = d.act ? resumeCommand({ node, cli: SELF, runDir, cpus }) : null;
  if (!d.act || dryRun) return { ...d, dryRun, argv };
  writeAtomic(mpath, JSON.stringify({ boots: [...(marker.boots ?? []), bootNow] })); // BEFORE the launch: one automatic resume per boot
  seams.spawnDetached(argv);
  return { ...d, argv };
}

// ---- CLI --------------------------------------------------------------------------------------------------------------
export function parseArgs(argv) {
  const [cmd, ...rest] = argv;
  if (!['dry-run', 'start', 'run', 'resume', 'watchdog'].includes(cmd)) fail(`unknown command ${cmd}`);
  const o = { cmd, runDir: null, mirrorDir: null, cpus: null, dryRun: false, tmpBase: null };
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i], v = () => { const x = rest[++i]; if (x === undefined) fail(`${a} needs a value`); return x; };
    if (a === '--run-dir') o.runDir = v(); else if (a === '--mirror-dir') o.mirrorDir = v(); else if (a === '--cpus') o.cpus = v(); else if (a === '--tmp-base') o.tmpBase = v(); else if (a === '--dry-run') o.dryRun = true;
    else fail(`unknown argument ${a}`);
  }
  if (cmd !== 'dry-run' && (!o.runDir || !o.runDir.startsWith('/'))) fail('--run-dir must be absolute');
  if (cmd === 'watchdog' && !o.cpus) fail('watchdog needs --cpus');
  if (['start', 'dry-run'].includes(cmd) && o.mirrorDir && !o.mirrorDir.startsWith('/')) fail('--mirror-dir must be absolute');
  if (cmd === 'start' && !o.mirrorDir) fail('start needs --mirror-dir');
  return o;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const o = parseArgs(process.argv.slice(2));
  const out = (x) => process.stdout.write(`${JSON.stringify(x)}\n`);
  const done = (pr) => pr.then(out, (e) => { process.stderr.write(`${e.message}\n`); process.exitCode = 1; });
  if (o.cmd === 'dry-run') out(dryRun(o));
  else if (o.cmd === 'start') done(start(o));
  else if (o.cmd === 'watchdog') {
    const seams = {
      readBootId: bootId, readBtime: () => { const m = /^btime (\d+)$/m.exec(readFileSync('/proc/stat', 'utf8')); return m ? Number(m[1]) : null; }, pidAlive,
      spawnDetached: (argv) => { const c = spawn(argv[0], argv.slice(1), { detached: true, stdio: 'ignore' }); c.unref(); },
    };
    out(tkWake({ runDir: o.runDir, cpus: o.cpus, seams, dryRun: o.dryRun }));
  } else done(work(o));
}
