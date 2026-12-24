#!/usr/bin/env node
// A25-8 T-K launcher (CoS 2026-12-02 18:10 (L)). A THIN binding of buildTkPlan/runTk (a25-8-tk.mjs) to the existing run CLI
// (a25-8-run.mjs startOrResume, which holds the supervisor seams, the grant and the key). It changes no statistics, sampling,
// plan math, seam or gate. NOTHING here is started by a test or by importing this file.
//
// Commands (all take --run-dir ABS, the T-K root; start/dry-run also --mirror-dir ABS):
//   dry-run  print the computed plan (digest, sha256 of its canonical JSON, counts, preflight); writes NOTHING.
//   start    FRONT (from the pinned evidence clone; T-K cores 2-7), run WITHOUT the backstop preload: refuses unless the env var OPEN_RNG_FORCE_NOT_READY is undefined, the repo
//            tree is clean and `npm run check:ph0` is green with `harness readiness: READY (... N of N ..., 0 open`;
//            then writes tk-plan.json (canonical JSON) and launch-record.json BEFORE any key draw, and spawns the WORKER
//            detached (setsid-style) at taskset/nice 19/ionice idle/SCHED_IDLE. Prints the worker pid.
//   run | resume  WORKER, run WITH the preload (the watchdog's resume command adds it): re-checks env, clean tree, HEAD =
//            launch-record head, READY, and that the rebuilt plan has the recorded sha256; takes the root lock; replays runTk,
//            executing each execution once in its own run-dir <root>/ex/<ord> (start when it has no a25-8-run.json, resume
//            when it has; a finalized one is only read), never drawing a key twice. Any non-complete execution is a HOLD.
//   prepare-clone  (F-R15-1, D22-5) make the dedicated pinned evidence clone at a commit (stream-launcher prepareEvidenceClone) and copy
//            node_modules into it as a REAL directory. start and run/resume refuse outside such a clone, before any key draw.
//   stop     (TK-STOP) writes <run-dir>/stop-request.json [--at ISO-with-zone] [--drain]: the worker stops cleanly when it is
//            due (between executions: nothing new starts; in flight: the supervisor operator stop, host-maintenance, unless
//            --drain). State stopped-operator; only the operator resumes (resume). The worker writes <run-dir>/status.json.
//   watchdog the keyless boot trigger for T-K (decide() of a25-8-resume-watchdog.mjs, on the active execution + root lock);
//            needs NO preload: it only decides and spawns the worker, whose command line carries the preload.
import { peekWitness, WITNESS_RULE, lastForkSeq } from './a25-8-witness.mjs';
import { readFileSync, writeFileSync, existsSync, readdirSync, mkdirSync, openSync, closeSync, fsyncSync, renameSync, rmSync, lstatSync, cpSync, statSync, appendFileSync, readSync, constants as fsConstants } from 'node:fs';
import { createHash } from 'node:crypto';
import { spawn, spawnSync } from 'node:child_process';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildTkPlan, runTk, preflight, injList, PREREG_SHA256, SIZING_SHA256, SEGS_SHA256, W_PARTS, H_REF_TARGET, partHours } from '../harness/a25-8-tk.mjs';
import { acquireRunLock } from '../harness/a25-8-supervisor.mjs';
import { decide, resumeCommand, pidAlive, eventsView, MARKER, AUTO_RESUME_CAP } from './a25-8-resume-watchdog.mjs';
import { checkBudget, retireWal, monitorTick, dirBytes, freeBytes, walBytesForPlan, DiskGuardStop, GB, DEFAULT_BUDGET_BYTES, DEFAULT_RESERVE_BYTES, RETIRED_FILE } from './a25-8-disk.mjs';

export const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
export const FORCE_ENV = 'OPEN_RNG_FORCE_NOT_READY';
export const DEFAULT_CPUS = '2-7'; // CoS 18:55 (2): T-K is pinned to cores 2-7 (cores 0,1 stay for other box work); W = 8 is unchanged (8 parts on 6 cores)
const CPUS_RE = /^[0-9]+(-[0-9]+)?(,[0-9]+(-[0-9]+)?)*$/;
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
// F-R15-1 (D22-5): evidence only from a dedicated pinned clone (.git/evidence-clone.json for the exact HEAD/tree, tree clean) whose
// node_modules is a real directory (a symlink is untracked in the clone and breaks the clean-tree check). Checked by `start` and by
// the worker BEFORE anything is written or any key is drawn. deps.cloneState is a test seam (never reachable from the CLI).
export async function checkClone(root = ROOT, deps = {}) {
  if (deps.cloneState) { const c = await deps.cloneState(root); if (!c.ok) fail(`refused: not a dedicated pinned evidence clone (D22-5): ${(c.why ?? []).join('; ')}`); return c; }
  const SL = await import('../harness/stream-launcher.mjs');
  const c = SL.pinnedCloneState(root, null);
  const why = [...c.why];
  let st = null; try { st = lstatSync(join(root, 'node_modules')); } catch { /* missing */ }
  if (!st) why.push('node_modules is missing (copy it into the clone as a real directory)');
  else if (st.isSymbolicLink() || !st.isDirectory()) why.push('node_modules is not a real directory (a symlink is untracked in the clone: copy it with cp -a)');
  if (why.length) fail(`refused: not a dedicated pinned evidence clone (D22-5): ${why.join('; ')}`);
  return c;
}
// prepare-clone: the runbook step. origin is a git work tree, commit a full sha.
export async function prepareClone({ origin, commit, dir }) {
  if (!origin?.startsWith('/') || !dir?.startsWith('/')) fail('--origin and --dir must be absolute');
  if (dir.startsWith('/tmp/')) fail('refused: nothing under /tmp');
  if (!/^[0-9a-f]{40}$/.test(commit ?? '')) fail('--commit must be a full 40-hex sha');
  if (existsSync(dir)) fail(`refused: ${dir} already exists`);
  const SL = await import('../harness/stream-launcher.mjs');
  const r = SL.prepareEvidenceClone(origin, commit, dir);
  const nmSrc = join(origin, 'node_modules');
  // a real directory copy (symlinks inside kept verbatim, like cp -a); fs only, so it also works under the backstop preload
  if (existsSync(nmSrc)) cpSync(nmSrc, join(dir, 'node_modules'), { recursive: true, verbatimSymlinks: true, preserveTimestamps: true });
  const c = await checkClone(dir);
  return { prepared: true, dir, head: r.head, tree: r.tree, pinned_state_ok: c.ok };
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
  sessions: join(root, 'sessions.jsonl'), result: join(root, 'tk-result.json'), log: join(root, 'launcher.log'), heartbeat: join(root, 'heartbeat.log'), ex: (ord) => join(root, 'ex', String(ord).padStart(4, '0')),
});
// R18 F3 (CoS 20:15 CET; DIAG-R17): the worker-owned 1 s heartbeat in the run-dir. Each 1 s tick compares the
// monotonic gap; a gap > gapMs (the guest was frozen) is logged at once as GAP, and an 'ok' line every okEveryMs carries
// the ticks and the largest gap since the last line. Rotated: past maxBytes the file becomes heartbeat.log.1 (one old
// copy kept). Cheap: one timer, no child, ~1.5 KB/hour when healthy. Advisory evidence only (never read by the run).
export const HB_RULE = Object.freeze({ intervalMs: 1000, gapMs: 2500, okEveryMs: 60_000, maxBytes: 1 << 20 });
export function startHeartbeat(file, { intervalMs = HB_RULE.intervalMs, gapMs = HB_RULE.gapMs, okEveryMs = HB_RULE.okEveryMs, maxBytes = HB_RULE.maxBytes,
  mono = () => Number(process.hrtime.bigint() / 1000000n), wall = () => new Date().toISOString(), witnessAge = () => peekWitness()?.ageMs() ?? null, deadMs = WITNESS_RULE.dead_ms } = {}) {
  // E-R18-2 (d): pause summary (count, total s, fraction of the elapsed monotonic time, longest), cumulative across worker
  // sessions through <file dir>/pause-summary.json; on every ok line and at stop. Advisory, for the hourly routine.
  const sumFile = join(dirname(file), 'pause-summary.json');
  let base = { count: 0, total_ms: 0, longest_ms: 0, elapsed_ms: 0 };
  try { const b = JSON.parse(readFileSync(sumFile, 'utf8')); if ([b.count, b.total_ms, b.longest_ms, b.elapsed_ms].every(Number.isFinite)) base = b; } catch { /* first session */ }
  let last = mono(), lastOk = last, ticks = 0, maxGap = 0;
  const t0 = last; let pc = 0, pt = 0, pl = 0; let witDead = false;
  const summary = () => {
    const elapsed = base.elapsed_ms + (last - t0), total = base.total_ms + pt;
    return { count: base.count + pc, total_ms: total, total_s: Math.round(total / 10) / 100, longest_ms: Math.max(base.longest_ms, pl), longest_s: Math.round(Math.max(base.longest_ms, pl) / 10) / 100, witness_dead: witDead, elapsed_ms: elapsed, fraction: elapsed > 0 ? Math.round((total / elapsed) * 10000) / 10000 : 0 };
  };
  const saveSummary = () => { try { const s = summary(); writeFileSync(`${sumFile}.tmp`, JSON.stringify({ ...s, updated_iso: wall() })); renameSync(`${sumFile}.tmp`, sumFile); return s; } catch { return summary(); } };
  const line = (s) => {
    try {
      let size = 0; try { size = statSync(file).size; } catch { /* new file */ }
      if (size > maxBytes) renameSync(file, `${file}.1`);
      appendFileSync(file, `${wall()} pid=${process.pid} ${s}\n`, { mode: 0o600 });
    } catch { /* advisory: a heartbeat write error never stops the run */ }
  };
  line(`start interval_ms=${intervalMs} gap_ms=${gapMs}`);
  const iv = setInterval(() => {
    const now = mono(); const gap = now - last; last = now; ticks += 1; if (gap > maxGap) maxGap = gap;
    if (gap > gapMs) { pc += 1; pt += gap; if (gap > pl) pl = gap; line(`GAP gap_ms=${gap}`); }
    // R17 lower finding (O-R17-4, CoS ruling R17): dead witness = ALERT. Checked only on a normal heartbeat tick (after a
    // freeze the witness may tick a moment later than this thread), latched until the witness ticks again.
    else { const age = witnessAge(); if (age != null && age > deadMs) { if (!witDead) { witDead = true; line(`ALERT witness-dead age_ms=${age}`); saveSummary(); } } else if (witDead && age != null) { witDead = false; line(`witness-recovered age_ms=${age}`); saveSummary(); } }
    if (now - lastOk >= okEveryMs) { const s = saveSummary(); line(`ok ticks=${ticks} max_gap_ms=${maxGap} pauses=${s.count} pause_total_s=${s.total_s} pause_frac=${s.fraction} pause_longest_s=${s.longest_s}`); lastOk = now; ticks = 0; maxGap = 0; }
  }, intervalMs);
  iv.unref?.();
  return { stop: () => { clearInterval(iv); const s = saveSummary(); line(`stop pauses=${s.count} pause_total_s=${s.total_s} pause_frac=${s.fraction} pause_longest_s=${s.longest_s}`); }, tick: () => iv, summary };
}
function writeOnce(path, text) { const fd = openSync(path, 'wx', 0o600); try { writeFileSync(fd, text); fsyncSync(fd); } finally { closeSync(fd); } }
function writeAtomic(path, text) { const tmp = `${path}.tmp`; writeFileSync(tmp, text, { mode: 0o600 }); const fd = openSync(tmp, 'r'); try { fsyncSync(fd); } finally { closeSync(fd); } renameSync(tmp, path); }
const readJson = (p) => JSON.parse(readFileSync(p, 'utf8'));
// TK-STOP (2026-12-16): the operator's clean, resumable stop. 'stop' writes <run-dir>/stop-request.json {at_ms, at_iso,
// drain}; the worker polls it. When at_ms has passed: between executions no new execution is started or resumed (no key
// drawn, nothing written in the next execution dir); an execution in flight gets the existing supervisor operator stop
// (reason host-maintenance, K2), unless drain is set, in which case it runs to its end and the stop happens after it.
// The worker then records state stopped-operator. Only the operator resumes (resume); the watchdog never does. The
// request survives reboots until a stop has happened, so a scheduled stop time still holds after a watchdog resume; the
// resume after a stop moves the request aside (stop-request.consumed-<ms>.json). An unreadable request counts as due now.
export const STOP_REQUEST = 'stop-request.json';
export const STATUS_FILE = 'status.json';
export class OperatorStop extends Error { constructor(m, detail = null) { super(m); this.code = 'OPERATOR-STOP'; this.detail = detail; } }
const ISO_ZONED = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:\d{2})$/;
export function readStopRequest(runDir) {
  const f = join(runDir, STOP_REQUEST);
  if (!existsSync(f)) return null;
  try { const o = JSON.parse(readFileSync(f, 'utf8')); if (Number.isSafeInteger(o.at_ms)) return { at_ms: o.at_ms, at_iso: o.at_iso ?? null, drain: o.drain === true }; } catch { /* below */ }
  return { at_ms: 0, at_iso: null, drain: false, unreadable: true };
}
export function stopDue(runDir, now = Date.now()) { const s = readStopRequest(runDir); return s && now >= s.at_ms ? s : null; }
export function requestTkStop({ runDir, at = null, drain = false, now = Date.now() }) {
  const p = P(runDir);
  if (!existsSync(p.record)) fail('refused: no launch record in this run-dir');
  if (at !== null && !ISO_ZONED.test(String(at))) fail('--at must be an ISO time with a zone (Z or +01:00)');
  const at_ms = at === null ? now : Date.parse(at);
  if (!Number.isSafeInteger(at_ms)) fail('bad --at');
  const o = { at_ms, at_iso: new Date(at_ms).toISOString(), at_cet: cet(new Date(at_ms)), drain: drain === true, requested_iso: new Date(now).toISOString() };
  writeAtomic(join(runDir, STOP_REQUEST), JSON.stringify(o));
  return o;
}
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
  if (!CPUS_RE.test(String(env.TK_CPUS ?? DEFAULT_CPUS))) fail(`refused: bad TK_CPUS ${env.TK_CPUS}`);
  await checkClone(root, deps); // F-R15-1: before the tree check, ph0 and every write
  const git = checkTree(root, deps.spawnSync);
  const ph0 = (deps.checkPh0 ?? checkPh0)(root, { tmpBase, run: deps.run });
  const m = materialize(loadKTests(root), deps);
  const pf = preflight(m.tk, undefined, injList({ kTests: loadKTests(root) }));
  if (!pf.ok) fail(`refused: preflight (n_min rows unmeetable): ${pf.refused.join(', ')}`);
  // TK-DISK: the budget must hold the largest execution in both copies plus the reserve, else the run could never finish.
  const budgetBytes = env.TK_DISK_BUDGET_GB !== undefined ? parseBudgetGb(env.TK_DISK_BUDGET_GB) : DEFAULT_BUDGET_BYTES;
  const maxWal = Math.max(0, ...m.tk.executions.map((x) => walBytesForPlan(x.plan)));
  if (2 * maxWal + DEFAULT_RESERVE_BYTES > budgetBytes) fail(`refused: disk budget ${budgetBytes} B is below 2 x the largest execution WAL (${maxWal} B) + reserve`);
  // Everything below happens BEFORE the first key draw (the worker draws).
  mkdirSync(runDir, { recursive: true, mode: 0o700 }); mkdirSync(mirrorDir, { recursive: true, mode: 0o700 });
  writeOnce(p.plan, m.text);
  const record = {
    schema: 'a25-8-tk-launch-record/v1', head: git.head, tree_clean: true, force_not_ready_env: 'unset', ph0,
    plan_file: p.plan, plan_sha256: m.sha256, plan_digest: m.plan_digest, executions: m.executions, w_parts: W_PARTS,
    prereg_sha256: PREREG_SHA256, sizing_sha256: SIZING_SHA256, segs_sha256: SEGS_SHA256,
    run_dir: runDir, mirror_dir: mirrorDir, tmpdir: env.TMPDIR ?? null, front_pid: process.pid, boot_id: (deps.bootId ?? bootId)(),
    created_iso: new Date().toISOString(), created_cet: cet(), cpus: String(env.TK_CPUS ?? DEFAULT_CPUS),
    disk_budget_bytes: budgetBytes, disk_reserve_bytes: DEFAULT_RESERVE_BYTES, max_execution_wal_bytes: maxWal,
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
// TK-DISK (2026-12-16): with disk = { budgetBytes, reserveBytes } an execution that is not yet finalized is started or resumed
// only if checkBudget passes (else DiskGuardStop: a clean stop between executions; no key is drawn and nothing is written
// in the execution dir); a complete + finalized execution has its WAL retired (a25-8-disk.mjs retireWal). Without disk
// the behaviour is the pre-TK-DISK one.
export function makeRunExecution({ runDir, mirrorDir, startOrResume, onState, log = () => {}, disk = null, stopCheck = null }) {
  const p = P(runDir); let ord = 0;
  return async function runExecution(plan) {
    const my = ord++; const dir = p.ex(my); const mir = join(mirrorDir, 'ex', String(my).padStart(4, '0'));
    const st = executionState(dir);
    const planFile = join(dir, 'plan.json');
    if (!st.cfg && st.keys > 0) fail(`HOLD: execution ${my} has a key file but no run config (a crash inside the first start): refusing to draw a second key`);
    const text = canonicalJson(plan);
    if (existsSync(planFile) && readFileSync(planFile, 'utf8') !== text) fail(`HOLD: execution ${my} plan file differs from the computed plan`);
    const finalizedOnDisk = st.cfg && st.keys === 0 && existsSync(join(dir, 'run', 'composition.json'));
    if (stopCheck && !finalizedOnDisk) { // TK-STOP: a due stop request; nothing is started, resumed or written
      const sr = stopCheck();
      if (sr) { log(`exec ${my} ${plan.run_id} operator stop before ${st.cfg ? 'resume' : 'start'} ${JSON.stringify(sr)}`); throw new OperatorStop(`execution ${my} (${plan.run_id}) not ${st.cfg ? 'resumed' : 'started'}: operator stop due at ${sr.at_iso}`, { ord: my, ...sr }); }
    }
    if (disk && !finalizedOnDisk) {
      const g = (disk.check ?? checkBudget)({ runDir, mirrorDir, plan, exDir: dir, mirExDir: mir, budgetBytes: disk.budgetBytes, reserveBytes: disk.reserveBytes });
      if (!g.ok) { log(`exec ${my} ${plan.run_id} disk-guard stop (${g.why}) ${JSON.stringify(g)}`); throw new DiskGuardStop(`execution ${my} (${plan.run_id}) not ${st.cfg ? 'resumed' : 'started'}: ${g.why}`, { ord: my, ...g }); }
    }
    if (!existsSync(planFile)) { mkdirSync(dir, { recursive: true, mode: 0o700 }); mkdirSync(mir, { recursive: true, mode: 0o700 }); writeOnce(planFile, text); }
    onState({ status: 'running', ord: my, run_dir: dir, run_id: plan.run_id });
    const cmd = st.cfg ? 'resume' : 'start';
    log(`exec ${my} ${plan.run_id} ${cmd}`);
    const r = await startOrResume(cmd === 'start' ? { cmd, runDir: dir, mirrorDir: mir, plan: planFile } : { cmd, runDir: dir });
    if (r && r.status === 'stopped') throw new OperatorStop(`execution ${my} (${plan.run_id}) stopped in flight`, { ord: my, result: r });
    if (!(r && r.status === 'complete' && r.finalized === true)) fail(`HOLD: execution ${my} (${plan.run_id}) ended ${JSON.stringify(r)}`);
    if (disk && r.key_destroyed === true) {
      const w = (disk.retire ?? retireWal)({ root: runDir, ord: my, run_id: plan.run_id, exDir: dir, mirExDir: mir, result: r });
      if (w.retired) log(`exec ${my} ${plan.run_id} wal retired: ${w.retired} files, ${w.bytes} bytes`);
    }
    const ev = readEvents(dir);
    return { run_id: plan.run_id, ord: my, events: ev.events, events_sha256: ev.events_sha256, composition_sha256: r.composition_sha256 ?? null };
  };
}

// TK-DISK: the byte budget of a run is fixed in the launch record (disk_budget_bytes; a record without it gets the 180 GB
// default); --disk-budget-gb on run/resume overrides it for that session and is logged in sessions.jsonl.
export function parseBudgetGb(v) {
  const x = Number(v);
  if (!/^[0-9]+(\.[0-9]+)?$/.test(String(v)) || !(x >= 1 && x <= 100000)) fail(`bad disk budget ${v} (GB, 1..100000)`);
  return Math.floor(x * GB);
}
export function diskConfig(rec, diskBudgetGb = null) {
  const budgetBytes = diskBudgetGb !== null && diskBudgetGb !== undefined ? parseBudgetGb(diskBudgetGb) : Number.isSafeInteger(rec.disk_budget_bytes) ? rec.disk_budget_bytes : DEFAULT_BUDGET_BYTES;
  return { budgetBytes, reserveBytes: Number.isSafeInteger(rec.disk_reserve_bytes) ? rec.disk_reserve_bytes : DEFAULT_RESERVE_BYTES };
}
export const DISK_MONITOR_MS = 60_000;
const requestStopLazy = async (o) => (await import('./a25-8-run.mjs')).requestStop(o);
export const CTL_MS = 15000;

export async function work({ runDir, root = ROOT, env = process.env, deps = {}, diskBudgetGb = null }) {
  const nowMs = deps.now ?? Date.now;
  const p = P(runDir);
  if (!existsSync(p.record)) fail('refused: no launch record (start first)');
  checkEnv(env);
  await checkClone(root, deps); // F-R15-1: before the lock, the state and any key draw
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
  const hb = (deps.startHeartbeat ?? startHeartbeat)(p.heartbeat); // R18 F3: worker-owned, in the run-dir
  { let prev = null; try { prev = readJson(p.state); } catch { prev = null; } // TK-STOP: a resume after a stop consumes the request
    if (prev && prev.status === 'stopped-operator' && existsSync(join(runDir, STOP_REQUEST))) renameSync(join(runDir, STOP_REQUEST), join(runDir, `stop-request.consumed-${nowMs()}.json`)); }
  let keptProgress = null; try { keptProgress = readJson(p.state)?.progress ?? null; } catch { keptProgress = null; }
  const setState = (o) => {
    if (o && o.progress) keptProgress = o.progress;
    const body = { ...o, boot_id: boot, pid: process.pid, updated_ms: Date.now() };
    if (body.progress == null && keptProgress) body.progress = keptProgress;
    writeAtomic(p.state, JSON.stringify(body));
  };
  const disk = deps.disk === false ? null : { ...diskConfig(rec, diskBudgetGb), ...(deps.disk ?? {}) };
  let active = null; let diskStop = null; let opStop = null;
  const stopCheck = deps.stopCheck ?? (() => stopDue(runDir, nowMs()));
  const logLine = (s) => writeFileSync(p.log, `${new Date().toISOString()} ${s}\n`, { flag: 'a' });
  // In-flight emergency guard. An admitted execution fits its budget (its WAL size is exact), so this fires only if
  // something ELSE fills the disk. It asks the supervisor, once, for the existing operator stop with reason 'disk-space'
  // (K2); the execution then ends non-complete and the worker stops as stopped-disk-guard (resumable by the operator).
  const mon = disk ? setInterval(() => {
    if (diskStop || !active) return;
    Promise.resolve().then(async () => {
      const t = (deps.monitorTick ?? monitorTick)({ runDir, mirrorDir: rec.mirror_dir, budgetBytes: disk.budgetBytes });
      if (!t.stop || diskStop) return;
      diskStop = { why: t.why, tick: t, ord: active.ord };
      await (deps.requestStop ?? requestStopLazy)({ runDir: active.dir, role: 'supervisor', reason: 'disk-space' });
      logLine(`disk-guard emergency stop requested for exec ${diskStop.ord} (${t.why}) ${JSON.stringify(t)}`);
    }).catch((e) => { try { logLine(`disk-guard monitor error: ${e.message}`); } catch { /* best effort */ } });
  }, deps.diskMonitorMs ?? DISK_MONITOR_MS) : null;
  mon?.unref?.();
  // TK-STOP + status file: every CTL_MS the worker writes <run-dir>/status.json (one read gives progress, throughput,
  // disk, restarts, errors, last checkpoint) and acts on a due stop request for the execution in flight.
  const writeStatus = () => { try { writeAtomic(join(runDir, STATUS_FILE), JSON.stringify(tkStatus({ runDir, now: nowMs() }))); } catch (e) { try { logLine(`status file error: ${e.message}`); } catch { /* best effort */ } } };
  const ctl = setInterval(() => {
    writeStatus();
    if (opStop || diskStop || !active) return;
    const sr = stopCheck();
    if (!sr || sr.drain) return;
    opStop = { ord: active.ord, ...sr };
    Promise.resolve((deps.requestStop ?? requestStopLazy)({ runDir: active.dir, role: 'supervisor', reason: 'host-maintenance' }))
      .then(() => logLine(`operator stop requested for exec ${opStop.ord} (stop request due at ${sr.at_iso})`))
      .catch((e) => { try { logLine(`operator stop request error: ${e.message}`); } catch { /* best effort */ } });
  }, deps.ctlMs ?? CTL_MS);
  ctl?.unref?.();
  try {
    const sess = JSON.stringify({ vm_fork: (deps.vmForkCount ?? vmForkCount)(), pid: process.pid, boot_id: boot, start_iso: new Date().toISOString(), start_cet: cet(), head: git.head, force_not_ready_env: 'unset', disk_budget_bytes: disk ? disk.budgetBytes : null, disk_budget_override: diskBudgetGb !== null, cpus_allowed: /Cpus_allowed_list:\s*(\S+)/.exec(readFileSync('/proc/self/status', 'utf8'))?.[1] ?? null });
    writeFileSync(p.sessions, `${sess}\n`, { flag: 'a', mode: 0o600 });
    const startOrResume = deps.startOrResume ?? (await import('./a25-8-run.mjs')).startOrResume;
    const onState = (o) => { if (o && o.status === 'running' && o.run_dir) active = { ord: o.ord, dir: o.run_dir }; setState(o); };
    const runExecution = makeRunExecution({ runDir, mirrorDir: rec.mirror_dir, startOrResume, onState, log: logLine, disk, stopCheck });
    let r;
    try { r = await (deps.runTk ?? runTk)({ kTests: loadKTests(root), runExecution, onProgress: (x) => { setState({ status: 'running', progress: x }); if (x.excluded) writeFileSync(p.log, `${new Date().toISOString()} ${excludedLine(x)}\n`, { flag: 'a' }); } }); }
    catch (e) {
      if (e instanceof DiskGuardStop || diskStop) { // TK-DISK: a clean stop, resumed by the operator (resume) once there is room
        const why = e instanceof DiskGuardStop ? e.message : `DISK-GUARD: emergency stop of execution ${diskStop.ord} (${diskStop.why}); ${e.message}`;
        setState({ status: 'stopped-disk-guard', why, detail: e instanceof DiskGuardStop ? e.detail : diskStop.tick });
        return { status: 'STOPPED-DISK-GUARD', why };
      }
      if (e instanceof OperatorStop || opStop) { // TK-STOP: a clean stop, resumed only by the operator (resume)
        const why = e instanceof OperatorStop ? e.message : `OPERATOR-STOP: execution ${opStop.ord} stopped in flight (stop request due at ${opStop.at_iso}); ${e.message}`;
        setState({ status: 'stopped-operator', why, detail: e instanceof OperatorStop ? e.detail : opStop });
        return { status: 'STOPPED-OPERATOR', why };
      }
      setState({ status: 'hold', why: String(e.message) }); throw e;
    }
    const out = { status: r.status, why: r.why ?? null, H: r.H, extra_rounds: r.extra_rounds ?? null, report: r.report ?? null, count: (r.count ?? []).map((c) => ({ run_id: c.run_id, ord: c.ord, events_sha256: c.events_sha256, composition_sha256: c.composition_sha256, kind: c.kind, entry: c.entry, excluded: c.excluded ?? null })) };
    writeAtomic(p.result, canonicalJson(out));
    setState({ status: r.status === 'COUNT-DONE' ? 'done' : r.status === 'HOLD-FOR-REVIEW' ? 'hold-for-review' : 'hold', why: r.why ?? null }); // R17-A: the re-run budget goes to review
    return out;
  } finally { if (mon) clearInterval(mon); clearInterval(ctl); hb.stop(); lk.unlock?.(); writeStatus(); }
}

// F-R15-2: the watchdog-spawned worker gets cwd = the clone root and stdout/stderr appended to <run-dir>/launcher.log (a refusal or crash is never silent).
export function spawnLogged(argv, { cwd, logFile, spawn: spawnFn = spawn, now = () => new Date().toISOString() }) {
  const fd = openSync(logFile, 'a', 0o600);
  try {
    writeFileSync(fd, `${now()} watchdog-spawn: ${argv.join(' ')}\n`);
    const c = spawnFn(argv[0], argv.slice(1), { detached: true, stdio: ['ignore', fd, fd], cwd });
    c.unref?.();
    return c;
  } finally { closeSync(fd); }
}

// E-R18-3 (2): the per-execution exclusion count line (launcher.log), from runTk's onProgress.
export const excludedLine = (x) => `exec idx=${x.idx} kind=${x.kind} entry=${x.entry} excluded segments=${x.excluded.segments} fsync=${x.excluded.fsync} replay=${x.excluded.replay} pauses=${x.excluded.pauses} pair_rerun=${x.excluded.pair_rerun} pause_dropped_fsync=${x.excluded.pause_dropped_fsync ?? 0} pause_wall_ms=${x.excluded.pause_wall_ms ?? 0}${x.excluded.pair_rerun_cause ? ` pair_rerun_cause=${x.excluded.pair_rerun_cause}` : ''}`; // R17-C

// E-R18-3 (5) (CoS 23:15 CET; CONTROL-RESULT-16 L-R16-1, a NAMED LIMIT): the count of kernel 'virtual machine fork' lines
// (the host snapshot/fork marker, 'crng reseeded due to virtual machine fork') in the kernel log, read-only from /dev/kmsg
// (O_RDONLY | O_NONBLOCK, read until EAGAIN, nothing written; no seek, so the reader's position is its own). Recorded at
// each worker session start (sessions.jsonl vm_fork) and printed by the watchdog status. A growing count means the VM
// was forked/snapshotted while the run was live. The off-box anchor (L-R16-1) comes later, not now.
export const VM_FORK_RE = /virtual machine fork/;
export function readKmsg({ path = '/dev/kmsg', io = { openSync, readSync, closeSync } } = {}) {
  const fd = io.openSync(path, fsConstants.O_RDONLY | fsConstants.O_NONBLOCK); const b = Buffer.alloc(8192); const out = [];
  try { for (;;) { let n; try { n = io.readSync(fd, b, 0, b.length, null); } catch (e) { if (e.code === 'EAGAIN') break; if (e.code === 'EPIPE') continue; throw e; } if (!n) break; out.push(b.toString('utf8', 0, n)); } }
  finally { io.closeSync(fd); }
  return out.join('\n');
}
export function vmForkCount({ read = readKmsg } = {}) {
  try { const t = read(); return { count: t.split('\n').filter((l) => VM_FORK_RE.test(l)).length, last_seq: lastForkSeq(t), source: '/dev/kmsg' }; } // R18-A finding 3: + last fork line's kmsg seq
  catch (e) { return { count: null, source: '/dev/kmsg', error: String(e.code ?? e.message) }; }
}
// O-R17-6 / CoS ruling R17: a logged indicator only (lines currently in the kernel ring; the ring can drop old lines).
export const vmForkLine = (v, base) => `vm-fork: count=${v.count}${v.error ? ` error=${v.error}` : ''} source=${v.source} (named limit L-R16-1)${v.last_seq !== undefined ? ` last_seq=${v.last_seq}` : ''}${base !== undefined ? ` delta_since_session_start=${forkDelta(v, base)}` : ''}`;
// R18-A finding 3 (CoS 02:55 CET): fork lines since the last worker session start (its sessions.jsonl vm_fork): by kmsg
// sequence number when both sides have one (a fork line newer than the session start's last one = at least 1), else by
// count. An indicator only; null when unknown.
export function forkDelta(v, base) {
  if (!v || !base || v.count == null || base.count == null) return null;
  if (v.last_seq != null && base.last_seq != null) return v.last_seq > base.last_seq ? Math.max(1, v.count - base.count) : 0;
  return Math.max(0, v.count - base.count);
}
export function sessionStartFork(runDir) { try { const l = readFileSync(join(runDir, 'sessions.jsonl'), 'utf8').trim().split('\n').filter(Boolean).at(-1); return l ? JSON.parse(l).vm_fork ?? null : null; } catch { return null; } }

// E-R18-2 (d): one status line for the hourly routine from <run-dir>/pause-summary.json (written by the worker heartbeat), or null.
export function pauseSummaryLine(runDir) {
  try {
    const b = JSON.parse(readFileSync(join(runDir, 'pause-summary.json'), 'utf8'));
    return `pause-summary: pauses=${b.count} total_s=${b.total_s} fraction=${b.fraction} longest_s=${b.longest_s} elapsed_s=${Math.round(b.elapsed_ms / 1000)} updated=${b.updated_iso}${b.witness_dead === true ? ' witness=DEAD' : ''}`;
  } catch { return null; }
}

// ---- watchdog (keyless) -----------------------------------------------------------------------------------------------
// Returns { act, why, explain, alert, ... }. alert is a string (the CLI prints `ALERT: ...` and exits 2) when a human must look: the root is
// running but nothing is alive and nothing was launched, or the root is on HOLD, or a launch record has no state.
export function tkWake({ runDir, cpus, node = process.execPath, seams, dryRun = false, root = ROOT }) {
  const p = P(runDir);
  if (!existsSync(p.record)) return { act: false, why: 'no-run', explain: 'no launch record in this run-dir: T-K was never started here', alert: null, dryRun, argv: null };
  if (!existsSync(p.state)) return { act: false, why: 'no-state', explain: 'launch record exists but the worker never wrote tk-state.json (it refused or died before the lock; read launcher.log)', alert: 'launch record without tk-state.json: the worker never started (see launcher.log)', dryRun, argv: null };
  let rec = null; try { rec = readJson(p.record); } catch { fail('launch-record.json is unreadable'); }
  if (rec.cpus !== undefined && String(rec.cpus) !== String(cpus)) fail(`watchdog --cpus ${cpus} differs from the launch record cpus ${rec.cpus}`);
  const state = readJson(p.state);
  if (state.status === 'done') return { act: false, why: 'tk-done', explain: 'COUNT loop finished', alert: null, dryRun, argv: null };
  if (state.status === 'stopped-operator') return { act: false, why: 'tk-stopped-operator', explain: `operator stop: ${state.why ?? ''}; only the operator resumes (resume)`, alert: null, dryRun, argv: null };
  if (state.status === 'stopped-disk-guard') return { act: false, why: 'tk-stopped-disk-guard', explain: `disk guard stop: ${state.why ?? ''}; free space or raise the budget, then the operator runs resume`, alert: `T-K stopped by the disk guard: ${state.why ?? ''}`, dryRun, argv: null };
  if (state.status !== 'running') return { act: false, why: `tk-${state.status}`, explain: `state is ${state.status}: ${state.why ?? 'no reason recorded'}; a HOLD is for review, never auto-resumed`, alert: `T-K state is ${state.status}: ${state.why ?? 'no reason recorded'}`, dryRun, argv: null };
  let lock = null; try { lock = readJson(p.lock); } catch { lock = null; }
  const active = state.run_dir && existsSync(join(state.run_dir, 'run')) ? eventsView(join(state.run_dir, 'run')) : { sessions: 0, complete: false, terminal: null, operatorStopped: false, lastSessionBoot: null, lastWallMs: null };
  // Between executions the finished execution reads "complete"; the root is still running, so it is not a terminal view.
  const view = { ...active, sessions: Math.max(active.sessions, 1), complete: false, lastSessionBoot: active.lastSessionBoot ?? state.boot_id,
    lastWallMs: Math.max(active.lastWallMs ?? 0, state.updated_ms ?? 0) || null };
  const mpath = join(runDir, MARKER); let marker = { boots: [] }; try { marker = readJson(mpath); } catch { /* none yet */ }
  const bootNow = seams.readBootId();
  const d = decide({ bootNow, btimeS: seams.readBtime ? seams.readBtime() : null, view, lock, pidAlive: seams.pidAlive, marker });
  const lockAlive = !!(lock && lock.boot_id === bootNow && seams.pidAlive(lock.pid));
  const EXPLAIN = {
    'supervisor-alive': 'the worker holds TK-LOCK and its pid is alive: nothing to do',
    'same-boot': 'the last session ran in THIS boot and its pid is dead: a same-boot death is not a reboot, no automatic resume (the operator must look)',
    'already-resumed-this-boot': 'this boot already had its one automatic resume and the worker is dead again',
    'auto-resume-cap': `the automatic resume cap (${AUTO_RESUME_CAP}) is used up`,
    'hold-death-before-reboot': 'the last heartbeat is older than this boot minus the M-1 margin: not a reboot death, no launch',
    'boot-id-change': 'the boot id changed since the last session: one automatic resume',
    'operator-stopped': 'an operator stop is only resumed by the operator', 'no-run': 'no sessions', complete: 'complete',
  };
  const explain = EXPLAIN[d.why] ?? d.why;
  const alert = !d.act && !lockAlive ? `T-K state is running but the lock pid is dead and nothing was launched (${d.why}: ${explain})` : null;
  const argv = d.act ? resumeCommand({ node, cli: SELF, runDir, cpus }) : null;
  if (!d.act || dryRun) return { ...d, explain, alert, dryRun, argv };
  writeAtomic(mpath, JSON.stringify({ boots: [...(marker.boots ?? []), bootNow] })); // BEFORE the launch: one automatic resume per boot
  seams.spawnDetached(argv, { cwd: root, logFile: p.log });
  return { ...d, explain, alert: null, argv };
}

// ---- status (TK-DISK): keyless and read-only; prints progress, an ETA estimate, disk use and the last checkpoint ----
const execWork = (x) => { let w = 0; for (const s of x?.plan?.streams ?? []) for (const part of s.segs ?? []) for (const n of part) w += n * (s.outcome_bytes ?? 0); return w; };
// Fallback when tk-state lost progress (an execution-start write used to replace the whole state). EVENTS stay after WAL retirement.
export function exposureFromFinalized(runDir) {
  const exRoot = join(runDir, 'ex');
  if (!existsSync(exRoot)) return null;
  let H = 0, n = 0;
  for (const o of readdirSync(exRoot).filter((n) => /^[0-9]{4}$/.test(n)).sort()) {
    if (!existsSync(join(exRoot, o, 'run', 'composition.json'))) continue;
    try { H += partHours(readEvents(join(exRoot, o)).events); n += 1; } catch { /* advisory */ }
  }
  return n ? H : null;
}
export function tkStatus({ runDir, now = Date.now(), du = dirBytes, free = (d) => freeBytes(d) }) {
  const p = P(runDir);
  if (!existsSync(p.record)) return { run_dir: runDir, state: 'no-run' };
  const rec = readJson(p.record);
  let state = null; try { state = readJson(p.state); } catch { state = null; }
  let plan = null; try { plan = readJson(p.plan); } catch { plan = null; }
  const execs = plan?.executions ?? [];
  const exRoot = join(runDir, 'ex');
  const ords = existsSync(exRoot) ? readdirSync(exRoot).filter((n) => /^[0-9]{4}$/.test(n)).sort() : [];
  const finalized = ords.filter((o) => existsSync(join(exRoot, o, 'run', 'composition.json'))).length;
  let lastCkpt = null;
  for (const o of ords.slice(-2)) {
    const d = join(exRoot, o, 'run', 'ckpt'); if (!existsSync(d)) continue;
    for (const f of readdirSync(d)) { const m = statSync(join(d, f)).mtimeMs; if (!lastCkpt || m >= lastCkpt.mtime_ms) lastCkpt = { ord: Number(o), file: f, mtime_ms: m }; }
  }
  let firstStartMs = null;
  try { const l = readFileSync(p.sessions, 'utf8').split('\n').find(Boolean); if (l) firstStartMs = Date.parse(JSON.parse(l).start_iso); } catch { firstStartMs = null; }
  const total = execs.reduce((a, x) => a + execWork(x), 0);
  const done = execs.slice(0, Math.min(finalized, execs.length)).reduce((a, x) => a + execWork(x), 0);
  const elapsed = firstStartMs ? now - firstStartMs : null;
  const eta = elapsed && done > 0 && done < total ? Math.round(elapsed * (total - done) / done) : null;
  let hbLast = null; try { hbLast = readFileSync(p.heartbeat, 'utf8').trimEnd().split('\n').at(-1) ?? null; } catch { hbLast = null; }
  const mirrorDir = rec.mirror_dir;
  const used = du(runDir) + (mirrorDir && existsSync(mirrorDir) ? du(mirrorDir) : 0);
  let retired = 0; try { for (const l of readFileSync(join(runDir, RETIRED_FILE), 'utf8').split('\n').filter(Boolean)) retired += JSON.parse(l).bytes; } catch { retired = 0; }
  return {
    run_dir: runDir, state: state?.status ?? 'not-started', why: state?.why ?? null, active_ord: state?.ord ?? null, updated_ms: state?.updated_ms ?? null,
    planned_executions: execs.length, finalized_executions: finalized, H_part_hours: typeof state?.progress?.H === 'number' ? state.progress.H : exposureFromFinalized(runDir), H_target: H_REF_TARGET,
    elapsed_ms: elapsed, eta_ms: eta, disk_used_bytes: used, disk_budget_bytes: rec.disk_budget_bytes ?? DEFAULT_BUDGET_BYTES, free_bytes: free(runDir),
    wal_retired_bytes: retired, last_checkpoint: lastCkpt, last_heartbeat: hbLast, cpus: rec.cpus ?? null,
    ...extraStatus(runDir, p, state, elapsed, finalized, now),
  };
}
// TK-STOP: sessions (a restart is every session after the first), HOLD/refusal/error lines in launcher.log, throughput.
function extraStatus(runDir, p, state, elapsed, finalized, now) {
  let sessions = 0; try { sessions = readFileSync(p.sessions, 'utf8').split('\n').filter(Boolean).length; } catch { sessions = 0; }
  let errors = 0, lastError = null;
  try { for (const l of readFileSync(p.log, 'utf8').split('\n')) if (/HOLD|refused|error|ALERT/i.test(l)) { errors += 1; lastError = l.slice(0, 300); } } catch { errors = 0; }
  const H = typeof state?.progress?.H === 'number' ? state.progress.H : exposureFromFinalized(runDir); const hrs = elapsed ? elapsed / 3600000 : null;
  return {
    status_written_iso: new Date(now).toISOString(), sessions, restarts: Math.max(0, sessions - 1), error_lines: errors, last_error_line: lastError,
    throughput_part_hours_per_hour: H !== null && hrs ? H / hrs : null, executions_per_hour: hrs ? finalized / hrs : null,
    stop_request: readStopRequest(runDir),
  };
}
export function statusText(s) {
  if (s.state === 'no-run') return `T-K status: no launch record in ${s.run_dir}`;
  const gb = (b) => (b === null || b === undefined ? '?' : `${(b / GB).toFixed(1)} GB`);
  const hm = (ms) => (ms === null ? 'unknown' : `${Math.floor(ms / 3600000)} h ${Math.floor((ms % 3600000) / 60000)} min`);
  const iso = (ms) => (ms ? new Date(ms).toISOString() : 'none');
  return [
    `T-K status: ${s.state}${s.why ? ` (${s.why})` : ''}`,
    `executions: ${s.finalized_executions} of ${s.planned_executions} planned finalized; active ord ${s.active_ord ?? '-'}`,
    `exposure H: ${s.H_part_hours === null ? '?' : s.H_part_hours.toFixed(1)} of ${s.H_target} part-hours (the stop rule may add up to 3 extra fill rounds)`,
    `elapsed: ${hm(s.elapsed_ms)}; ETA for the planned executions (estimate, by outcome work done so far): ${hm(s.eta_ms)}`,
    `disk: ${gb(s.disk_used_bytes)} used of ${gb(s.disk_budget_bytes)} budget; ${gb(s.free_bytes)} free on the run filesystem; ${gb(s.wal_retired_bytes)} of WAL retired`,
    `last checkpoint: ${s.last_checkpoint ? `ord ${s.last_checkpoint.ord} ${s.last_checkpoint.file} at ${iso(s.last_checkpoint.mtime_ms)}` : 'none'}`,
    `last heartbeat: ${s.last_heartbeat ?? 'none'}`,
    `sessions: ${s.sessions ?? '?'} (restarts ${s.restarts ?? '?'}); error lines in launcher.log: ${s.error_lines ?? '?'}`,
    `stop request: ${s.stop_request ? `at ${s.stop_request.at_iso ?? 'now (unreadable request)'}${s.stop_request.drain ? ' (drain)' : ''}` : 'none'}`,
  ].join('\n');
}

// ---- CLI --------------------------------------------------------------------------------------------------------------
export function parseArgs(argv) {
  const [cmd, ...rest] = argv;
  if (!['dry-run', 'start', 'run', 'resume', 'watchdog', 'prepare-clone', 'status', 'stop'].includes(cmd)) fail(`unknown command ${cmd}`);
  const o = { cmd, runDir: null, mirrorDir: null, cpus: null, dryRun: false, tmpBase: null, origin: null, commit: null, dir: null, diskBudgetGb: null, at: null, drain: false };
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i], v = () => { const x = rest[++i]; if (x === undefined) fail(`${a} needs a value`); return x; };
    if (a === '--at') o.at = v(); else if (a === '--drain') o.drain = true; else if (a === '--disk-budget-gb') { o.diskBudgetGb = v(); parseBudgetGb(o.diskBudgetGb); } else if (a === '--run-dir') o.runDir = v(); else if (a === '--mirror-dir') o.mirrorDir = v(); else if (a === '--cpus') o.cpus = v(); else if (a === '--tmp-base') o.tmpBase = v(); else if (a === '--origin') o.origin = v(); else if (a === '--commit') o.commit = v(); else if (a === '--dir') o.dir = v(); else if (a === '--dry-run') o.dryRun = true;
    else fail(`unknown argument ${a}`);
  }
  if (cmd !== 'dry-run' && cmd !== 'prepare-clone' && (!o.runDir || !o.runDir.startsWith('/'))) fail('--run-dir must be absolute');
  if (cmd === 'watchdog' && !o.cpus) fail('watchdog needs --cpus');
  if (['start', 'dry-run'].includes(cmd) && o.mirrorDir && !o.mirrorDir.startsWith('/')) fail('--mirror-dir must be absolute');
  if (cmd === 'prepare-clone' && (!o.origin || !o.commit || !o.dir)) fail('prepare-clone needs --origin, --commit and --dir');
  if (cmd === 'start' && !o.mirrorDir) fail('start needs --mirror-dir');
  if ((o.at !== null || o.drain) && cmd !== 'stop') fail('--at and --drain belong to stop');
  return o;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const o = parseArgs(process.argv.slice(2));
  const out = (x) => process.stdout.write(`${JSON.stringify(x)}\n`);
  const done = (pr) => pr.then(out, (e) => { process.stderr.write(`${e.message}\n`); process.exitCode = 1; });
  if (o.cmd === 'dry-run') out(dryRun(o));
  else if (o.cmd === 'status') { const st = tkStatus({ runDir: o.runDir }); process.stdout.write(`${statusText(st)}\n`); if (st.state === 'stopped-disk-guard' || st.state === 'hold' || st.state === 'hold-for-review') process.exitCode = 2; }
  else if (o.cmd === 'stop') { const r = requestTkStop({ runDir: o.runDir, at: o.at, drain: o.drain }); out(r); }
  else if (o.cmd === 'start') done(start(o));
  else if (o.cmd === 'prepare-clone') done(prepareClone(o));
  else if (o.cmd === 'watchdog') {
    const seams = {
      readBootId: bootId, readBtime: () => { const m = /^btime (\d+)$/m.exec(readFileSync('/proc/stat', 'utf8')); return m ? Number(m[1]) : null; }, pidAlive,
      spawnDetached: (argv, opts) => { spawnLogged(argv, opts); },
    };
    try {
      const r = tkWake({ runDir: o.runDir, cpus: o.cpus, seams, dryRun: o.dryRun });
      out(r);
      process.stdout.write(`watchdog: why=${r.why} act=${r.act}${r.dryRun ? ' (dry-run)' : ''}: ${r.explain}\n`);
      { const ps = pauseSummaryLine(o.runDir); if (ps) process.stdout.write(`${ps}\n`); if (ps && / witness=DEAD$/.test(ps)) { process.stdout.write('ALERT: the VM-pause witness thread is dead (no tick for > 10 s); every pause is now a stall (R17, O-R17-4)\n'); process.exitCode = 2; } }
      process.stdout.write(`${vmForkLine(vmForkCount(), sessionStartFork(o.runDir) ?? undefined)}\n`); // E-R18-3 (5); R18-A finding 3
      if (r.alert) { process.stdout.write(`ALERT: ${r.alert}\n`); process.exitCode = 2; }
    } catch (e) { process.stdout.write(`ALERT: watchdog could not decide: ${e.message}\n`); process.exitCode = 3; }
  } else done(work(o).then((r) => { if (r && r.status === 'STOPPED-DISK-GUARD') process.exitCode = 4; if (r && r.status === 'STOPPED-OPERATOR') process.exitCode = 5; return r; }));
}
