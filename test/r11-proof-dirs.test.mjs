// R11 proof-dir lifecycle (r11-postclean-1 e5d45df4; CoS rulings 2026-12-02 10:53, 11:08, 11:13, 11:23). Each test here
// fails on a4a76d6 (one shared ebs-proof-XXXXXX dir per process, removed only at that process's exit, no sweep).
//   keep-list: only the three readers call keep/release (the supervisor through the collector accessor); static (11:23).
//   async kill: a SIGKILLed async child leaves nothing, even when the parent is then SIGKILLed itself.
//   supervisor: a supervisor session (pass and HOLD) leaves no proof dir of its parts behind (11:13 item 1).
//   readers that throw: stream-launcher (uncaught in 'close') and a25-2-launcher-shape (rejects) still release.
//   N-PV-1: launcherShape's bare view is read from the real kept file, which is released after the check.
//   sweep: a dead owner's dir is removed at the next backstop start; a live owner's never; symlinks never followed.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, relative } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import * as E from './fixtures/a25-8-sup-env.mjs';
import { runSession } from '../verification/harness/a25-8-supervisor.mjs';
import { launcherShape } from '../tools/ci/a25-2-launcher-shape.mjs';

const ROOT = fileURLToPath(new URL('..', import.meta.url)).replace(/\/$/, '');
const BACKSTOP = join(ROOT, 'tools/ci/entropy-backstop.mjs');
const FAKE = join(ROOT, 'test/fixtures/r-g64-fake-helper.mjs');
const MARKED = () => globalThis[Symbol.for('open-rng-engine/entropy-backstop/v1')]?.evidence ?? null;
const SCR = mkdtempSync(join(tmpdir(), 'r11-pd-'));
process.on('exit', () => { try { rmSync(SCR, { recursive: true, force: true }); } catch { /* best effort */ } });
const tmp = (p) => mkdtempSync(join(SCR, `${p}-`));
// a preloaded child env with its own TMPDIR (under npm test NODE_OPTIONS already carries the backstop)
const penv = (T, extra = {}) => {
  const env = { ...process.env, TMPDIR: T, ...extra };
  if (!/entropy-backstop/.test(env.NODE_OPTIONS ?? '')) env.NODE_OPTIONS = `--import ${pathToFileURL(BACKSTOP).href} ${env.NODE_OPTIONS ?? ''}`.trim();
  return env;
};
const proofDirsIn = (T) => readdirSync(T).filter((n) => n.startsWith('ebs-proof-'));
const ownDirs = () => readdirSync(tmpdir()).filter((n) => n.startsWith(`ebs-proof-${process.pid}-`));
const startTime = (pid) => { const s = readFileSync(`/proc/${pid}/stat`, 'utf8'); return s.slice(s.lastIndexOf(')') + 2).split(' ')[19]; };
const OWNER_RE = (pid) => new RegExp(`^ebs-proof-${pid}-\\d+-[A-Za-z0-9]{6}$`);

// ---------------- keep-list (CoS 11:23, option A: static, not runtime) ----------------
// Exact call counts per allowed file; any other code file naming keepChildProof / releaseChildProof / proofDirs is red.
export const KEEP_LIST = Object.freeze({
  'verification/harness/stream-launcher.mjs': { 'keepChildProof(': 1, 'releaseChildProof(': 1, 'typeof ev.keepChildProof': 1 },
  'tools/ci/a25-2-launcher-shape.mjs': { 'keepChildProof(': 1, 'releaseChildProof(': 1, 'typeof ev0.keepChildProof': 1 },
  'verification/harness/a25-8-supervisor.mjs': { 'proofDirs(': 1, 'PD?.keep(': 1, 'PD?.release(': 1, 'proofDirs }': 1 },
});
// the definers (backstop, collector accessor), this file and the wiring-mutant table (M88's planted text) may name them
const KEEP_DEFINERS = ['tools/ci/entropy-backstop.mjs', 'verification/harness/collector.mjs', 'test/r11-proof-dirs.test.mjs', 'tools/ci/a25-2-wiring-mutants.mjs'];
const CODE = /\.(mjs|cjs|js|ts|mts|cts)$/;
const NAMES = /\b(keepChildProof|releaseChildProof|proofDirs)\b/;
function walk(abs) { const out = []; for (const e of readdirSync(abs, { withFileTypes: true })) { if (e.name === 'node_modules' || e.name.startsWith('.')) continue; const p = join(abs, e.name); if (e.isDirectory()) out.push(...walk(p)); else if (CODE.test(e.name)) out.push(p); } return out; }
const count = (s, t) => s.split(t).length - 1;
export function keepListErrors(files) {
  const errs = [];
  for (const [rel, src] of files) {
    if (KEEP_DEFINERS.includes(rel)) continue;
    const want = KEEP_LIST[rel];
    if (!want) { if (NAMES.test(src)) errs.push(`KEEP-LIST: ${rel} names ${src.match(NAMES)[1]} but is not a proof reader`); continue; }
    for (const [t, n] of Object.entries(want)) if (count(src, t) !== n) errs.push(`KEEP-LIST: ${rel} has ${count(src, t)} x ${t}, expected ${n}`);
    // every mention of the names is one of the counted ones (no alias, no extra reference)
    const total = (src.match(new RegExp(NAMES.source, 'g')) ?? []).length;
    const listed = Object.entries(want).reduce((a, [t, n]) => a + (NAMES.test(t) ? n : 0), 0);
    if (total !== listed) errs.push(`KEEP-LIST: ${rel} names keep/release/proofDirs ${total} times, expected ${listed}`);
  }
  for (const rel of Object.keys(KEEP_LIST)) if (!files.has(rel)) errs.push(`KEEP-LIST: reader ${rel} missing`);
  return errs;
}
const treeFiles = () => new Map(['src', 'verification', 'tools', 'test'].filter((d) => existsSync(join(ROOT, d))).flatMap((d) => walk(join(ROOT, d))).map((f) => [relative(ROOT, f), readFileSync(f, 'utf8')]));

test('R11 keep-list: only stream-launcher, a25-2-launcher-shape and a25-8-supervisor (collector accessor) call keep/release', () => {
  const errs = keepListErrors(treeFiles());
  assert.deepEqual(errs, [], errs.join('\n'));
  assert.ok(treeFiles().size > 100, 'KEEP-LIST scanned the code files');
});
test('R11 keep-list mutants: a keep call, an accessor call or an alias anywhere else turns the check red', () => {
  const base = treeFiles();
  const plant = (rel, add) => { const m = new Map(base); m.set(rel, `${m.get(rel) ?? ''}\n${add}\n`); return keepListErrors(m); };
  for (const [rel, add] of [
    ['verification/harness/evidence-launcher.mjs', "globalThis[Symbol.for('open-rng-engine/entropy-backstop/v1')].evidence.keepChildProof(c);"],
    ['verification/harness/a25-8-tk.mjs', "import { proofDirs } from './collector.mjs'; proofDirs()?.keep(c);"],
    ['test/r-g64-stream.test.mjs', 'const k = MARKED().keepChildProof; k(c);'],
    ['tools/ci/new-reader.mjs', 'ev.releaseChildProof(c);'],
  ]) assert.match(plant(rel, add).join('\n'), new RegExp(`KEEP-LIST: ${rel.replace(/[.]/g, '\\.')} names`), `${rel} planted`);
  // a second keep in an allowed reader is red too (exact counts)
  assert.match(plant('verification/harness/stream-launcher.mjs', 'PROOF_DIRS()?.keepChildProof(other);').join('\n'), /stream-launcher\.mjs has 2 x keepChildProof\(/);
  assert.match(plant('verification/harness/a25-8-supervisor.mjs', 'PD?.keep(other);').join('\n'), /a25-8-supervisor\.mjs has 2 x PD\?\.keep\(/);
  assert.match(plant('tools/ci/a25-2-launcher-shape.mjs', 'const k = PROOF_DIRS.keepChildProof;').join('\n'), /a25-2-launcher-shape\.mjs names keep\/release\/proofDirs 4 times, expected 3/);
});

// ---------------- async children ----------------
test('R11: a SIGKILLed async child (before and after its proof) leaves no proof dir, even when the parent is then SIGKILLed', () => {
  const T = tmp('async-kill');
  const inner = `const { spawn } = require('node:child_process'); const { readdirSync } = require('node:fs');
const pre = ${JSON.stringify(join(ROOT, 'test/fixtures/pre-proof-child.cjs'))};
const run = (args, env) => new Promise((r) => { const c = spawn(process.execPath, args, { stdio: 'ignore', env: { ...process.env, ...env } }); c.once('close', (code, sig) => r(sig)); });
(async () => {
  const a = await run(['-e', 'process.kill(process.pid, "SIGKILL")'], {});
  const b = await run(['--require', pre, '-e', '0'], { PRE_PROOF_MODE: 'kill' });
  console.log(JSON.stringify({ a, b, left: readdirSync(process.env.TMPDIR).filter((n) => n.startsWith('ebs-proof-')) }));
  process.kill(process.pid, 'SIGKILL');
})();`;
  const r = spawnSync(process.execPath, ['-e', inner], { encoding: 'utf8', timeout: 120_000, killSignal: 'SIGKILL', env: penv(T) });
  assert.equal(r.signal, 'SIGKILL', `${r.stdout}\n${r.stderr}`);
  assert.deepEqual(JSON.parse(r.stdout), { a: 'SIGKILL', b: 'SIGKILL', left: [] }, r.stderr);
  assert.deepEqual(proofDirsIn(T), [], 'nothing left after the parent itself was SIGKILLed');
});

// These tests exist only under the preload (npm test): without it they FAIL loudly (CoS 11:41: no skip, no vacuous pass).
const assertPreload = () => assert.ok(MARKED() !== null && typeof MARKED().keepChildProof === 'function', 'R11: this test needs the entropy-backstop preload (run via npm test / --import tools/ci/entropy-backstop.mjs)');

// ---------------- supervisor path (CoS 11:13 item 1) ----------------
async function session(faults) {
  const d = tmp('sup'); const plan = E.a8Plan({ M: 3000, N: 2, S: 3, B: 32 });
  const sp = E.fakeSpawnPart(plan.run_id, { faults }); const kids = [];
  const spawnPart = (...a) => { const c = sp(...a); kids.push(c); return c; };
  const r = await runSession({ plan, runDir: join(d, 'run'), mirrorDir: join(d, 'run', 'mirror'), key: E.KEY, grant: E.grantView(), expect: E.expect(), helperExpect: E.helperExpect(), consumersFor: E.consumersFor, kTests: E.K, binding: E.binding, tickMs: 20,
    seams: E.seams({ spawnPart }) });
  return { r, paths: kids.map((c) => MARKED().childProofPath(c)) };
}
test('R11 supervisor: a complete session reads every part proof (kept) and leaves none of its parts\' proof dirs', async () => {
  assertPreload();
  const { r, paths } = await session({});
  assert.equal(r.status, 'complete', JSON.stringify(r));
  assert.ok(paths.length >= 2 && paths.every((p) => typeof p === 'string' && OWNER_RE(process.pid).test(p.split('/').at(-2))), JSON.stringify(paths));
  assert.deepEqual(paths.filter((p) => existsSync(dirname(p))), [], 'every part proof dir released after its proof check');
});
test('R11 supervisor: a HOLD session (integrity void) also releases every part proof dir', async () => {
  assertPreload();
  const { r, paths } = await session({ 1: 't-digest' });
  assert.equal(r.status, 'hold', JSON.stringify(r));
  assert.ok(paths.length >= 1 && paths.every((p) => typeof p === 'string' && OWNER_RE(process.pid).test(p.split('/').at(-2))), JSON.stringify(paths));
  assert.deepEqual(paths.filter((p) => existsSync(dirname(p))), [], 'released on the HOLD path too');
});

// ---------------- readers that throw ----------------
test('R11 reader throws: stream-launcher releases the kept proof dir when its proof check throws (uncaught in close)', () => {
  const T = tmp('sl-throw');
  const u = (p) => JSON.stringify(pathToFileURL(join(ROOT, p)).href);
  const inner = `import { spawn } from 'node:child_process'; import { existsSync, mkdtempSync } from 'node:fs'; import { dirname, join } from 'node:path'; import { tmpdir } from 'node:os';
import * as P from ${u('verification/harness/run-plan.mjs')}; import * as L from ${u('verification/harness/stream-launcher.mjs')};
const ev = globalThis[Symbol.for('open-rng-engine/entropy-backstop/v1')].evidence;
const plan = P.buildPlan({ runId: 'thr', M: { 'randomInt/chi2/min-0-max-2': 4000 }, N: 1 }); const s = plan.streams[0];
let path = null, there = null;
process.on('uncaughtException', (e) => { console.log(JSON.stringify({ msg: e.message, there, gone: path !== null && !existsSync(dirname(path)) })); process.kill(process.pid, 'SIGKILL'); });
const grant = { base: 'grant-1@thr', live: () => true, next: () => 'grant-1@thr#1', proof: (c) => { path = ev.childProofPath(c); there = existsSync(path); throw new Error('R11-READER-THROWS'); } };
const spawnPart = (st, j, calls, token) => spawn(process.execPath, [${JSON.stringify(FAKE)}, '--run', plan.run_id, '--stream', st.id, '--rep', st.rep, '--j', String(j), '--calls', String(calls), '--off', '0', '--seed', 's', '--fault', 'none', '--grant', token], { env: { ...process.env, ENTROPY_BACKSTOP_GRANT: token }, stdio: ['ignore', 'ignore', 'inherit', 'pipe'] });
L.runStreamCore(plan, s, { spawnPart, runDir: mkdtempSync(join(tmpdir(), 'thr-')), expect: { src: P.srcManifest(${JSON.stringify(ROOT)}) }, grant, maxAttempts: 1 });`;
  const r = spawnSync(process.execPath, ['--input-type=module', '-e', inner], { encoding: 'utf8', timeout: 120_000, killSignal: 'SIGKILL', env: penv(T) });
  assert.equal(r.signal, 'SIGKILL', `${r.stdout}\n${r.stderr}`);
  assert.deepEqual(JSON.parse(r.stdout.trim().split('\n').at(-1)), { msg: 'R11-READER-THROWS', there: true, gone: true }, r.stderr);
  assert.deepEqual(proofDirsIn(T), [], 'nothing left (the parent was SIGKILLed: no at-exit fallback)');
});
test('R11 reader throws: a25-2-launcher-shape releases the kept proof dir when it throws after its proof check', async () => {
  assertPreload();
  let during = null;
  const audit = { set proof_views(v) { during = ownDirs().map((n) => [n, readdirSync(join(tmpdir(), n))]); throw new Error('R11-SHAPE-THROWS'); } };
  await assert.rejects(launcherShape(ROOT, process.env, audit), /R11-SHAPE-THROWS/);
  assert.equal(during?.length, 1, `the real helper's proof dir is kept while launcherShape reads it: ${JSON.stringify(during)}`);
  assert.equal(during[0][1].length, 1, 'with its one proof file');
  assert.deepEqual(ownDirs(), [], 'released in the finally after the throw');
});

// ---------------- N-PV-1 independent read (CoS 11:08) ----------------
test('R11 N-PV-1: launcherShape compares childProof with the bare read of the real kept file, then releases it', async () => {
  assertPreload();
  let seen = null;
  const audit = { set proof_views(v) {
    const ds = ownDirs();
    seen = { v, dirs: ds.length, files: ds.flatMap((n) => readdirSync(join(tmpdir(), n)).map((f) => JSON.parse(readFileSync(join(tmpdir(), n, f), 'utf8')))) };
  } };
  const out = await launcherShape(ROOT, process.env, audit);
  assert.ok(typeof out === 'string' && out.includes('"proof"'));
  assert.equal(seen?.v?.mode, 'preloaded'); assert.equal(seen.v.equal, true); assert.equal(seen.v.bound, 'path');
  assert.equal(seen.dirs, 1, 'exactly the real helper\'s kept proof dir exists while the views are compared');
  assert.equal(seen.files.length, 1); assert.equal(seen.files[0].sigusr1_disabled, true, 'the real file is the helper\'s own proof');
  assert.deepEqual(ownDirs(), [], 'released after the check');
});

// ---------------- sweep at backstop start (CoS 11:13 item 3) ----------------
const sweepIn = (T) => spawnSync(process.execPath, ['-e', '0'], { encoding: 'utf8', timeout: 60_000, env: penv(T) });
const deadPid = () => { const r = spawnSync(process.execPath, ['-e', 'process.stdout.write(String(process.pid))'], { encoding: 'utf8' }); return Number(r.stdout); };
test('R11 sweep: a parent SIGKILLed with a live child leaves its owner-named dir; the next backstop start removes it', () => {
  const T = tmp('sweep-dead');
  const inner = `const { spawn } = require('node:child_process');
const c = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 60000)'], { stdio: 'ignore', detached: true }); c.unref();
setTimeout(() => { console.log(JSON.stringify({ pid: process.pid, child: c.pid })); process.kill(process.pid, 'SIGKILL'); }, 300);`;
  const r = spawnSync(process.execPath, ['-e', inner], { encoding: 'utf8', timeout: 60_000, killSignal: 'SIGKILL', env: penv(T) });
  assert.equal(r.signal, 'SIGKILL', r.stderr);
  const { pid, child } = JSON.parse(r.stdout);
  try {
    const left = proofDirsIn(T);
    assert.equal(left.length, 1, JSON.stringify(left)); assert.match(left[0], OWNER_RE(pid), 'the dir names its owner pid and starttime');
  } finally { try { process.kill(child, 'SIGKILL'); } catch { /* gone */ } }
  assert.equal(sweepIn(T).status, 0);
  assert.deepEqual(proofDirsIn(T), [], 'swept: the owner is dead');
});
test('R11 sweep: a live owner\'s dir is never removed; a dead or mismatched owner\'s is; symlinks and other names are never touched', () => {
  const T = tmp('sweep-mix'); const OUT = tmp('sweep-outside');
  writeFileSync(join(OUT, 'keep.txt'), 'outside');
  const dead = deadPid(); const me = process.pid; const myStart = startTime(me);
  const mk = (n, f = true) => { mkdirSync(join(T, n)); if (f) writeFileSync(join(T, n, `${me}-1`), '{}'); return n; };
  const live = mk(`ebs-proof-${me}-${myStart}-Live01`);                // live owner, matching starttime: kept
  const gone = mk(`ebs-proof-${dead}-${myStart}-Dead01`);              // dead owner: removed
  const reused = mk(`ebs-proof-${me}-1-Reuse1`);                       // live pid, other starttime (pid reuse): removed
  const inner = mk(`ebs-proof-${dead}-1-Inner1`, false); symlinkSync(join(OUT, 'keep.txt'), join(T, inner, 'link')); // removed, link target kept
  symlinkSync(OUT, join(T, `ebs-proof-${dead}-1-Link01`));             // a symlink with a dead owner's name: never followed, never removed
  writeFileSync(join(T, `ebs-proof-${dead}-1-File01`), 'x');          // a file, not a dir: never touched
  const old = mk('ebs-proof-Old123');                                  // an old-style name: never touched
  const other = mk(`other-${dead}-1-Abc123`);                         // another name: never touched
  // a live owner in another process: a backstop process holding a live child (its dir must survive the sweep)
  const holder = spawn(process.execPath, ['-e', "const c = require('node:child_process').spawn(process.execPath, ['-e', 'process.stdin.resume()'], { stdio: ['pipe', 'ignore', 'ignore'] }); process.stdout.write('up'); process.stdin.on('end', () => c.stdin.end()); process.stdin.resume();"], { stdio: ['pipe', 'pipe', 'ignore'], env: penv(T) });
  return new Promise((resolve, reject) => {
    holder.stdout.once('data', () => {
      try {
        const held = proofDirsIn(T).filter((n) => OWNER_RE(holder.pid).test(n));
        assert.equal(held.length, 1, 'the live holder owns one proof dir');
        assert.equal(sweepIn(T).status, 0);
        const now = readdirSync(T).sort();
        assert.ok(now.includes(held[0]), 'a live owner\'s dir (other process) is never removed');
        assert.ok(now.includes(live), 'a live owner\'s dir (matching starttime) is never removed');
        for (const n of [gone, reused, inner]) assert.ok(!now.includes(n), `${n} swept`);
        assert.ok(lstatSync(join(T, `ebs-proof-${dead}-1-Link01`)).isSymbolicLink(), 'the symlink itself is left');
        assert.ok(existsSync(join(T, `ebs-proof-${dead}-1-File01`)) && now.includes(old) && now.includes(other), 'other names untouched');
        assert.equal(readFileSync(join(OUT, 'keep.txt'), 'utf8'), 'outside', 'nothing outside TMPDIR is followed or removed');
        assert.deepEqual(readdirSync(OUT), ['keep.txt']);
      } catch (e) { holder.kill('SIGKILL'); return reject(e); }
      holder.once('close', () => { try { assert.ok(!readdirSync(T).some((n) => OWNER_RE(holder.pid).test(n)), 'the holder removed its own dir at its child\'s exit'); resolve(); } catch (e) { reject(e); } });
      holder.stdin.end();
    });
  });
});
