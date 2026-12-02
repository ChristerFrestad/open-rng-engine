// A25-8 build (t1849u): resume watchdog (auto-resume on a boot_id change, one per boot, AUTO_RESUME_CAP) and the run
// CLI's keyless commands and fail-closed start. Uses real supervisor runs over the fake helper for the EVENTS input.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync, readFileSync, readdirSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import * as E from './fixtures/a25-8-sup-env.mjs';
import { runSession, M1_MARGIN_S } from '../verification/harness/a25-8-supervisor.mjs';
import { decide, wake, eventsView, resumeCommand, parseArgs as wdArgs, AUTO_RESUME_CAP, MARKER, pidAlive } from '../verification/ops/a25-8-resume-watchdog.mjs';
import { parseArgs, requestStop, requestLift, status, startOrResume } from '../verification/ops/a25-8-run.mjs';

// CoS 04:39: test scratch lives in a per-file mkdtemp under os.tmpdir(), never under the repo root (B8 walk race, r8-npmtest-1)
const SCR = mkdtempSync(join(tmpdir(), 'rng-a25-8-wd-'));
process.on('exit', () => { try { rmSync(SCR, { recursive: true, force: true }); } catch { /* best effort */ } });
const PLAN = { M: 3000, N: 2, S: 2, B: 32 };
const run = (d, { boot = 'boot-1', hook } = {}) => { const plan = E.a8Plan(PLAN); return runSession({ plan, runDir: join(d, 'run'), mirrorDir: join(d, 'run', 'mirror'), key: E.KEY, grant: E.grantView(), expect: E.expect(), helperExpect: E.helperExpect(), consumersFor: E.consumersFor, kTests: E.K, binding: E.binding, tickMs: 20, seams: E.seams({ boot: () => boot, spawnPart: E.fakeSpawnPart(plan.run_id), hook }) }); };
// An unfinished session as left by a power loss: run, then cut the newest EVENTS file after its first spawn line.
async function crashed(d) {
  await run(d);
  for (const dir of ['run', 'mirror']) {
    const f = join(d, 'run', dir, 'EVENTS.s1'); const lines = readFileSync(f, 'utf8').split('\n');
    const i = lines.findIndex((l) => l.startsWith('{"seq":2,')); writeFileSync(f, `${lines.slice(0, i + 1).join('\n')}\n`);
  }
}
const NOW_S = () => Math.floor(Date.now() / 1000);
const seams = (boot, spawned, alive = () => false, btime = NOW_S) => ({ readBootId: () => boot, readBtime: btime, pidAlive: alive, spawnDetached: (argv) => spawned.push(argv) });

test('watchdog: a boot_id change after an unfinished session launches one resume at lowest priority; once per boot', async () => {
  const d = mkdtempSync(join(SCR, 'w-')); await crashed(d);
  const spawned = [];
  const r = wake({ runDir: join(d, 'run'), cpus: '0-3', cli: '/x/a25-8-run.mjs', seams: seams('boot-2', spawned) });
  assert.equal(r.act, true, JSON.stringify(r)); assert.equal(spawned.length, 1);
  assert.deepEqual(spawned[0].slice(0, 12), ['taskset', '-c', '0-3', 'nice', '-n', '19', 'ionice', '-c', '3', 'chrt', '-i', '0']);
  assert.deepEqual(spawned[0].slice(-4), ['/x/a25-8-run.mjs', 'resume', '--run-dir', join(d, 'run')]);
  const again = wake({ runDir: join(d, 'run'), cpus: '0-3', cli: '/x/a25-8-run.mjs', seams: seams('boot-2', spawned) });
  assert.equal(again.act, false); assert.equal(again.why, 'already-resumed-this-boot'); assert.equal(spawned.length, 1);
  assert.deepEqual(JSON.parse(readFileSync(join(d, 'run', MARKER), 'utf8')).boots, ['boot-2']);
});

test('watchdog: no launch on the same boot, while the supervisor is alive, after completion, HOLD or operator stop', async () => {
  const d = mkdtempSync(join(SCR, 'w-')); await crashed(d);
  const sp = [];
  assert.equal(wake({ runDir: join(d, 'run'), cpus: '0', cli: '/x', seams: seams('boot-1', sp) }).why, 'same-boot');
  writeFileSync(join(d, 'run', 'run', 'LOCK'), JSON.stringify({ pid: 4242, boot_id: 'boot-2' }));
  assert.equal(wake({ runDir: join(d, 'run'), cpus: '0', cli: '/x', seams: seams('boot-2', sp, () => true) }).why, 'supervisor-alive');
  assert.equal(sp.length, 0);
  const c = mkdtempSync(join(SCR, 'w-')); await run(c);
  assert.equal(wake({ runDir: join(c, 'run'), cpus: '0', cli: '/x', seams: seams('boot-2', sp) }).why, 'complete');
  const v = { sessions: 1, complete: false, terminal: null, operatorStopped: false, lastSessionBoot: 'b1' };
  assert.equal(decide({ bootNow: 'b2', view: { ...v, terminal: 'hold' }, lock: null, pidAlive: () => false, marker: null }).why, 'terminal-hold');
  assert.equal(decide({ bootNow: 'b2', view: { ...v, terminal: 'hold-for-review' }, lock: null, pidAlive: () => false, marker: null }).why, 'terminal-hold-for-review');
  assert.equal(decide({ bootNow: 'b2', view: { ...v, operatorStopped: true }, lock: null, pidAlive: () => false, marker: null }).why, 'operator-stopped');
  assert.equal(decide({ bootNow: 'b2', view: { ...v, sessions: 0 }, lock: null, pidAlive: () => false, marker: null }).why, 'no-run');
});

test('watchdog: the automatic resume cap (REBOOT_CAP) stops further launches', () => {
  const v = { sessions: 3, complete: false, terminal: null, operatorStopped: false, lastSessionBoot: 'b5', lastWallMs: 1e12 };
  const boots = Array.from({ length: AUTO_RESUME_CAP }, (_, i) => `b${i + 1}`);
  assert.equal(decide({ bootNow: 'b9', view: v, lock: null, pidAlive: () => false, marker: { boots }, btimeS: 1e9 }).why, 'auto-resume-cap');
  assert.equal(decide({ bootNow: 'b9', view: v, lock: null, pidAlive: () => false, marker: { boots: boots.slice(1) }, btimeS: 1e9 }).act, true);
});

test('M-1: no auto-resume when the last heartbeat is older than the new boot btime minus the margin (HOLD), or unknown', async () => {
  const d = mkdtempSync(join(SCR, 'w-')); await crashed(d); const sp = [];
  const late = () => NOW_S() + M1_MARGIN_S + 120; // the box booted long after the supervisor's last wall stamp
  assert.equal(wake({ runDir: join(d, 'run'), cpus: '0', cli: '/x', seams: seams('boot-2', sp, () => false, late) }).why, 'hold-death-before-reboot');
  assert.equal(wake({ runDir: join(d, 'run'), cpus: '0', cli: '/x', seams: seams('boot-2', sp, () => false, () => null) }).why, 'hold-death-before-reboot');
  const edge = () => NOW_S() + M1_MARGIN_S - 30; // inside the margin: admitted
  assert.equal(wake({ runDir: join(d, 'run'), cpus: '0', cli: '/x', seams: seams('boot-2', sp, () => false, edge) }).act, true);
  const v = { sessions: 1, complete: false, terminal: null, operatorStopped: false, lastSessionBoot: 'b1', lastWallMs: null };
  assert.equal(decide({ bootNow: 'b2', btimeS: 1e9, view: v, lock: null, pidAlive: () => false, marker: null }).why, 'hold-death-before-reboot');
  assert.equal(sp.length, 1);
});

test('L-2 (watchdog): a lock whose pid answers EPERM is alive', async () => {
  const d = mkdtempSync(join(SCR, 'w-')); await crashed(d); const sp = [];
  writeFileSync(join(d, 'run', 'run', 'LOCK'), JSON.stringify({ pid: 1, boot_id: 'boot-2' })); // pid 1: kill(1, 0) is EPERM for a non-root uid
  assert.equal(pidAlive(1), true); assert.equal(pidAlive(2 ** 22 + 7), false);
  assert.equal(wake({ runDir: join(d, 'run'), cpus: '0', cli: '/x', seams: seams('boot-2', sp, pidAlive) }).why, 'supervisor-alive');
});

test('watchdog: the marker is written before the launch (a launch that throws is not retried on that boot)', async () => {
  const d = mkdtempSync(join(SCR, 'w-')); await crashed(d);
  assert.throws(() => wake({ runDir: join(d, 'run'), cpus: '0', cli: '/x', seams: { readBootId: () => 'boot-3', readBtime: NOW_S, pidAlive: () => false, spawnDetached: () => { throw new Error('exec failed'); } } }));
  assert.equal(wake({ runDir: join(d, 'run'), cpus: '0', cli: '/x', seams: seams('boot-3', []) }).why, 'already-resumed-this-boot');
});

test('watchdog: argument and cpu-list validation; dry run launches nothing', async () => {
  assert.throws(() => wdArgs(['--run-dir', 'rel', '--cpus', '0']));
  assert.throws(() => resumeCommand({ node: 'n', cli: 'c', runDir: '/r', cpus: '0;rm' }));
  const d = mkdtempSync(join(SCR, 'w-')); await crashed(d); const sp = [];
  const r = wake({ runDir: join(d, 'run'), cpus: '0-3', cli: '/x', seams: seams('boot-2', sp), dryRun: true });
  assert.equal(r.act, true); assert.equal(sp.length, 0); assert.equal(existsSync(join(d, 'run', MARKER)), false);
});

test('run CLI: stop and lift write ctl requests the supervisor accepts; bad requests are refused at parse', async () => {
  assert.throws(() => parseArgs(['stop', '--run-dir', '/r', '--role', 'helper', '--reason', 'host-maintenance']), /part/);
  assert.throws(() => parseArgs(['stop', '--run-dir', '/r', '--role', 'supervisor', '--reason', 'because']));
  assert.throws(() => parseArgs(['lift', '--run-dir', '/r', '--ruling', 'rel', '--seqs', '1']));
  const d = mkdtempSync(join(SCR, 'c-')); mkdirSync(join(d, 'run', 'run', 'ctl'), { recursive: true });
  const f = requestStop({ runDir: join(d, 'run'), role: 'helper', reason: 'disk-space', part: 'S01/0' });
  assert.deepEqual(JSON.parse(readFileSync(f, 'utf8')), { target_role: 'helper', reason: 'disk-space', part: 'S01/0' });
  const rp = join(d, 'ruling.md'); writeFileSync(rp, 'ruling');
  const g = requestLift({ runDir: join(d, 'run'), ruling: rp, seqs: [4] });
  const o = JSON.parse(readFileSync(g, 'utf8')); assert.equal(o.ruling_sha256.length, 64); assert.deepEqual(o.clock_gap_seqs, [4]);
  assert.ok(readdirSync(join(d, 'run', 'run', 'ctl')).every((x) => !x.endsWith('.tmp')));
});

test('run CLI: status is keyless; start/resume fail closed before any key draw while NOT-READY or without the preload', async () => {
  const d = mkdtempSync(join(SCR, 'c-')); await run(d);
  assert.equal(status({ runDir: join(d, 'run') }).complete, true);
  // the real tree is READY (round 14): the readiness refusal is reached through the refuse-only seam; unforced, the same call
  // still fails closed (no run file at /x) before any key is drawn
  process.env.OPEN_RNG_FORCE_NOT_READY = '1';
  try { await assert.rejects(() => startOrResume({ cmd: 'resume', runDir: '/x' }), /NOT-READY|preload|grant/); } finally { delete process.env.OPEN_RNG_FORCE_NOT_READY; }
  await assert.rejects(() => startOrResume({ cmd: 'resume', runDir: '/x' }), /ENOENT|NOT-READY|preload|grant/);
  assert.throws(() => parseArgs(['start', '--run-dir', '/r', '--plan', '/p']), /mirror-dir/);
});
