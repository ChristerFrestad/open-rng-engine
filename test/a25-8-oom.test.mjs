// A25-8 OOM counter (CoS 21:55 M-A, M-B): own cgroup-v2 memory.events path, unknown never 0.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, existsSync } from 'node:fs';
import * as SP from '../verification/harness/a25-8-seams-prod.mjs';

test('M-A: memory.events path comes from the 0:: line of /proc/self/cgroup', () => {
  assert.equal(SP.cgroupMemoryEventsPath('0::/agent\n'), '/sys/fs/cgroup/agent/memory.events');
  assert.equal(SP.cgroupMemoryEventsPath('0::/user.slice/a b\n'), null);
  assert.equal(SP.cgroupMemoryEventsPath('0::/\n'), '/sys/fs/cgroup/memory.events');
  assert.equal(SP.cgroupMemoryEventsPath('0::/a/b.scope'), '/sys/fs/cgroup/a/b.scope/memory.events');
});
test('M-A: no unique v2 line, a relative or ".." path, or unreadable input fails closed to null', () => {
  for (const t of ['', '12:memory:/x\n1:cpu:/x\n', '0::/a\n0::/b\n', '0::agent\n', '0::/a/../b\n', undefined]) assert.equal(SP.cgroupMemoryEventsPath(t), null, String(t));
  assert.equal(SP.ownMemoryEventsPath(() => { throw new Error('EACCES'); }), null);
  assert.equal(SP.oomKillCounter(null)(), null);
  assert.equal(SP.oomKillCounter('/nonexistent/memory.events')(), null);
});
test('M-A: on this box the default resolves to the own cgroup, not the root file', () => {
  const p = SP.ownMemoryEventsPath();
  const line = readFileSync('/proc/self/cgroup', 'utf8').split('\n').find((l) => l.startsWith('0::'));
  assert.equal(p, SP.cgroupMemoryEventsPath(readFileSync('/proc/self/cgroup', 'utf8')));
  if (line && line !== '0::/') assert.notEqual(p, '/sys/fs/cgroup/memory.events');
  const d = SP.oomKillCounter()();
  if (p && existsSync(p)) assert.equal(d, 0); else assert.equal(d, null);
});

// ---------------- M-B: the previous supervisor's death never gets oom_kill 0 by default ----------------
import { spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, mkdirSync, rmSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import * as E from './fixtures/a25-8-sup-env.mjs';
import { prevOomWindow, SEAM_FNS } from '../verification/harness/a25-8-supervisor.mjs';

// CoS 04:39: test scratch lives in a per-file mkdtemp under os.tmpdir(), never under the repo root (B8 walk race, r8-npmtest-1)
const SCR = mkdtempSync(join(tmpdir(), 'rng-a25-8-oom-'));
process.on('exit', () => { try { rmSync(SCR, { recursive: true, force: true }); } catch { /* best effort */ } });
const DRIVER = join(E.ROOT, 'test/fixtures/a25-8-sup-driver.mjs');
const BACKSTOP = join(E.ROOT, 'tools/ci/entropy-backstop.mjs');
const PLAN = { M: 3000, N: 2, S: 3, B: 32 };
function drive(cfg) {
  const f = join(cfg.runDir, '..', `cfg-${Math.random().toString(36).slice(2)}.json`);
  writeFileSync(f, JSON.stringify(cfg));
  const r = spawnSync(process.execPath, ['--import', BACKSTOP, DRIVER, f], { cwd: E.ROOT, encoding: 'utf8', timeout: 900_000 });
  let out = null; try { out = JSON.parse(r.stdout); } catch { /* killed */ }
  return { out, signal: r.signal, stderr: r.stderr };
}
const events = (runDir) => readdirSync(join(runDir, 'run')).filter((f) => f.startsWith('EVENTS.s')).sort().flatMap((f) => readFileSync(join(runDir, 'run', f), 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l.split('\t')[0])));
function killed(count) {
  const d = mkdtempSync(join(SCR, 'r-')); const runDir = join(d, 'run'); const bootFile = join(d, 'boot'); const oomCountFile = join(d, 'oomcount');
  writeFileSync(bootFile, 'boot-1'); if (count !== undefined) writeFileSync(oomCountFile, String(count));
  const a = drive({ runDir, bootFile, plan: PLAN, oomCountFile, kill: { point: 'seg-final', n: 3 } });
  assert.equal(a.signal, 'SIGKILL', a.stderr);
  return { d, runDir, bootFile, oomCountFile, again: () => drive({ runDir, bootFile, plan: PLAN, oomCountFile }) };
}

test('M-B: oomKillCount is a required seam and every session line records the count', () => {
  assert.ok(SEAM_FNS.includes('oomKillCount'));
  const r = killed(7);
  const s1 = events(r.runDir).find((o) => o.kind === 'session');
  assert.equal(s1.oom_kill_count, 7);
});
test('M-B: same boot, oom_kill rose since the dead session started -> HOLD oom-kill-increase', () => {
  const r = killed(0); writeFileSync(r.oomCountFile, '1');
  const b = r.again();
  assert.equal(b.out?.status, 'hold'); assert.equal(b.out.why, 'oom-kill-increase');
});
test('M-B: same boot, unknown count now or at the dead session -> HOLD oom-kill-increase (never 0)', () => {
  const r = killed(0); writeFileSync(r.oomCountFile, 'unknown');
  assert.equal(r.again().out?.why, 'oom-kill-increase');
  const q = killed('unknown'); writeFileSync(q.oomCountFile, '0');
  assert.equal(q.again().out?.why, 'oom-kill-increase');
});
test('M-B: same boot, known unchanged count reaches the operator-stop rule (control)', () => {
  const r = killed(0);
  assert.equal(r.again().out?.why, 'same-boot-death-without-operator-stop');
});
test('M-B: boot change with an unknown recorded count -> HOLD; with a known recorded count -> RESUME', () => {
  const r = killed('unknown'); writeFileSync(r.bootFile, 'boot-2'); writeFileSync(r.oomCountFile, '0');
  assert.equal(r.again().out?.why, 'oom-kill-increase');
  const q = killed(3); writeFileSync(q.bootFile, 'boot-2'); writeFileSync(q.oomCountFile, '0'); // counter restarts at boot
  const b = q.again();
  assert.equal(b.out?.status, 'complete', JSON.stringify(b.out) + b.stderr);
  assert.ok(events(q.runDir).some((o) => o.kind === 'resume' && o.cause === 'boot-id-change'));
});
test('M-B: prevOomWindow unit cases', () => {
  const ctx = (now) => ({ seams: { oomKillCount: () => now } });
  const P = (a, b, boot = 'b1') => ({ oomFirst: a, oomLast: b, boot_id: boot });
  assert.equal(prevOomWindow(ctx(5), P(5, 5), 'b1'), 0);
  assert.equal(prevOomWindow(ctx(6), P(5, 5), 'b1'), 1);
  assert.equal(prevOomWindow(ctx(4), P(5, 5), 'b1'), null); // decreasing
  assert.equal(prevOomWindow(ctx(null), P(5, 5), 'b1'), null);
  assert.equal(prevOomWindow({ seams: { oomKillCount: () => { throw new Error('x'); } } }, P(5, 5), 'b1'), null);
  assert.equal(prevOomWindow(ctx(0), P(5, 5), 'b2'), 0); // boot change: recorded window only
  assert.equal(prevOomWindow(ctx(0), P(5, 6), 'b2'), 1); // OOM recorded before the reboot -> HOLD
  assert.equal(prevOomWindow(ctx(0), P(null, 5), 'b2'), null);
  assert.equal(prevOomWindow(ctx(0), P(6, 5), 'b2'), null);
});
