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
