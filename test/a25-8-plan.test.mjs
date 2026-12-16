// A25-8 T-ARGV, plan validation and the memory gate (e5 J2). Kills M-A8-145, M-A8-146. NOT RUN until the HoQ T-K slot.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, readFileSync, rmSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { pathToFileURL } from 'node:url';
import * as P from '../verification/harness/a25-8-plan.mjs';

const SRC = readFileSync(new URL('../verification/harness/a25-8-plan.mjs', import.meta.url), 'utf8');
const dir = mkdtempSync(join(tmpdir(), 'a25-8-plan-'));
test.after(() => { rmSync(dir, { recursive: true, force: true }); assert.equal(existsSync(dir), false); });

const PLAN = { v8_old_space_mb_helper: 256, v8_old_space_mb_parent: 1024, heap_gate_frac: 0.85, rss_bound_bytes: 1 << 30,
  operator_stop_window_s: 300, wal_batch_outcomes: { randomInt: 32768, 'shuffle-52': 4096 } };
// Illustrative base shape only; the real one is taken from the int-v8 head at integration.
const BASE = ['/usr/local/lib/nodejs/node', '--disable-sigusr1', '--import', '/x/backstop.mjs', '/x/evidence-helper.mjs'];

const probes = (M) => [
  () => assert.deepEqual(M.validatePlan(PLAN), []),
  () => { for (const f of [1, 1.0, 1.5, 0, -0.1, NaN, '0.5']) assert.ok(M.validatePlan({ ...PLAN, heap_gate_frac: f }).includes('heap_gate_frac-invalid'), String(f)); },
  () => assert.ok(M.validatePlan({ ...PLAN, wal_batch_outcomes: { a: 3000 } }).length > 0),
  () => { for (const role of ['helper', 'parent']) assert.equal(M.checkArgv(role, PLAN, BASE, M.expectedArgv(role, PLAN, BASE)).ok, true, role); },
  () => { const good = M.expectedArgv('helper', PLAN, BASE);
    const bad = [
      good.map((a) => (a.startsWith('--max-old') ? '--max-old-space-size=257' : a)), // off-plan value
      good.filter((a) => !a.startsWith('--max-old')), // missing flag
      [...good.slice(0, 2), '--expose-gc', ...good.slice(2)], // extra item
      [...good, 'extra'], // trailing extra
      M.expectedArgv('parent', PLAN, BASE), // the other role's value
    ];
    for (const b of bad) assert.equal(M.checkArgv('helper', PLAN, BASE, b).ok, false, b.join(' ')); },
  () => assert.throws(() => M.expectedArgv('helper', PLAN, [...BASE, '--max-old-space-size=9'])),
  () => { assert.equal(M.memoryGate(PLAN, { used_heap_size: 84, heap_size_limit: 100 }, 0), null);
    assert.equal(M.memoryGate(PLAN, { used_heap_size: 85, heap_size_limit: 100 }, 0), 'heap-gate-tripped');
    assert.equal(M.memoryGate(PLAN, { used_heap_size: 1, heap_size_limit: 100 }, 1 << 30), 'rss-gate-tripped'); },
];
test('T-ARGV, plan validation and memory gate', () => { for (const t of probes(P)) t(); });
const MUTANTS = [
  ['M-A8-145', "  for (let i = 0; i < want.length; i++) if (argv[i] !== want[i]) return { ok: false, why: `argv-item-${i}` };", "  for (let i = 0; i < want.length; i++) if (!argv[i].startsWith(want[i].split('=')[0])) return { ok: false, why: `argv-item-${i}` };"],
  ['M-A8-146', "!(p.heap_gate_frac > 0 && p.heap_gate_frac < 1)", "!(p.heap_gate_frac > 0 && p.heap_gate_frac <= 1.5)"],
];
for (const [id, find, repl] of MUTANTS) test(`${id} is killed`, async () => {
  assert.equal(SRC.split(find).length - 1, 1, `${id}: anchor must occur exactly once`);
  const f = join(dir, `${id}.mjs`); writeFileSync(f, SRC.replace(find, repl));
  const M = await import(pathToFileURL(f).href); let killed = false;
  for (const t of probes(M)) { try { t(); } catch { killed = true; } }
  assert.equal(killed, true, `${id} survived`);
});
