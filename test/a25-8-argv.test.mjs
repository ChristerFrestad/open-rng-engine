// A25-8 e5 E4-C2 / T-ARGV (edit-only draft by AI Eng on int-v8 1e613f8d; not run until the HoQ T-K slot).
// Helper: an A25-8 plan (v8_old_space_mb_helper present) spawns exactly --disable-sigusr1 --max-old-space-size=<MB>
// --import <backstop> <helper> <args>; a plan without the key keeps the int-v8 shape. Parent: assertParentHeap.
// M-A8-145 is killed here: an unpinned, off-plan, duplicated or misplaced heap flag must be refused before spawn.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as P from '../verification/harness/run-plan.mjs';
import * as L from '../verification/harness/stream-launcher.mjs';
const A25_1_ID = 'shuffle/adjacency-mod4/n-52';
const REFUSED = /not exactly --disable-sigusr1 --import <bound backstop> <helper> <args> without NODE_OPTIONS: refused/;
const base = () => P.buildPlan({ runId: 'argv', M: { [A25_1_ID]: 2 }, N: 1 });
const a8 = (h = 512, p = 1024) => ({ ...base(), v8_old_space_mb_helper: h, v8_old_space_mb_parent: p });

test('T-ARGV: a plan without the A25-8 keys keeps the int-v8 helper argv (no heap flag)', () => {
  const plan = base();
  const a = L.helperSpawnArgs(plan, plan.streams[0], 0, 2);
  assert.equal(a.filter((x) => x.startsWith('--max-old-space-size')).length, 0);
  assert.deepEqual(a.slice(0, a.indexOf('--import')), ['--disable-sigusr1']);
  assert.equal(L.assertParentHeap(plan, [], ''), null);
});
test('T-ARGV: an A25-8 plan spawns exactly one pinned heap flag at index 1, and assertHelperSpawn accepts only that', () => {
  const plan = a8();
  const want = L.helperSpawnArgs(plan, plan.streams[0], 0, 2);
  assert.deepEqual(want.slice(0, 2), ['--disable-sigusr1', '--max-old-space-size=512']);
  assert.equal(want[2], '--import');
  assert.deepEqual(L.assertHelperSpawn([...want], {}, want), want);
  const off = want.map((x) => (x === '--max-old-space-size=512' ? '--max-old-space-size=513' : x));
  const bad = [
    off,                                                          // off-plan value
    want.filter((_, i) => i !== 1),                               // missing flag
    [want[0], want[1], want[1], ...want.slice(2)],                // duplicated
    [want[0], ...want.slice(2, 4), want[1], ...want.slice(4)],    // misplaced after --import
    [want[0], want[1], '--max-semi-space-size=64', ...want.slice(2)], // extra flag
    [...want, '--max-old-space-size=512'],                        // trailing extra
  ];
  for (const args of bad) assert.throws(() => L.assertHelperSpawn(args, {}, want), REFUSED, JSON.stringify(args));
  // a caller that passes its own bad shape as want is refused too (the flag count and positions are checked on args)
  const dup = [want[0], want[1], want[1], ...want.slice(2)];
  assert.throws(() => L.assertHelperSpawn(dup, {}, dup), REFUSED);
});
test('T-ARGV: an invalid pinned heap value is refused before any argv is built', () => {
  for (const v of [0, 15, 65537, 1.5, '512', null, -1]) {
    const plan = { ...base(), v8_old_space_mb_helper: v, v8_old_space_mb_parent: 1024 };
    assert.throws(() => L.helperSpawnArgs(plan, plan.streams[0], 0, 2), /T-ARGV: v8_old_space_mb_helper/);
  }
});
test('T-ARGV parent: an A25-8 plan runs only under exactly one --max-old-space-size equal to v8_old_space_mb_parent', () => {
  const plan = a8();
  assert.equal(L.assertParentHeap(plan, ['--max-old-space-size=1024'], ''), 1024);
  assert.equal(L.assertParentHeap(plan, ['--import', '/x/backstop.mjs', '--max-old-space-size=1024'], ''), 1024);
  for (const ex of [[], ['--max-old-space-size=1023'], ['--max-old-space-size=1024', '--max-old-space-size=1024'], ['--max-old-space-size'],
    ['--max-old-space-size=1024', '--max_old_space_size=99999'], ['--max_old_space_size=1024'], ['--max-old-space-size=1024', '--max-heap-size=99999'],
    ['--max-old-space-size', '1024']]) {
    assert.throws(() => L.assertParentHeap(plan, ex, ''), /T-ARGV: parent execArgv heap flags/, JSON.stringify(ex));
  }
  for (const no of ['--max-old-space-size=99999', '--no-warnings --max_old_space_size=99999', '--max-heap-size=1']) {
    assert.throws(() => L.assertParentHeap(plan, ['--max-old-space-size=1024'], no), /T-ARGV: NODE_OPTIONS carries heap flags/, no);
  }
  assert.equal(L.assertParentHeap(plan, ['--max-old-space-size=1024'], '--no-warnings'), 1024);
});
test('T-ARGV: the heap keys come as a pair (helper without parent, or parent without helper, is refused)', () => {
  const { v8_old_space_mb_parent: _p, ...onlyHelper } = a8();
  const { v8_old_space_mb_helper: _h, ...onlyParent } = a8();
  for (const plan of [onlyHelper, onlyParent]) {
    assert.throws(() => L.helperSpawnArgs(plan, plan.streams[0], 0, 2), /must both be present or both absent/);
    assert.throws(() => L.assertParentHeap(plan, ['--max-old-space-size=1024'], ''), /must both be present or both absent/);
  }
});
test('T-ARGV: an underscore or --max-heap-size spelling in the helper argv is refused', () => {
  const plan = a8();
  const want = L.helperSpawnArgs(plan, plan.streams[0], 0, 2);
  for (const extra of ['--max_old_space_size=99999', '--max-heap-size=99999']) {
    const args = [want[0], want[1], extra, ...want.slice(2)];
    assert.throws(() => L.assertHelperSpawn(args, {}, args), REFUSED, extra);
  }
});
