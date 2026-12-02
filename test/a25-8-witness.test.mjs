// E-R18-3 (4) (CoS 23:15 CET; CONTROL-RESULT-16 O-R16-1): the supervisor's VM-pause witness, a 1 s heartbeat in its own thread.
import { test } from 'node:test';
import { readFileSync } from 'node:fs';
import assert from 'node:assert/strict';
import { startWitness, overlapMs, WITNESS_RULE } from '../verification/ops/a25-8-witness.mjs';
import { prodSeams } from '../verification/harness/a25-8-seams-prod.mjs';
import { checkSeams } from '../verification/harness/a25-8-supervisor.mjs';

const MS = 1000000n;
test('E-R18-3 (4) witness overlapMs: the witnessed milliseconds inside [a, b]', () => {
  assert.equal(overlapMs([[100n * MS, 200n * MS]], 0n, 1000n * MS), 100);
  assert.equal(overlapMs([[100n * MS, 200n * MS], [500n * MS, 900n * MS]], 150n * MS, 600n * MS), 150);
  assert.equal(overlapMs([[100n * MS, 200n * MS]], 300n * MS, 400n * MS), 0);
  assert.deepEqual({ ...WITNESS_RULE }, { tick_ms: 1000, gap_ms: 2500, ring: 256 });
});
test('E-R18-3 (4) witness: a stalled main thread (the supervisor stall case) is NOT witnessed: the witness thread kept ticking', async () => {
  const w = startWitness({ tick_ms: 50, gap_ms: 250 });
  try {
    await new Promise((r) => setTimeout(r, 400)); // the thread is up and ticking
    assert.equal(w.alive(), true, 'the witness thread ticks');
    const a = process.hrtime.bigint();
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 1500); // block the main thread 1.5 s (a stall)
    const b = process.hrtime.bigint();
    await new Promise((r) => setTimeout(r, 200));
    assert.ok(w.witness(a, b) < 0.5 * Number((b - a) / MS), `witnessed ${w.witness(a, b)} ms of a ${Number((b - a) / MS)} ms main-thread stall`);
  } finally { await w.stop(); }
});
test('E-R18-3 (4): prodSeams carries the pauseWitness seam it is given (the run CLI binds the witness); checkSeams accepts it and refuses a non-function', async () => {
  const w = startWitness(); const s = prodSeams({ spawnPart: () => {}, oomKillDelta: () => 0, pauseWitness: w.witness });
  assert.equal(typeof s.pauseWitness, 'function'); assert.equal(typeof s.pauseWitness(0n, 1n), 'number'); await w.stop();
  assert.equal('pauseWitness' in prodSeams({ spawnPart: () => {}, oomKillDelta: () => 0 }), false, 'unbound: absent (the supervisor then fails closed)');
  assert.match(readFileSync(new URL('../verification/ops/a25-8-run.mjs', import.meta.url), 'utf8'), /pauseWitness: WIT\(\)\.witness/, 'the run CLI binds it');
  assert.doesNotThrow(() => checkSeams(s));
  assert.throws(() => checkSeams({ ...s, pauseWitness: 1 }), /pauseWitness must be a function/);
});
