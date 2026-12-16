// E-R18-3 (4) (CoS 23:15 CET; CONTROL-RESULT-16 O-R16-1): the supervisor's VM-pause witness, a 1 s heartbeat in its own thread.
import { test } from 'node:test';
import { readFileSync } from 'node:fs';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import assert from 'node:assert/strict';
import { startWitness, overlapMs, WITNESS_RULE } from '../verification/ops/a25-8-witness.mjs';
import { prodSeams } from '../verification/harness/a25-8-seams-prod.mjs';
import { checkSeams } from '../verification/harness/a25-8-supervisor.mjs';

const MS = 1000000n;
test('E-R18-3 (4) witness overlapMs: the witnessed milliseconds inside [a, b]', () => {
  assert.equal(overlapMs([[100n * MS, 200n * MS]], 0n, 1000n * MS), 100);
  assert.equal(overlapMs([[100n * MS, 200n * MS], [500n * MS, 900n * MS]], 150n * MS, 600n * MS), 150);
  assert.equal(overlapMs([[100n * MS, 200n * MS]], 300n * MS, 400n * MS), 0);
  assert.deepEqual({ ...WITNESS_RULE }, { tick_ms: 1000, gap_ms: 2500, ring: 256, wait_ms: 2500, dead_ms: 10000 });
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

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
test('R17-B: witness() first waits (bounded) for a witness tick at or after the gap end; no tick within the wait = null', async () => {
  const w = startWitness({ tick_ms: 100, gap_ms: 250, wait_ms: 1500 });
  try {
    await sleep(250);
    const t0 = process.hrtime.bigint(); const b = t0 + 300n * MS; // a gap end 300 ms in the future
    const v = w.witness(b - 1000n * MS, b); const t1 = process.hrtime.bigint();
    // R22-A: the bound is on RUNNING time: a VM pause inside the wait (seen by this 100 ms witness as a gap) is not counted
    const waited = Number((t1 - t0) / MS) - overlapMs(w.intervals(), t0, t1);
    assert.equal(typeof v, 'number'); assert.ok(waited >= 250 && waited < 1500, `waited ${waited} ms (running) for the tick after b`);
    assert.ok(w.lastTickNs() >= b); { const now = process.hrtime.bigint(); assert.ok(w.ageMs() - overlapMs(w.intervals(), w.lastTickNs(), now) < 1000); }
  } finally { await w.stop(); }
  const probe = startWitness({ tick_ms: 100, gap_ms: 250 }); // R22-A: a pause probe for the running-time bound below
  const slow = startWitness({ tick_ms: 60000, wait_ms: 300 });
  try { for (let i = 0; i < 500 && slow.lastTickNs() === 0n; i++) await sleep(10); assert.ok(slow.lastTickNs() > 0n, 'the slow witness thread started (its start time is published)'); await sleep(20); const b = process.hrtime.bigint(); /* R22: b after the thread's published start time (was a 50 ms race under load) */ const t0 = process.hrtime.bigint(); assert.equal(slow.witness(b - 1000n * MS, b), null, 'no tick after b within 300 ms'); const t1 = process.hrtime.bigint(); assert.ok(Number((t1 - t0) / MS) - overlapMs(probe.intervals(), t0, t1) < 1500, 'bounded (running time; R22-A)'); }
  finally { await slow.stop(); await probe.stop(); }
});
test('R17-B real freeze: SIGSTOP/SIGCONT of the WHOLE process (real witness + real pauseTick): every freeze is a pause, extended, none a stall', async () => {
  const fx = fileURLToPath(new URL('./fixtures/a25-8-freeze-probe.mjs', import.meta.url));
  const ch = spawn(process.execPath, [fx], { env: { ...process.env, NODE_OPTIONS: '', TICK_MS: '1000', THR_MS: '2500' }, stdio: ['ignore', 'pipe', 'pipe'] });
  let out = ''; ch.stdout.on('data', (d) => { out += d; }); let err = ''; ch.stderr.on('data', (d) => { err += d; });
  const exited = new Promise((r) => ch.on('exit', r));
  try {
    for (let i = 0; i < 50 && !out.includes('ready'); i++) await sleep(100);
    assert.ok(out.includes('ready'), `probe did not start: ${err}`);
    await sleep(1500);
    const N = 6;
    for (let i = 0; i < N; i++) { process.kill(ch.pid, 'SIGSTOP'); await sleep(3200); process.kill(ch.pid, 'SIGCONT'); await sleep(1600 + (i % 3) * 400); }
    await sleep(1200); process.kill(ch.pid, 'SIGUSR2'); await exited;
    const r = JSON.parse(out.trim().split('\n').at(-1));
    assert.equal(r.alive, true);
    assert.equal(r.rows.length, N, JSON.stringify(r.rows));
    assert.deepEqual(r.rows.map((x) => x.kind), Array(N).fill('pause'), `misclassified: ${JSON.stringify(r.rows)}`);
    assert.ok(r.rows.every((x) => x.extended), 'every freeze extended the deadline');
  } finally { try { ch.kill('SIGKILL'); } catch { /* gone */ } }
});

test('R17-C: witness.within(a, b) = the witness gap intervals clipped to [a, b]; pauseTick records them on the pause line', async () => {
  const { clipIntervals } = await import('../verification/ops/a25-8-witness.mjs');
  assert.deepEqual(clipIntervals([[50n, 120n], [10n, 20n], [300n, 400n]], 0n, 100n), [[10n, 20n], [50n, 100n]]);
  const { pauseTick } = await import('../verification/harness/a25-8-supervisor.mjs');
  const wf = () => 40000; wf.within = (a, b) => [[a + 1000000000n, b]];
  const lines = []; const live = new Map([['p0', { lastMono: 0n }]]);
  const ctx = { session: 1, seams: { pauseWitness: wf }, live, pause: { cum_ms: 0, run_start_wall_ms: 0 }, emit: (o) => { lines.push(o); return { ...o, seq: lines.length }; } };
  const m = 100n * 1000000000n, dm = 41n * 1000000000n; pauseTick(ctx, dm, 41000, m, 100000, true);
  assert.equal(lines[0].kind, 'pause'); assert.deepEqual(lines[0].witness_intervals, [[String(m - dm + 1000000000n), String(m)]]);
  const w = startWitness(); try { assert.equal(typeof w.witness.within, 'function'); } finally { await w.stop(); }
});

test('R18-A finding 3: lastForkSeq / kmsgForkSeq read the kmsg seq of the last fork line (read-only); witness.forkSeq is bound', async () => {
  const { lastForkSeq, kmsgForkSeq } = await import('../verification/ops/a25-8-witness.mjs');
  assert.equal(lastForkSeq('6,4,1,-;x\n6,9,2,-;random: crng reseeded due to virtual machine fork\n6,12,3,-;y'), 9); assert.equal(lastForkSeq('6,4,1,-;x'), null);
  const chunks = ['6,21,5,-;random: crng reseeded due to virtual machine fork'];
  assert.equal(kmsgForkSeq({ io: { openSync: () => { throw Object.assign(new Error('x'), { code: 'EPERM' }); } } }), null, 'unreadable = null');
  const { constants } = await import('node:fs'); let flags = null;
  const io2 = { openSync: (p, f) => { flags = f; return 7; }, readSync: (fd, b) => { if (!chunks.length) { const e = new Error('again'); e.code = 'EAGAIN'; throw e; } return b.write(chunks.shift()); }, closeSync: () => {} };
  assert.equal(kmsgForkSeq({ io: io2 }), 21); assert.equal(flags, constants.O_RDONLY | constants.O_NONBLOCK);
  const w = startWitness(); try { assert.equal(typeof w.witness.forkSeq, 'function'); } finally { await w.stop(); }
});
