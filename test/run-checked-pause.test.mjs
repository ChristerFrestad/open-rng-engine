// R18 F1 (CoS 20:15 CET; DIAG-R17 host VM pause): runChecked's child limit is running time. A tick gap > 2 s in the
// worker-thread watchdog extends the deadline by the gap (PAUSE-DISCOUNTED); a real hang is still killed at the limit.
// Each case runs in a nested node child (the backstop preload is inherited via NODE_OPTIONS under npm test), so the
// watchdog's stderr line can be read back.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { startWitness, overlapMs } from '../verification/ops/a25-8-witness.mjs';
import { PAUSE_AWARE_MIN_MS, PAUSE_TICK_MS, PAUSE_GAP_MS, PAUSE_CEIL_MS } from './run-checked-lib.mjs';

const LIB = new URL('./run-checked-lib.mjs', import.meta.url).href;
// R22-A: a 100 ms witness thread in this process sees a real VM pause during the nested run (gaps > 250 ms); the wall
// upper bounds below are on running time (elapsed minus that overlap); the lower bounds stay on plain elapsed.
const nested = async (body) => {
  const inner = `import { runChecked } from ${JSON.stringify(LIB)};
const t0 = Date.now(); let out;
try { const r = runChecked('pa', ${body}); out = 'OK ' + r.status + ' ' + JSON.stringify(r.stdout.trim()); } catch (e) { out = 'THREW ' + e.message.split('\\n')[0]; }
console.log(out); console.log('ELAPSED ' + (Date.now() - t0));`;
  const w = startWitness({ tick_ms: 100, gap_ms: 250 }); let r, paused;
  try { await new Promise((res) => setTimeout(res, 300)); const t0 = process.hrtime.bigint();
    r = spawnSync(process.execPath, ['--input-type=module', '-e', inner], { encoding: 'utf8', timeout: 900_000, killSignal: 'SIGKILL' });
    const t1 = process.hrtime.bigint(); await new Promise((res) => setTimeout(res, 300)); paused = overlapMs(w.intervals(), t0, t1); } finally { await w.stop(); }
  assert.equal(r.error, undefined, String(r.error));
  const elapsed = Number(/^ELAPSED (\d+)$/m.exec(r.stdout)?.[1]);
  return { out: r.stdout, err: r.stderr, elapsed, running: elapsed - paused };
};

test('R18 F1: the rule constants (1 s tick, gap > 2 s, 180 s self-test limit unchanged)', () => {
  assert.deepEqual([PAUSE_TICK_MS, PAUSE_GAP_MS, PAUSE_AWARE_MIN_MS, PAUSE_CEIL_MS], [1000, 2000, 5000, 3_600_000]);
  const src = readFileSync(new URL('./rule27-import-allowlist.test.mjs', import.meta.url), 'utf8');
  assert.match(src, /^const SELFTEST_CHILD_TIMEOUT_MS = 180_000;/m, 'the M-167 / L-R9-1 child limit stays 180 s (now of running time)');
});

// The injected jump is virtual (the watchdog's monotonic clock moves 4 s, the child keeps running): without the extension
// the 6 s limit is reached at ~2 s of real time and the 5 s child is killed; with it the child completes.
test('R18 F1: an injected 4 s tick gap extends a 6 s limit; a 5 s child completes and PAUSE-DISCOUNTED is logged', async () => {
  const r = await nested(`['-e', 'setTimeout(() => console.log("done"), 5000)'], { timeoutMs: 6000, _injectGapForTest: { atMs: 1000, gapMs: 4000 } }`);
  assert.match(r.out, /^OK 0 "done"$/m, `${r.out}\n${r.err}`);
  assert.match(r.err, /^PAUSE-DISCOUNTED: pa gap_ms=(\d+) wall=\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z running_limit_ms=6000 deadline_ms=\d+$/m, r.err);
  assert.ok(Number(/gap_ms=(\d+)/.exec(r.err)[1]) >= 4000);
});

test('R18 F1: a real hang with no tick gap is still killed at the limit (TIMEOUT, 0 pauses discounted)', async () => {
  const r = await nested(`['-e', 'setTimeout(() => {}, 60000)'], { timeoutMs: 5000 }`);
  assert.match(r.out, /^THREW TIMEOUT: pa child killed after 5000 ms \(signal SIGKILL\); running time, 0 pause\(s\) discounted \(0 ms\); output so far:$/m, `${r.out}\n${r.err}`);
  assert.ok(r.elapsed >= 4900 && r.running < 30_000, `elapsed ${r.elapsed} ms, running ${r.running} ms`);
  assert.doesNotMatch(r.err, /PAUSE-DISCOUNTED/);
});

test('R18 F1: a hang across an injected gap is killed at the limit of RUNNING time (extended once, then TIMEOUT)', async () => {
  const r = await nested(`['-e', 'setTimeout(() => {}, 60000)'], { timeoutMs: 5000, _injectGapForTest: { atMs: 1000, gapMs: 3000 } }`);
  assert.match(r.out, /^THREW TIMEOUT: pa child killed after 5000 ms \(signal SIGKILL\); running time, 1 pause\(s\) discounted \((\d+) ms\)/m, `${r.out}\n${r.err}`);
  // the injected 3 s is virtual: real time to the kill is ~5 s + the gap's tick (>= 1 s), never the plain 5 s - 3 s
  assert.ok(r.elapsed >= 4900 && r.running < 30_000, `elapsed ${r.elapsed} ms, running ${r.running} ms`);
  assert.match(r.err, /^PAUSE-DISCOUNTED: pa gap_ms=\d+ /m);
});
