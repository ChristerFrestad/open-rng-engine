// HoQ A17 M-A17-1 / A18 N-A18-1: run a node child under a hard limit and fail loudly. A child killed by the
// limit fails with an explicit TIMEOUT message; a child that did not run (spawn error, or the
// entropy-backstop's fail-closed throw from the hooked spawnSync) or was killed by a signal fails with
// CHILD-FAILED. Never an empty-output assertion. Not a test file (no .test suffix).
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { Worker } from 'node:worker_threads';

// R18 F1 (CoS 20:15 CET; DIAG-R17 host VM pause): limits of PAUSE_AWARE_MIN_MS or more are RUNNING time. A worker
// thread (test/pause-aware-watch.mjs) ticks every 1 s while this thread is blocked in spawnSync; a tick gap > 2 s
// extends the deadline by the gap (PAUSE-DISCOUNTED on stderr) and the child is SIGKILLed when running time reaches
// the limit (a real hang still fails). spawnSync keeps a hard ceiling of the limit + PAUSE_CEIL_MS (the F2 single-pause
// cap) in case the worker cannot act. Shorter limits (only the unit tests' 300 ms sleepers, which must stay the
// parent's own ETIMEDOUT for the backstop's pre-proof exemption, L-R10-2/L-R11-1) keep the plain spawnSync limit.
export const PAUSE_AWARE_MIN_MS = 5000, PAUSE_TICK_MS = 1000, PAUSE_GAP_MS = 2000, PAUSE_CEIL_MS = 3_600_000;
const WATCH = new URL('./pause-aware-watch.mjs', import.meta.url);
// R18-H1 (gate HOLD 32479fa, check:ph0 N-A19-1 plain-node step): the watchdog Worker gets execArgv [] so it never inherits
// the parent's flags (a parent started with --input-type=module -e made the Worker fail: ERR_INPUT_TYPE_NOT_ALLOWED). Under
// the npm test preload the backstop's Worker hook still adds its --import to the empty list.

// HoQ A20 M-A20-1: env is passed to the child only when the caller gives one; by default the child inherits
// process.env unchanged (no opt-out is ever added here).
// _injectGapForTest: { atMs, gapMs } adds a monotonic jump inside the watchdog (F1 tests only).
export function runChecked(label, args, { timeoutMs, cwd, env, _injectGapForTest = null }) {
  let r;
  const aware = timeoutMs >= PAUSE_AWARE_MIN_MS;
  let w = null; const F = aware ? new Int32Array(new SharedArrayBuffer(5 * 4)) : null;
  try {
    if (aware) {
      w = new Worker(WATCH, { execArgv: [], workerData: { ppid: process.pid, limitMs: timeoutMs, tickMs: PAUSE_TICK_MS, gapMs: PAUSE_GAP_MS, sab: F.buffer, label, inject: _injectGapForTest } });
      w.unref();
      if (Atomics.wait(F, 1, 0, 30_000) === 'timed-out' && Atomics.load(F, 1) !== 1) assert.fail(`CHILD-FAILED: ${label} pause-aware watchdog did not start`);
    }
    r = spawnSync(process.execPath, args, { encoding: 'utf8', timeout: aware ? timeoutMs + PAUSE_CEIL_MS : timeoutMs, killSignal: 'SIGKILL', cwd, ...(env === undefined ? {} : { env }) });
  } catch (e) {
    if (e instanceof assert.AssertionError) throw e;
    // N-A18-1: under the entropy-backstop preload (npm test) a child that never ran throws from the hooked
    // spawnSync instead of returning r.error; report it the same way, never as empty output.
    assert.fail(`CHILD-FAILED: ${label} child did not run (${e?.code ?? e?.message ?? String(e)})`);
  }
  finally { if (F) Atomics.store(F, 0, 1); w?.terminate(); }
  if (F && Atomics.load(F, 2) === 1 && r.signal === 'SIGKILL') {
    assert.fail(`TIMEOUT: ${label} child killed after ${timeoutMs} ms (signal SIGKILL); running time, ${Atomics.load(F, 3)} pause(s) discounted (${Atomics.load(F, 4)} ms); output so far:\n${r.stdout ?? ''}\n${r.stderr ?? ''}`);
  }
  if (r.error && r.error.code === 'ETIMEDOUT') {
    assert.fail(`TIMEOUT: ${label} child killed after ${timeoutMs} ms (signal ${r.signal}); output so far:\n${r.stdout ?? ''}\n${r.stderr ?? ''}`);
  }
  if (r.error) {
    assert.fail(`CHILD-FAILED: ${label} child did not run (${r.error.code ?? r.error.message})`);
  }
  if (r.signal !== null) {
    assert.fail(`CHILD-FAILED: ${label} child killed by signal ${r.signal}; output so far:\n${r.stdout}\n${r.stderr}`);
  }
  return r;
}
