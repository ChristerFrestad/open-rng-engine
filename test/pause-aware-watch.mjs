// R18 F1 (CoS 20:15 CET; DIAG-R17 host VM pause): the worker-thread watchdog behind runChecked (test/run-checked-lib.mjs).
// The main thread is blocked in spawnSync; this worker finds the child (ppid scan of /proc), ticks every 1 s and keeps
// the child's limit in RUNNING time: any tick-to-tick gap > 2 s (the whole guest was frozen, CLOCK_MONOTONIC jumped)
// extends the deadline by the gap and is logged as PAUSE-DISCOUNTED. When running time reaches the limit the child is
// SIGKILLed (a real hang still fails at the limit). Not a test file (no .test suffix).
import { workerData } from 'node:worker_threads';
import { readdirSync, readFileSync, writeSync } from 'node:fs';

const { ppid, limitMs, tickMs, gapMs, sab, label, inject } = workerData;
const F = new Int32Array(sab); // [0] main state (0 running, 1 done), [1] ready, [2] timedOut, [3] pauses, [4] discounted ms
let off = 0, injected = false;
const t0 = Number(process.hrtime.bigint() / 1000000n);
const clock = () => Number(process.hrtime.bigint() / 1000000n) - t0 + off;
const childPid = () => {
  for (const d of readdirSync('/proc')) {
    if (!/^\d+$/.test(d)) continue;
    let st; try { st = readFileSync(`/proc/${d}/stat`, 'utf8'); } catch { continue; }
    const f = st.slice(st.lastIndexOf(')') + 2).split(' ');
    if (Number(f[1]) === ppid && f[0] !== 'Z') return Number(d);
  }
  return null;
};
let deadline = limitMs, last = clock(), pid = null;
Atomics.store(F, 1, 1); Atomics.notify(F, 1);
const tick = () => {
  if (Atomics.load(F, 0) === 1) return;
  if (inject && !injected && clock() >= inject.atMs) { injected = true; off += inject.gapMs; } // test seam: a monotonic jump
  const now = clock(); const gap = now - last; last = now;
  if (gap > gapMs) {
    deadline += gap; Atomics.add(F, 3, 1); Atomics.add(F, 4, gap);
    writeSync(2, `PAUSE-DISCOUNTED: ${label} gap_ms=${gap} wall=${new Date().toISOString()} running_limit_ms=${limitMs} deadline_ms=${deadline}\n`);
  }
  if (pid === null) pid = childPid();
  if (now >= deadline && pid !== null) {
    Atomics.store(F, 2, 1);
    try { process.kill(pid, 'SIGKILL'); } catch { /* already gone */ }
    return;
  }
  setTimeout(tick, Math.max(1, Math.min(tickMs, deadline - now)));
};
setTimeout(tick, Math.min(tickMs, limitMs));
