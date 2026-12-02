// E-R18-3 (4) (CoS 23:15 CET; CONTROL-RESULT-16 O-R16-1): the supervisor's VM-pause witness. A 1 s heartbeat in its OWN
// thread (worker_threads), so a stall of the supervisor's main thread (a slow synchronous fdatasync, an event-loop stall)
// does not stop it, while a host VM pause freezes it too. Each tick-to-tick gap > GAP_MS is recorded as a monotonic
// interval [start_ns, end_ns] in a shared ring (the thread is a25-8-witness-thread.mjs; no file written, no env).
// Started by the run CLI (a25-8-run.mjs) and handed to prodSeams as the pauseWitness seam.
// witness(start_ns, end_ns) returns the witnessed gap milliseconds that
// overlap that interval (0 when none). The supervisor discounts a tick gap only when the witness covers >= half of it
// (PAUSE_RULE.witness_frac); otherwise it is a STALL (not discounted). Same clock as monoNs (process.hrtime.bigint).
import { Worker } from 'node:worker_threads';

export const WITNESS_RULE = Object.freeze({ tick_ms: 1000, gap_ms: 2500, ring: 256 });
const THREAD = new URL('./a25-8-witness-thread.mjs', import.meta.url);

export function overlapMs(intervals, a, b) {
  let ns = 0n;
  for (const [s, e] of intervals) { const lo = s > a ? s : a, hi = e < b ? e : b; if (hi > lo) ns += hi - lo; }
  return Number(ns / 1000000n);
}

// Returns { witness(start_ns, end_ns) -> ms, intervals() -> [[s, e]], alive() (the thread has ticked), stop() }.
export function startWitness({ tick_ms = WITNESS_RULE.tick_ms, gap_ms = WITNESS_RULE.gap_ms, ring = WITNESS_RULE.ring } = {}) {
  const sab = new SharedArrayBuffer(ring * 16 + 8);
  const R = new BigInt64Array(sab, 0, ring * 2); const I = new Int32Array(sab, ring * 16, 2);
  const w = new Worker(THREAD, { execArgv: [], workerData: { sab, tick_ms, gap_ms, ring } });
  w.unref();
  const intervals = () => { const n = Atomics.load(I, 0); const out = []; for (let j = Math.max(0, n - ring); j < n; j++) { const k = j % ring; out.push([Atomics.load(R, 2 * k), Atomics.load(R, 2 * k + 1)]); } return out; };
  return { witness: (a, b) => overlapMs(intervals(), BigInt(a), BigInt(b)), intervals, alive: () => Atomics.load(I, 1) === 1, stop: () => w.terminate() };
}
