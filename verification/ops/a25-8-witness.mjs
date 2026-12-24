// E-R18-3 (4) (CoS 23:15 CET; CONTROL-RESULT-16 O-R16-1): the supervisor's VM-pause witness. A 1 s heartbeat in its OWN
// thread (worker_threads), so a stall of the supervisor's main thread (a slow synchronous fdatasync, an event-loop stall)
// does not stop it, while a host VM pause freezes it too. Each tick-to-tick gap > GAP_MS is recorded as a monotonic
// interval [start_ns, end_ns] in a shared ring (the thread is a25-8-witness-thread.mjs; no file written, no env).
// Started once per process (processWitness(), by the run CLI a25-8-run.mjs) and handed to prodSeams as pauseWitness.
// witness(start_ns, end_ns) returns the witnessed gap milliseconds that overlap that interval. The supervisor discounts a
// tick gap only when the witness covers >= half of it (PAUSE_RULE.witness_frac); otherwise it is a STALL (not discounted).
// Same clock as monoNs (process.hrtime.bigint).
// R17-B (CoS ruling R17, 2026-12-03 00:45 CET; CONTROL-RESULT-17 F-R17-1): on resume both threads' timers fire at once,
// so the supervisor could ask before the witness has seen its own gap. witness(a, b) therefore first waits (bounded,
// Atomics.wait on the tick counter, at most WITNESS_RULE.wait_ms) until the witness has ticked at or after b, the gap end.
// If it has not ticked by then it returns null (no tick: the witness is dead or starved), which the supervisor writes as
// a stall (witness 'no-tick'), not discounted. O-R17-4: the ring read is a retry-on-change snapshot (no torn pair), and
// ageMs() is the liveness the worker heartbeat checks (dead witness = ALERT).
import { Worker } from 'node:worker_threads';
import { openSync, readSync, closeSync, constants as fsConstants } from 'node:fs';

export const WITNESS_RULE = Object.freeze({ tick_ms: 1000, gap_ms: 2500, ring: 256, wait_ms: 2500, dead_ms: 10000 });
const THREAD = new URL('./a25-8-witness-thread.mjs', import.meta.url);

// R18-A finding 3 (CoS 02:55 CET): the /dev/kmsg sequence number of the last 'virtual machine fork' line (read-only,
// O_RDONLY|O_NONBLOCK; null when unreadable). An indicator only.
export const VM_FORK_LINE = /virtual machine fork/i;
export function lastForkSeq(text) { let s = null; for (const l of String(text).split('\n')) { if (!VM_FORK_LINE.test(l)) continue; const m = /^\d+,(\d+),/.exec(l); if (m) s = Number(m[1]); } return s; }
export function kmsgForkSeq({ path = '/dev/kmsg', io = { openSync, readSync, closeSync } } = {}) {
  try {
    const fd = io.openSync(path, fsConstants.O_RDONLY | fsConstants.O_NONBLOCK); const b = Buffer.alloc(8192); const out = [];
    try { for (;;) { let n; try { n = io.readSync(fd, b, 0, b.length, null); } catch (e) { if (e.code === 'EAGAIN') break; if (e.code === 'EPIPE') continue; throw e; } if (!n) break; out.push(b.toString('utf8', 0, n)); } }
    finally { io.closeSync(fd); }
    return lastForkSeq(out.join('\n'));
  } catch { return null; }
}
export function clipIntervals(intervals, a, b) {
  const out = []; for (const [s, e] of intervals) { const lo = s > a ? s : a, hi = e < b ? e : b; if (hi > lo) out.push([lo, hi]); }
  return out.sort((x, y) => (x[0] < y[0] ? -1 : x[0] > y[0] ? 1 : 0));
}
export function overlapMs(intervals, a, b) {
  let ns = 0n;
  for (const [s, e] of intervals) { const lo = s > a ? s : a, hi = e < b ? e : b; if (hi > lo) ns += hi - lo; }
  return Number(ns / 1000000n);
}

// Shared layout: R = ring of [start, end] (BigInt64 x 2 ring), T = [last tick ns] (BigInt64), I = [count, alive, tick seq, 0] (Int32).
export function layout(sab, ring) {
  return { R: new BigInt64Array(sab, 0, ring * 2), T: new BigInt64Array(sab, ring * 16, 1), I: new Int32Array(sab, ring * 16 + 8, 4) };
}
export const sabBytes = (ring) => ring * 16 + 8 + 16;

// Returns { witness(a, b) -> ms | null, intervals(), alive(), lastTickNs(), ageMs(), stop() }.
export function startWitness({ tick_ms = WITNESS_RULE.tick_ms, gap_ms = WITNESS_RULE.gap_ms, ring = WITNESS_RULE.ring, wait_ms = WITNESS_RULE.wait_ms, now = () => process.hrtime.bigint() } = {}) {
  const sab = new SharedArrayBuffer(sabBytes(ring)); const { R, T, I } = layout(sab, ring);
  const w = new Worker(THREAD, { execArgv: [], workerData: { sab, tick_ms, gap_ms, ring } });
  w.unref();
  const intervals = () => {
    for (let tries = 0; ; tries++) { // O-R17-4: a snapshot taken while no new gap was written (retry once the count moved)
      const n1 = Atomics.load(I, 0); const out = [];
      for (let j = Math.max(0, n1 - ring); j < n1; j++) { const k = j % ring; out.push([Atomics.load(R, 2 * k), Atomics.load(R, 2 * k + 1)]); }
      if (Atomics.load(I, 0) === n1 || tries >= 3) return out;
    }
  };
  const lastTickNs = () => Atomics.load(T, 0);
  const waitTick = (b) => { // R17-B: bounded wait until the witness ticked at or after b. The bound counts 50 ms wait SLICES,
    // not monotonic time: a further freeze during the wait advances the clock but not the slice count (R21 freeze-probe DIAG).
    for (let slices = Math.ceil(wait_ms / 50); lastTickNs() < b; slices--) {
      if (slices <= 0) return false;
      Atomics.wait(I, 2, Atomics.load(I, 2), 50);
    }
    return true;
  };
  const witness = (a, b) => { const A = BigInt(a), B = BigInt(b); if (!waitTick(B)) return null; return overlapMs(intervals(), A, B); };
  // R17-C (CoS ruling R17-C, 01:05 CET): the witness's own gap intervals clipped to [a, b] (call after witness(a, b));
  // the pause line records them and the T-K pair wall subtracts them (not the supervisor tick interval).
  witness.within = (a, b) => clipIntervals(intervals(), BigInt(a), BigInt(b));
  witness.forkSeq = () => kmsgForkSeq(); // R18-A finding 3: the supervisor's band check reads it (indicator, read-only)
  return { witness, intervals, alive: () => Atomics.load(I, 1) === 1, lastTickNs, ageMs: () => Number((now() - lastTickNs()) / 1000000n), stop: () => w.terminate() };
}

// One witness per process (the run CLI starts it before the first session; the worker heartbeat checks its age).
let WIT = null;
export const processWitness = () => (WIT ??= startWitness());
export const peekWitness = () => WIT;
