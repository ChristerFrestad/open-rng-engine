// E-R18-3 (4): the witness thread body (see a25-8-witness.mjs). 1 s ticks; a tick-to-tick gap > gap_ms is stored in the
// shared ring as [last_ns, now_ns]. Reads only workerData; writes only the shared buffer.
import { workerData } from 'node:worker_threads';
const { sab, tick_ms, gap_ms, ring } = workerData;
const R = new BigInt64Array(sab, 0, ring * 2); const I = new Int32Array(sab, ring * 16, 2);
let last = process.hrtime.bigint();
setInterval(() => {
  const now = process.hrtime.bigint(); const g = now - last;
  if (g > BigInt(gap_ms) * 1000000n) { const k = Atomics.load(I, 0) % ring; Atomics.store(R, 2 * k, last); Atomics.store(R, 2 * k + 1, now); Atomics.add(I, 0, 1); }
  last = now; Atomics.store(I, 1, 1);
}, tick_ms);
