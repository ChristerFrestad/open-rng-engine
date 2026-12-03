// E-R18-3 (4) / R17-B: the witness thread body (see a25-8-witness.mjs). 1 s ticks; a tick-to-tick gap > gap_ms is stored
// in the shared ring as [last_ns, now_ns] BEFORE the tick time is published and the counter notified, so a reader that saw
// the tick also sees the gap. Reads only workerData; writes only the shared buffer.
import { workerData } from 'node:worker_threads';
import { layout } from './a25-8-witness.mjs';
const { sab, tick_ms, gap_ms, ring } = workerData;
const { R, T, I } = layout(sab, ring);
let last = process.hrtime.bigint(); Atomics.store(T, 0, last);
const tick = () => {
  const now = process.hrtime.bigint(); const g = now - last;
  if (g > BigInt(gap_ms) * 1000000n) { const k = Atomics.load(I, 0) % ring; Atomics.store(R, 2 * k, last); Atomics.store(R, 2 * k + 1, now); Atomics.add(I, 0, 1); }
  last = now; Atomics.store(T, 0, now); Atomics.store(I, 1, 1); Atomics.add(I, 2, 1); Atomics.notify(I, 2);
};
setInterval(tick, tick_ms);
