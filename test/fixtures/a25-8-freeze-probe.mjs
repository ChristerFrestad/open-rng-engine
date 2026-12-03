// R17-B (CoS ruling R17; CONTROL-RESULT-17 F-R17-1) real-freeze fixture: the REAL pauseTick + the REAL witness thread and a
// supervisor-like setTimeout tick chain (TICK_MS); the test freezes this WHOLE process (SIGSTOP/SIGCONT, every thread
// stops, the monotonic clock jumps). Each tick gap > THR_MS is classified through pauseTick. SIGUSR2 prints the rows.
import { pauseTick } from '../../verification/harness/a25-8-supervisor.mjs';
import { startWitness } from '../../verification/ops/a25-8-witness.mjs';
const W = startWitness(); const lines = [];
const live = new Map([['p0', { lastMono: process.hrtime.bigint() }]]);
const ctx = { session: 1, seams: { pauseWitness: W.witness }, live, pause: { cum_ms: 0, run_start_wall_ms: Date.now() }, emit: (o) => { lines.push(o); return { ...o, seq: lines.length }; } };
const TICK = Number(process.env.TICK_MS ?? 1000), THR = BigInt(Number(process.env.THR_MS ?? 2500)) * 1000000n;
let last = process.hrtime.bigint(), lastW = Date.now(); const rows = [];
const tick = () => {
  const m = process.hrtime.bigint(), w = Date.now(); const dm = m - last, dw = w - lastW; last = m; lastW = w;
  if (dm > THR) { const l = live.get('p0'); const before = l.lastMono; const r = pauseTick(ctx, dm, dw, m, w, true); rows.push({ t_mono_ns: String(m), gap_ms: Number(dm / 1000000n), kind: r.kind, witness: lines.at(-1).witness ?? null, witness_gap_ms: lines.at(-1).witness_gap_ms, extended: l.lastMono !== before }); last = process.hrtime.bigint(); lastW = Date.now(); } // the classification wait is not part of the next gap
  else live.get('p0').lastMono = m;
  setTimeout(tick, TICK);
};
setTimeout(tick, TICK);
process.on('SIGUSR2', () => { process.stdout.write(`${JSON.stringify({ alive: W.alive(), rows })}\n`); process.exit(0); });
setInterval(() => {}, 1 << 30);
process.stdout.write('ready\n');
