#!/usr/bin/env node
// A25-8 L2 watchdog (CTO's 30-min routine; e5.4 4f0410ad l.35: outside evidence code). L1 liveness is the in-box supervisor.
// One read per wake: a stat plus the last TAIL bytes of the EVENTS file. It does NOT verify MACs, never reads the
// HMAC key, never writes anything, and never acts on the run. It is a status alarm only; evidence is verifyEvents().
// Output: nothing and exit 0 when healthy. Otherwise one line on stdout and exit 1 (alarm) or 2 (cannot read).
// Usage: node verification/ops/a25-8-l2-watch.mjs <EVENTS path> [--stale-s 600]
import { openSync, readSync, fstatSync, closeSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

export const TAIL = 65536;
export const STALE_S_DEFAULT = 600; // 2 x W (W = 300 s, e5.4); an hb or any line older than this on the wall clock alarms.
const STOP_KINDS = new Set(['finding', 'hold', 'hold-for-review', 'refused', 'sup-exit', 'operator-stop']);

// Pure: tail text (may start mid-line), wall now (ms), file mtime (ms). Returns null when healthy, else one line.
export function l2Check(tail, nowMs, mtimeMs, { staleS = STALE_S_DEFAULT } = {}) {
  const lines = tail.split('\n');
  lines.pop(); // after a final '\n' this is '', otherwise a torn or in-flight line: ignore it, the next wake sees it
  if (tail.length >= TAIL) lines.shift(); // first line may be cut by the tail window
  const evs = [];
  for (const l of lines) {
    const i = l.lastIndexOf('\t');
    try { evs.push(JSON.parse(i < 0 ? l : l.slice(0, i))); } catch { return 'L2 ALARM unparsable EVENTS line in tail'; }
  }
  if (evs.length === 0) return 'L2 ALARM no complete EVENTS line in tail';
  const last = evs[evs.length - 1];
  if (STOP_KINDS.has(last.kind)) return `L2 STOPPED last line seq ${last.seq} kind ${last.kind}${last.cause ? ` cause ${last.cause}` : ''}`;
  const ageS = Math.round((nowMs - mtimeMs) / 1000);
  if (ageS <= staleS) return null; // healthy: silent
  let lastHb = -1, gapAfterHb = null;
  for (const e of evs) { if (e.kind === 'hb') { lastHb = e.seq; gapAfterHb = null; } else if (e.kind === 'clock-gap') gapAfterHb = e; }
  if (gapAfterHb) return `L2 box pause: EVENTS wall-stale ${ageS} s, covered by clock-gap seq ${gapAfterHb.seq} after hb seq ${lastHb}`;
  return `L2 ALARM EVENTS wall-stale ${ageS} s (> ${staleS} s), last seq ${last.seq} kind ${last.kind}, last hb seq ${lastHb}`;
}

function main(argv) {
  const path = argv[2];
  const k = argv.indexOf('--stale-s');
  const staleS = k > 0 ? Number(argv[k + 1]) : STALE_S_DEFAULT;
  if (!path || !(staleS > 0)) { process.stdout.write('L2 CANNOT usage: <EVENTS path> [--stale-s N]\n'); return 2; }
  let fd;
  try {
    fd = openSync(path, 'r');
    const st = fstatSync(fd);
    const n = Math.min(TAIL, st.size);
    const buf = Buffer.alloc(n);
    readSync(fd, buf, 0, n, st.size - n);
    const msg = l2Check(buf.toString('utf8'), Date.now(), st.mtimeMs, { staleS });
    if (msg === null) return 0;
    process.stdout.write(`${msg}\n`);
    return 1;
  } catch (e) {
    process.stdout.write(`L2 CANNOT read EVENTS: ${e && e.code || 'error'}\n`);
    return 2;
  } finally { if (fd !== undefined) closeSync(fd); }
}
if (process.argv[1] === fileURLToPath(import.meta.url)) process.exitCode = main(process.argv);
