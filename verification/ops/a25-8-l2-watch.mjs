#!/usr/bin/env node
// A25-8 L2 watchdog (CTO's 30-min routine; e5.4 4f0410ad l.35: outside evidence code). L1 liveness is the in-box supervisor.
// One read per wake: a stat plus the last TAIL bytes of the EVENTS file. It does NOT verify MACs, never reads the
// HMAC key, never writes anything, and never acts on the run. It is a status alarm only; evidence is verifyEvents().
// Output: nothing and exit 0 when healthy. Otherwise one line on stdout and exit 1 (alarm) or 2 (cannot read).
// Usage: node verification/ops/a25-8-l2-watch.mjs <EVENTS path | run dir> [--stale-s 600]
// O-8 (round 2): given a directory (the run tree, e.g. <runDir>/run), it watches the newest per-session file
// EVENTS.s<n> (largest n, numeric). A directory with no EVENTS.s<n> is CANNOT (exit 2).
import { openSync, readSync, fstatSync, closeSync, statSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

export const TAIL = 65536;
export const STALE_S_DEFAULT = 600; // 2 x W (W = 300 s, e5.4); an hb or any line older than this on the wall clock alarms.
export const STALE_S_MAX = 600; // L2-6: --stale-s may tighten, never loosen, the 2 x W bound
export const PAUSE_CAP_S = 3600; // L2-1: a box pause older than staleS + this reads as ALARM regardless
export const SKEW_S = 5; // L2-7: mtime more than this in the future is an ALARM, not healthy
const STOP_KINDS = new Set(['finding', 'hold', 'hold-for-review', 'refused', 'sup-exit', 'operator-stop']);
// L2-2: only these pairs lift a stop seen earlier in the tail. consumed/lapsed are operator-stop bookkeeping
// (e5.1 (b)/(c)), not terminal. L2 cannot verify a lift's ruling sha (no key, no MAC check): status only.
const LIFTS = new Map([['hold', 'hold-continue'], ['hold-for-review', 'hold-for-review-lift']]);
// L2-3: anything taken from the tail is reduced to printable ASCII and capped, so output stays one line.
const safe = (v) => String(v).replace(/[^\x20-\x7e]/g, '?').slice(0, 64);

// Pure: tail text (may start mid-line), wall now (ms), file mtime (ms), truncated = file size > TAIL (L2-4).
// Returns null when healthy, else one line.
export function l2Check(tail, nowMs, mtimeMs, { staleS = STALE_S_DEFAULT, truncated = false } = {}) {
  const lines = tail.split('\n');
  lines.pop(); // after a final '\n' this is '', otherwise a torn or in-flight line: ignore it, the next wake sees it
  if (truncated) lines.shift(); // first line may be cut by the tail window
  const evs = [];
  for (const l of lines) {
    const i = l.lastIndexOf('\t');
    let o;
    try { o = JSON.parse(i < 0 ? l : l.slice(0, i)); } catch { return 'L2 ALARM unparsable EVENTS line in tail'; }
    if (o === null || typeof o !== 'object' || Array.isArray(o)) return 'L2 ALARM non-object EVENTS line in tail'; // L2-5
    evs.push(o);
  }
  if (evs.length === 0) return 'L2 ALARM no complete EVENTS line in tail';
  // L2-2/L2-8: every stop in the tail stays open until a later lift of its own kind removes it (latest first);
  // a lift never removes a stop of another kind, so nested stops cannot mask an outer one.
  const open = [];
  for (const e of evs) {
    if (STOP_KINDS.has(e.kind)) { open.push(e); continue; }
    for (let q = open.length - 1; q >= 0; q -= 1) if (LIFTS.get(open[q].kind) === e.kind) { open.splice(q, 1); break; }
  }
  const stop = open.length ? open[open.length - 1] : null;
  if (stop) return `L2 STOPPED seq ${safe(stop.seq)} kind ${safe(stop.kind)}${stop.cause ? ` cause ${safe(stop.cause)}` : ''}`;
  const last = evs[evs.length - 1];
  const ageS = Math.round((nowMs - mtimeMs) / 1000);
  if (ageS < -SKEW_S) return `L2 ALARM EVENTS mtime ${-ageS} s in the future (clock skew)`;
  if (ageS <= staleS) return null; // healthy: silent
  let lastHb = -1;
  for (const e of evs) if (e.kind === 'hb') lastHb = e.seq;
  // L2-1: a pause only when the tail ends in clock-gap line(s); any other later event means the run went on.
  let j = evs.length - 1;
  while (j >= 0 && evs[j].kind === 'clock-gap') j -= 1;
  const gap = j < evs.length - 1 ? evs[evs.length - 1] : null;
  if (gap && ageS <= staleS + PAUSE_CAP_S) return `L2 box pause: EVENTS wall-stale ${ageS} s, last line clock-gap seq ${safe(gap.seq)}, last hb seq ${safe(lastHb)}`;
  return `L2 ALARM EVENTS wall-stale ${ageS} s (> ${staleS} s), last seq ${safe(last.seq)} kind ${safe(last.kind)}, last hb seq ${safe(lastHb)}`;
}

// L2-9: argv check, exported for unit tests. Returns { path, staleS } or null (usage error, exit 2).
export function parseArgs(argv) {
  const path = argv[2];
  const k = argv.indexOf('--stale-s');
  const staleS = k > 0 ? Number(argv[k + 1]) : STALE_S_DEFAULT;
  if (!path || path.startsWith('--') || !(staleS > 0) || staleS > STALE_S_MAX) return null;
  return { path, staleS };
}

// O-8: a file path is used as is; a directory resolves to its EVENTS.s<n> with the largest n (numeric, not lexical).
export function resolveEvents(path) {
  if (!statSync(path).isDirectory()) return path;
  const n = readdirSync(path).map((f) => /^EVENTS\.s(\d+)$/.exec(f)).filter(Boolean).map((m) => Number(m[1]));
  if (!n.length) { const e = new Error('no EVENTS.s<n>'); e.code = 'NO_EVENTS'; throw e; }
  return join(path, `EVENTS.s${Math.max(...n)}`);
}
function main(argv) {
  const a = parseArgs(argv);
  if (!a) { process.stdout.write('L2 CANNOT usage: <EVENTS path | run dir> [--stale-s N], 0 < N <= 600\n'); return 2; }
  const { path, staleS } = a;
  let fd;
  try {
    fd = openSync(resolveEvents(path), 'r');
    const st = fstatSync(fd);
    const n = Math.min(TAIL, st.size);
    const buf = Buffer.alloc(n);
    readSync(fd, buf, 0, n, st.size - n);
    const msg = l2Check(buf.toString('utf8'), Date.now(), st.mtimeMs, { staleS, truncated: st.size > TAIL });
    if (msg === null) return 0;
    process.stdout.write(`${msg}\n`);
    return 1;
  } catch (e) {
    process.stdout.write(`L2 CANNOT read EVENTS: ${e && e.code || 'error'}\n`);
    return 2;
  } finally { if (fd !== undefined) closeSync(fd); }
}
if (process.argv[1] === fileURLToPath(import.meta.url)) process.exitCode = main(process.argv);
