// A25-8 I3 production seams (A25-8-TK-SPLIT-INTERFACES-draft 1db8038e). The ONLY module that reads boot_id, btime,
// the clocks, RSS and heap. The supervisor receives these as a parameter; tests pass their own object (T-PM: this
// module reads only /proc/sys/kernel/random/boot_id, /proc/stat, /proc/self/status and the cgroup memory.events; no env, argv or global).
// spawnPart and oomKillDelta are bound by the supervisor's caller (launcher realSpawnPart; cgroup memory.events).
import { readFileSync, fsyncSync, fdatasyncSync } from 'node:fs';
import { getHeapStatistics } from 'node:v8';

export function readBootId() { return readFileSync('/proc/sys/kernel/random/boot_id', 'utf8').trim(); }
export function readBtime() {
  const m = /^btime (\d+)$/m.exec(readFileSync('/proc/stat', 'utf8'));
  if (!m) throw new Error('seams: no btime in /proc/stat');
  return Number(m[1]);
}
export function monoNs() { return process.hrtime.bigint(); }
export function wallMs() { return Date.now(); } // logging and the frozen night/24 h rules only; never a timeout (e5.4 cand. P1)
export function fsync(fd) { fdatasyncSync(fd); }
export function fsyncFull(fd) { fsyncSync(fd); }
export function rss() {
  const s = readFileSync('/proc/self/status', 'utf8');
  const kb = (k) => { const m = new RegExp(`^${k}:\\s+(\\d+) kB$`, 'm').exec(s); if (!m) throw new Error(`seams: no ${k}`); return Number(m[1]); };
  return { vmrss_kb: kb('VmRSS'), vmhwm_kb: kb('VmHWM') };
}
export function heap() { const h = getHeapStatistics(); return { used_heap_size: h.used_heap_size, heap_size_limit: h.heap_size_limit }; }
// oom_kill counter of the run's cgroup (memory.events). CoS ruling 20:53: unknown never counts as zero. A missing or
// unreadable file, or a counter that cannot be parsed, gives null, which stopDecision treats as a HOLD
// (oom-kill-increase: not an integer 0). The baseline is read at bind time; delta = now - baseline.
export function oomKillCounter(path = '/sys/fs/cgroup/memory.events') {
  const read = () => { try { const m = /^oom_kill (\d+)$/m.exec(readFileSync(path, 'utf8')); return m ? Number(m[1]) : null; } catch { return null; } };
  const base = read();
  return () => { const now = read(); return base === null || now === null ? null : now - base; };
}
export function prodSeams({ spawnPart, oomKillDelta }) {
  return Object.freeze({ readBootId, readBtime, monoNs, wallMs, fsync, spawnPart, oomKillDelta, rss, heap });
}
