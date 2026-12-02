// A25-8 I3 production seams (A25-8-TK-SPLIT-INTERFACES-draft 1db8038e). The ONLY module that reads boot_id, btime,
// the clocks, RSS and heap. The supervisor receives these as a parameter; tests pass their own object (T-PM: this
// module reads only /proc/sys/kernel/random/boot_id, /proc/stat, /proc/self/status, /proc/self/cgroup and the run's cgroup memory.events; no env, argv or global).
// E-R18-3 (4): pauseWitness is passed in by the caller (verification/ops/a25-8-witness.mjs).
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
// M-A (CoS 21:55): the path is the process's own cgroup-v2 node from /proc/self/cgroup ("0::<path>"), not the
// root's /sys/fs/cgroup/memory.events. No unique "0::" line (cgroup v1 or hybrid), a relative or ".." path, or an
// unreadable /proc/self/cgroup gives null (fail closed).
export function cgroupMemoryEventsPath(cgroupText) {
  if (typeof cgroupText !== 'string') return null;
  const v2 = cgroupText.split('\n').filter((l) => l.startsWith('0::'));
  if (v2.length !== 1) return null;
  const p = v2[0].slice(3).trim();
  if (!p.startsWith('/') || p.split('/').includes('..') || /[\0\s]/.test(p)) return null;
  return p === '/' ? '/sys/fs/cgroup/memory.events' : `/sys/fs/cgroup${p}/memory.events`;
}
export function ownMemoryEventsPath(read = (f) => readFileSync(f, 'utf8')) {
  try { return cgroupMemoryEventsPath(read('/proc/self/cgroup')); } catch { return null; }
}
export function oomKillCounter(path = ownMemoryEventsPath()) {
  const read = () => { if (path === null) return null; try { const m = /^oom_kill (\d+)$/m.exec(readFileSync(path, 'utf8')); return m ? Number(m[1]) : null; } catch { return null; } };
  const base = read();
  return () => { const now = read(); return base === null || now === null ? null : now - base; };
}
// M-B: the absolute count of the own cgroup (null if unknown), recorded on every session and hb line.
export function oomKillCount(path = ownMemoryEventsPath()) {
  if (path === null) return null;
  try { const m = /^oom_kill (\d+)$/m.exec(readFileSync(path, 'utf8')); return m ? Number(m[1]) : null; } catch { return null; }
}
// E-R18-3 (4): pauseWitness (start_ns, end_ns) -> witnessed ms, bound by the caller (ops/a25-8-witness.mjs, an own-thread
// 1 s heartbeat started by the run CLI). Omitted = the supervisor treats every tick gap as a stall (fail-closed).
export function prodSeams({ spawnPart, oomKillDelta, oomKillCount: count = () => oomKillCount(), pauseWitness }) {
  return Object.freeze({ readBootId, readBtime, monoNs, wallMs, fsync, spawnPart, oomKillDelta, oomKillCount: count, rss, heap, ...(pauseWitness ? { pauseWitness } : {}) });
}
