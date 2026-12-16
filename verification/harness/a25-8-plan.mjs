// A25-8 plan validation, the memory gate and the argv check (e5 J2 memory guard E4-C2/E4-C3, T-ARGV; e5.1 K2 window).
// Pure: no imports, no I/O. The base launcher-shape allowlist (A25-1 spawn shape, int-v8 A1–A7) is supplied by the
// launcher, because it comes from Backend's int-v8 head. This module adds exactly one item per process:
// --max-old-space-size=<v8_old_space_mb_role>. Anything else is refused before spawn.
export const PLAN_KEYS = Object.freeze(['v8_old_space_mb_helper', 'v8_old_space_mb_parent', 'heap_gate_frac', 'rss_bound_bytes',
  'operator_stop_window_s', 'wal_batch_outcomes']);

export function validatePlan(p) {
  const errs = [];
  if (!p || typeof p !== 'object') return ['plan-missing'];
  for (const k of ['v8_old_space_mb_helper', 'v8_old_space_mb_parent']) if (!Number.isSafeInteger(p[k]) || p[k] < 16 || p[k] > 65536) errs.push(`${k}-invalid`);
  // M-A8-146 anchor: heap_gate_frac must be strictly below 1 so the gate trips before V8 aborts.
  if (typeof p.heap_gate_frac !== 'number' || !(p.heap_gate_frac > 0 && p.heap_gate_frac < 1)) errs.push('heap_gate_frac-invalid');
  if (!Number.isSafeInteger(p.rss_bound_bytes) || p.rss_bound_bytes <= 0) errs.push('rss_bound_bytes-invalid');
  if (!Number.isSafeInteger(p.operator_stop_window_s) || p.operator_stop_window_s <= 0) errs.push('operator_stop_window_s-invalid');
  if (!p.wal_batch_outcomes || typeof p.wal_batch_outcomes !== 'object') errs.push('wal_batch_outcomes-missing');
  else for (const [e, b] of Object.entries(p.wal_batch_outcomes)) if (!Number.isSafeInteger(b) || b < 1 || (b & (b - 1)) !== 0) errs.push(`wal_batch_outcomes-${e}-not-power-of-two`);
  return errs;
}

export const heapFlag = (mb) => `--max-old-space-size=${mb}`;
// The expected argv for a role: the base allowlist with the heap flag inserted right after the node path (argv[0]).
export function expectedArgv(role, plan, baseArgv) {
  const mb = role === 'helper' ? plan.v8_old_space_mb_helper : role === 'parent' ? plan.v8_old_space_mb_parent : null;
  if (!Number.isSafeInteger(mb)) throw new Error(`T-ARGV: no pinned heap value for ${role}`);
  if (!Array.isArray(baseArgv) || baseArgv.length < 1 || baseArgv.some((a) => typeof a !== 'string')) throw new Error('T-ARGV: bad base allowlist');
  if (baseArgv.some((a) => a.startsWith('--max-old-space-size'))) throw new Error('T-ARGV: base allowlist already carries a heap flag');
  return [baseArgv[0], heapFlag(mb), ...baseArgv.slice(1)];
}
// T-ARGV: the argv about to be spawned must equal expectedArgv exactly, item by item. M-A8-145 anchor.
export function checkArgv(role, plan, baseArgv, argv) {
  const want = expectedArgv(role, plan, baseArgv);
  if (!Array.isArray(argv) || argv.length !== want.length) return { ok: false, why: 'argv-length' };
  for (let i = 0; i < want.length; i++) if (argv[i] !== want[i]) return { ok: false, why: `argv-item-${i}` };
  return { ok: true };
}

// The in-process memory gate (e5 J2): run at every batch boundary and before each staging fill.
// heap = { used_heap_size, heap_size_limit } from v8.getHeapStatistics(); vmhwm_bytes from /proc/self/status VmHWM.
// Returns null when clear, or a FINDING reason; the caller writes the FINDING line and then supExit or a nonzero exit.
export function memoryGate(plan, heap, vmhwm_bytes) {
  if (!heap || !Number.isFinite(heap.used_heap_size) || !Number.isFinite(heap.heap_size_limit) || heap.heap_size_limit <= 0) return 'gate-input-invalid';
  if (!Number.isFinite(vmhwm_bytes) || vmhwm_bytes < 0) return 'gate-input-invalid';
  if (heap.used_heap_size >= plan.heap_gate_frac * heap.heap_size_limit) return 'heap-gate-tripped';
  if (vmhwm_bytes >= plan.rss_bound_bytes) return 'rss-gate-tripped';
  return null;
}
// hb evidence fields (E4-C3). Evidence only: stopDecision never reads them.
export const hbGuardFields = (armed, vmhwm_kb) => ({ guard_armed: armed === true, vmhwm_kb: Number.isSafeInteger(vmhwm_kb) ? vmhwm_kb : -1 });
