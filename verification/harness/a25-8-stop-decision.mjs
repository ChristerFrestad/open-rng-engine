// A25-8 stopDecision: the CB1 cause allowlist. The frozen design is e5 J1 as amended by e5.1 K2 (d0cc4331), and
// IMPL-NOTES N1–N3 and N6 (f3c9d850; Sec G-N1, G-N2, H-N1).
// The module is PURE: no imports, no I/O, no clock, no entropy. Its inputs are recorded supervisor fields only;
// it has no outcome-derived input (CB6, M-A8-116). The return value is { verdict: 'RESUME' | 'HOLD', reason, consume? }.
// There is no other verdict. A HOLD is a FINDING plus a sticky HOLD (S-3), written by the caller.
//
// Admissible: (1) a boot_id change; (2) a same-boot death of exactly the process that an unconsumed, in-window MACed
// operator-stop line names, by SIGTERM or SIGKILL, with no sup-exit or exception line and no oom_kill increase in
// the window. Everything else, including OOM in any form, is HOLD.
// The strict reading is that OOM evidence, or a sup-exit or exception line, HOLDs even across a boot_id change.
// A RESUME after an operator stop is never automatic (e2 N1): it only makes the run admissible for a25-8-resume.

export const ROLES = Object.freeze(['supervisor', 'helper']);
// e2 N1's closed reason enum (M-A8-133 accepts another reason).
export const STOP_REASONS = Object.freeze(['host-maintenance', 'disk-space', 'hoq-instruction', 'cto-instruction']);
export const SIGTERM_HANDLED_EXIT = 143; // H-N1: a handled SIGTERM counts only as exit 143 with an ack line.
export const DISCARD_CAP = 4; // r8 §8 S-2: C=4 discarded segments per stream; a stop that takes a stream over C is a cap HOLD (M-A8-119).
export const REBOOT_CAP = 5; // r8 §8: 5 reboots per part.

const isInt = (x) => Number.isSafeInteger(x);
const hold = (reason) => Object.freeze({ verdict: 'HOLD', reason });

// rec fields (all recorded, none outcome-derived):
//   boot_id_prev, boot_id_now: strings from /proc/sys/kernel/random/boot_id at the last hb and at resume
//   during_replay: boolean, the death happened while replaying the journal
//   cap_counters: { discarded_segments_after: int, the stream's discarded segments INCLUDING this stop (S-2: 1 per
//                   in-flight segment, counted by the caller from the plan); reboots_part_after: int, including this one }
//   death: { role, pid, session_idx, signal: null|'SIGTERM'|'SIGKILL'|..., exit_code: null|int, t_death_mono_ns: bigint,
//            boot_id, supexit_or_exception_line: boolean, oom_kill_delta_window: int, sigterm_ack: boolean }
//   stop: null | { ref, target_role, target_pid, session_idx, reason, t_line_mono_ns: bigint, boot_id, consumed: boolean, mac_ok: boolean }
// plan: { operator_stop_window_s: int > 0 } (bound in plan_digest)
export function stopDecision(rec, plan) {
  if (!rec || typeof rec !== 'object' || !plan || typeof plan !== 'object') return hold('malformed-input');
  const W = plan.operator_stop_window_s;
  if (!isInt(W) || W <= 0) return hold('plan-window-invalid');
  const c = rec.cap_counters;
  if (!c || !isInt(c.discarded_segments_after) || c.discarded_segments_after < 1 || !isInt(c.reboots_part_after) || c.reboots_part_after < 0) return hold('cap-counter-invalid');
  // M-A8-119 anchor: one stop that takes a stream over C does not RESUME.
  if (c.discarded_segments_after > DISCARD_CAP) return hold('discard-cap-exceeded');
  if (rec.during_replay === true) return hold('re-death-during-replay');
  const d = rec.death;
  if (!d || typeof d !== 'object') return hold('no-death-record');
  // OOM is never admissible (HoQ-PR item 15). M-A8-144 anchor.
  if (!isInt(d.oom_kill_delta_window) || d.oom_kill_delta_window !== 0) return hold('oom-kill-increase');
  if (d.supexit_or_exception_line !== false) return hold('sup-exit-or-exception-line'); // M-A8-156 / 152c anchor
  if (typeof rec.boot_id_prev !== 'string' || typeof rec.boot_id_now !== 'string' || !rec.boot_id_prev || !rec.boot_id_now) return hold('boot-id-missing');
  // (1) A boot_id change.
  if (rec.boot_id_prev !== rec.boot_id_now) {
    if (c.reboots_part_after > REBOOT_CAP) return hold('reboot-cap-exceeded');
    return Object.freeze({ verdict: 'RESUME', reason: 'boot-id-change' });
  }
  // (2) Same boot: only a bound operator-stop line can cover it. M-A8-143 anchor.
  const s = rec.stop;
  if (!s || typeof s !== 'object') return hold('same-boot-death-without-operator-stop');
  if (s.mac_ok !== true) return hold('operator-stop-mac-invalid');
  if (!STOP_REASONS.includes(s.reason)) return hold('operator-stop-reason-not-in-enum');
  // (b) single use. M-A8-153 / 151b anchor.
  if (s.consumed !== false) return hold('operator-stop-already-consumed');
  // (a) binding: role, pid and session, each separately (IMPL-NOTES N1 153a/153b/153c).
  if (!ROLES.includes(d.role) || d.role !== s.target_role) return hold('operator-stop-wrong-role');
  if (!isInt(d.pid) || d.pid !== s.target_pid) return hold('operator-stop-wrong-pid');
  if (!isInt(d.session_idx) || d.session_idx !== s.session_idx) return hold('operator-stop-wrong-session'); // M-A8-151 anchor
  // G-N2: both times from the same boot's monotonic clock, with boot_id recorded on both.
  if (s.boot_id !== d.boot_id || d.boot_id !== rec.boot_id_now) return hold('operator-stop-boot-mismatch');
  if (typeof s.t_line_mono_ns !== 'bigint' || typeof d.t_death_mono_ns !== 'bigint') return hold('operator-stop-clock-invalid');
  const dt = d.t_death_mono_ns - s.t_line_mono_ns;
  if (dt < 0n) return hold('operator-stop-after-death');
  // (c) window. M-A8-154 / 151a anchor.
  if (dt > BigInt(W) * 1000000000n) return hold('operator-stop-lapsed');
  // (d) manner, with H-N1. M-A8-155 / 152a / 152d anchor.
  const raw = (d.signal === 'SIGTERM' || d.signal === 'SIGKILL') && d.exit_code === null;
  const handled = d.signal === null && d.exit_code === SIGTERM_HANDLED_EXIT && d.sigterm_ack === true;
  if (!raw && !handled) return hold('operator-stop-wrong-manner');
  return Object.freeze({ verdict: 'RESUME', reason: 'operator-stop', consume: s.ref });
}
