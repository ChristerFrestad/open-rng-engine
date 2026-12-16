// A25-8 T-OPSTOP and the stopDecision mutant kills (e5 J1, e5.1 K2 d0cc4331, IMPL-NOTES N1/N6 f3c9d850).
// node --test, zero dependencies. NOT RUN until the HoQ T-K slot (no node before then).
// Each mutant is a single, exactly-once source edit of the pure module, imported from a scratch dir that is removed
// afterwards. A mutant is killed when at least one table case changes verdict.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, readFileSync, rmSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { pathToFileURL } from 'node:url';
import { stopDecision } from '../verification/harness/a25-8-stop-decision.mjs';

const SRC_PATH = new URL('../verification/harness/a25-8-stop-decision.mjs', import.meta.url);
const SRC = readFileSync(SRC_PATH, 'utf8');
const dir = mkdtempSync(join(tmpdir(), 'a25-8-stop-'));
test.after(() => { rmSync(dir, { recursive: true, force: true }); assert.equal(existsSync(dir), false); });

const S = 1000000000n;
const PLAN = Object.freeze({ operator_stop_window_s: 300 });
const BOOT = 'b0000000-0000-4000-8000-000000000001';
const base = () => ({
  boot_id_prev: BOOT, boot_id_now: BOOT, during_replay: false, cap_counters: { discarded_segments_after: 1, reboots_part_after: 0 },
  death: { role: 'supervisor', pid: 4242, session_idx: 3, signal: 'SIGTERM', exit_code: null, t_death_mono_ns: 1000n * S + 10n * S,
    boot_id: BOOT, supexit_or_exception_line: false, oom_kill_delta_window: 0, sigterm_ack: false },
  stop: { ref: 'op-1', target_role: 'supervisor', target_pid: 4242, session_idx: 3, reason: 'hoq-instruction', t_line_mono_ns: 1000n * S,
    boot_id: BOOT, consumed: false, mac_ok: true },
});
const mk = (f) => { const r = base(); f(r); return r; };
// T-CAUSE (r8 §10) is the union of these rows and the T-K J2 cases; the injected-hook cases live in a25-8-tk.test.mjs.

// [name, record, expected verdict, expected reason]
export const CASES = [
  ['positive control: matching SIGTERM in window', base(), 'RESUME', 'operator-stop'],
  ['matching SIGKILL in window', mk((r) => { r.death.signal = 'SIGKILL'; }), 'RESUME', 'operator-stop'],
  ['handled SIGTERM: exit 143 + ack', mk((r) => { r.death.signal = null; r.death.exit_code = 143; r.death.sigterm_ack = true; }), 'RESUME', 'operator-stop'],
  ['death exactly at window edge', mk((r) => { r.death.t_death_mono_ns = r.stop.t_line_mono_ns + 300n * S; }), 'RESUME', 'operator-stop'],
  ['boot_id change, no line', mk((r) => { r.boot_id_now = 'b0000000-0000-4000-8000-000000000002'; r.stop = null; }), 'RESUME', 'boot-id-change'],
  // 151a / d0 154: stale (lapsed window)
  ['window + 1 s', mk((r) => { r.death.t_death_mono_ns = r.stop.t_line_mono_ns + 301n * S; }), 'HOLD', 'operator-stop-lapsed'],
  // 151b / d0 153: consumed
  ['already consumed line', mk((r) => { r.stop.consumed = true; }), 'HOLD', 'operator-stop-already-consumed'],
  // 152a / d0 155: wrong signal
  ['SIGSEGV', mk((r) => { r.death.signal = 'SIGSEGV'; }), 'HOLD', 'operator-stop-wrong-manner'],
  ['SIGABRT', mk((r) => { r.death.signal = 'SIGABRT'; }), 'HOLD', 'operator-stop-wrong-manner'],
  ['nonzero non-signal exit 1', mk((r) => { r.death.signal = null; r.death.exit_code = 1; }), 'HOLD', 'operator-stop-wrong-manner'],
  // 152d / H-N1
  ['exit 143 without ack', mk((r) => { r.death.signal = null; r.death.exit_code = 143; r.death.sigterm_ack = false; }), 'HOLD', 'operator-stop-wrong-manner'],
  ['exit 0 with ack', mk((r) => { r.death.signal = null; r.death.exit_code = 0; r.death.sigterm_ack = true; }), 'HOLD', 'operator-stop-wrong-manner'],
  ['exit 137 with ack', mk((r) => { r.death.signal = null; r.death.exit_code = 137; r.death.sigterm_ack = true; }), 'HOLD', 'operator-stop-wrong-manner'],
  // 152b / d0 157 / M-A8-144: oom_kill
  ['oom_kill increase in window', mk((r) => { r.death.signal = 'SIGKILL'; r.death.oom_kill_delta_window = 1; }), 'HOLD', 'oom-kill-increase'],
  ['oom_kill increase across a boot change', mk((r) => { r.boot_id_now = 'b2'; r.stop = null; r.death.oom_kill_delta_window = 2; }), 'HOLD', 'oom-kill-increase'],
  // 152c / d0 156: sup-exit or exception line
  ['sup-exit/exception line before death', mk((r) => { r.death.supexit_or_exception_line = true; }), 'HOLD', 'sup-exit-or-exception-line'],
  // 153a/b/c / d0 152 and 151
  ['line names helper, supervisor dies', mk((r) => { r.stop.target_role = 'helper'; }), 'HOLD', 'operator-stop-wrong-role'],
  ['line names supervisor, helper dies', mk((r) => { r.death.role = 'helper'; }), 'HOLD', 'operator-stop-wrong-role'],
  ['wrong pid', mk((r) => { r.death.pid = 4243; }), 'HOLD', 'operator-stop-wrong-pid'],
  ['line from earlier session', mk((r) => { r.death.session_idx = 4; }), 'HOLD', 'operator-stop-wrong-session'],
  // M-A8-143: same-boot death, no line (covers J2 (d) SIGSEGV and (e) V8 fatal)
  ['same-boot SIGSEGV, no line', mk((r) => { r.stop = null; r.death.signal = 'SIGSEGV'; }), 'HOLD', 'same-boot-death-without-operator-stop'],
  ['same-boot SIGTERM, no line', mk((r) => { r.stop = null; }), 'HOLD', 'same-boot-death-without-operator-stop'],
  // other HOLDs
  ['bad MAC on line', mk((r) => { r.stop.mac_ok = false; }), 'HOLD', 'operator-stop-mac-invalid'],
  ['reason not in enum (M-A8-133)', mk((r) => { r.stop.reason = 'slow-progress'; }), 'HOLD', 'operator-stop-reason-not-in-enum'],
  ['re-death during replay', mk((r) => { r.during_replay = true; }), 'HOLD', 're-death-during-replay'],
  ['discards 4 -> 5 (T-CAP, M-A8-119)', mk((r) => { r.cap_counters.discarded_segments_after = 5; }), 'HOLD', 'discard-cap-exceeded'],
  ['discards exactly 4 still resumes', mk((r) => { r.cap_counters.discarded_segments_after = 4; }), 'RESUME', 'operator-stop'],
  ['6th reboot of a part', mk((r) => { r.boot_id_now = 'b2'; r.stop = null; r.cap_counters.reboots_part_after = 6; }), 'HOLD', 'reboot-cap-exceeded'],
  ['5th reboot still resumes', mk((r) => { r.boot_id_now = 'b2'; r.stop = null; r.cap_counters.reboots_part_after = 5; }), 'RESUME', 'boot-id-change'],
  ['missing cap counters', mk((r) => { r.cap_counters = null; }), 'HOLD', 'cap-counter-invalid'],
  ['line written after death', mk((r) => { r.death.t_death_mono_ns = r.stop.t_line_mono_ns - 1n; }), 'HOLD', 'operator-stop-after-death'],
  ['boot mismatch line vs death (G-N2)', mk((r) => { r.stop.boot_id = 'other'; }), 'HOLD', 'operator-stop-boot-mismatch'],
  ['number clock, not bigint', mk((r) => { r.stop.t_line_mono_ns = 1000; }), 'HOLD', 'operator-stop-clock-invalid'],
  ['window 0 in plan', base(), 'HOLD', 'plan-window-invalid', { operator_stop_window_s: 0 }],
];

test('T-OPSTOP: every table case has the expected verdict and reason', () => {
  for (const [name, rec, v, why, plan] of CASES) {
    const out = stopDecision(rec, plan ?? PLAN);
    assert.equal(out.verdict, v, name); assert.equal(out.reason, why, name);
    if (v === 'RESUME' && why === 'operator-stop') assert.equal(out.consume, 'op-1', name);
  }
});
test('stopDecision is the only verdict surface: outputs are frozen and only RESUME or HOLD', () => {
  for (const [, rec, , , plan] of CASES) { const o = stopDecision(rec, plan ?? PLAN); assert.ok(Object.isFrozen(o)); assert.ok(['RESUME', 'HOLD'].includes(o.verdict)); }
});
test('CB6: the module is pure (no import, no clock, no I/O, no entropy names in source)', () => {
  assert.doesNotMatch(SRC, /\bimport\b|\brequire\(|Date\.|performance|process\.|hrtime|Math\.random|crypto|readFile|writeFile/);
});

// [id, find (must occur exactly once), replace]
export const MUTANTS = [
  ['M-A8-119', "if (c.discarded_segments_after > DISCARD_CAP) return hold('discard-cap-exceeded');", ''],
  ['M-A8-reboot-cap', "if (c.reboots_part_after > REBOOT_CAP) return hold('reboot-cap-exceeded');", ''],
  ['M-A8-133', "if (!STOP_REASONS.includes(s.reason)) return hold('operator-stop-reason-not-in-enum');", ''],
  ['M-A8-143', "if (!s || typeof s !== 'object') return hold('same-boot-death-without-operator-stop');", "if (!s || typeof s !== 'object') return Object.freeze({ verdict: 'RESUME', reason: 'x' });"],
  ['M-A8-144', "if (!isInt(d.oom_kill_delta_window) || d.oom_kill_delta_window !== 0) return hold('oom-kill-increase');", ''],
  ['M-A8-151a', "if (dt > BigInt(W) * 1000000000n) return hold('operator-stop-lapsed');", ''],
  ['M-A8-151b', "if (s.consumed !== false) return hold('operator-stop-already-consumed');", ''],
  ['M-A8-152a', "const raw = (d.signal === 'SIGTERM' || d.signal === 'SIGKILL') && d.exit_code === null;", "const raw = d.signal !== null;"],
  ['M-A8-152b', "if (!isInt(d.oom_kill_delta_window) || d.oom_kill_delta_window !== 0) return hold('oom-kill-increase');", "if (!isInt(d.oom_kill_delta_window)) return hold('oom-kill-increase');"],
  ['M-A8-152c', "if (d.supexit_or_exception_line !== false) return hold('sup-exit-or-exception-line');", ''],
  ['M-A8-152d', "d.exit_code === SIGTERM_HANDLED_EXIT && d.sigterm_ack === true", "d.exit_code !== null"],
  ['M-A8-153a', "if (!ROLES.includes(d.role) || d.role !== s.target_role) return hold('operator-stop-wrong-role');", ''],
  ['M-A8-153b', "if (!isInt(d.pid) || d.pid !== s.target_pid) return hold('operator-stop-wrong-pid');", ''],
  ['M-A8-153c', "if (!isInt(d.session_idx) || d.session_idx !== s.session_idx) return hold('operator-stop-wrong-session');", ''],
  ['M-A8-re-death', "if (rec.during_replay === true) return hold('re-death-during-replay');", ''],
  ['M-A8-G-N2', "if (s.boot_id !== d.boot_id || d.boot_id !== rec.boot_id_now) return hold('operator-stop-boot-mismatch');", ''],
];
// d0cc4331 numbering, for the report: 151=153c, 152=153a+153b, 153=151b, 154=151a, 155=152a+152d, 156=152c, 157=152b.

for (const [id, find, repl] of MUTANTS) {
  test(`${id} is killed by T-OPSTOP`, async () => {
    assert.equal(SRC.split(find).length - 1, 1, `${id}: anchor must occur exactly once`);
    const f = join(dir, `${id}.mjs`); writeFileSync(f, SRC.replace(find, repl));
    const { stopDecision: m } = await import(pathToFileURL(f).href);
    const killed = CASES.some(([, rec, v, why, plan]) => { const o = m(rec, plan ?? PLAN); return o.verdict !== v || o.reason !== why; });
    assert.equal(killed, true, `${id} survived`);
  });
}
