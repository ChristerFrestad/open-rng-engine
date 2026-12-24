// A25-8 O-7 (round 3): J2 (a)-(e), T-CAUSE (9 inadmissible process-level + unit-level; 3 admissible), T-CAP, T-ENOSPC,
// T-RSS through test/hooks/a25-8-inject.mjs on the supervisor's closed hook set. Fake helper only.
// Each HOLD case asserts: FINDING (or sup-exit) + HOLD, no spawn after it (no continuation, no further draw), the run is
// never complete (NOT-PASSED: readFinalState refuses), and a later session on the same boot spawns nothing (sticky).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, readFileSync, readdirSync, mkdirSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import * as E from './fixtures/a25-8-sup-env.mjs';
import { readFinalState } from '../verification/harness/a25-8-supervisor.mjs';
import { stopDecision, DISCARD_CAP } from '../verification/harness/a25-8-stop-decision.mjs';
import { CASES, J2, T_CAUSE_INADMISSIBLE, T_CAUSE_ADMISSIBLE, injectCase } from './hooks/a25-8-inject.mjs';

// CoS 04:39: test scratch lives in a per-file mkdtemp under os.tmpdir(), never under the repo root (B8 walk race, r8-npmtest-1)
const SCR = mkdtempSync(join(tmpdir(), 'rng-a25-8-inj-'));
process.on('exit', () => { try { rmSync(SCR, { recursive: true, force: true }); } catch { /* best effort */ } });
const DRIVER = join(E.ROOT, 'test/fixtures/a25-8-sup-driver.mjs');
const BACKSTOP = join(E.ROOT, 'tools/ci/entropy-backstop.mjs');
const PLAN = { M: 3000, N: 2, S: 3, B: 32 };
function drive(cfg, execArgv = []) {
  const f = join(cfg.runDir, '..', `cfg-${Math.random().toString(36).slice(2)}.json`); writeFileSync(f, JSON.stringify(cfg));
  const r = spawnSync(process.execPath, [...execArgv, '--import', BACKSTOP, DRIVER, f], { cwd: E.ROOT, encoding: 'utf8', timeout: 900_000 });
  let out = null; try { out = JSON.parse(r.stdout); } catch { /* died */ }
  return { out, signal: r.signal, status: r.status, stderr: r.stderr };
}
const events = (runDir) => readdirSync(join(runDir, 'run')).filter((f) => f.startsWith('EVENTS.s')).sort((a, b) => Number(a.slice(8)) - Number(b.slice(8)))
  .flatMap((f) => readFileSync(join(runDir, 'run', f), 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l.split('\t')[0])));
const STOPS = new Set(['finding', 'hold', 'sup-exit']);

async function holdCase(id, { cause = null } = {}) {
  const d = mkdtempSync(join(SCR, 'c-')); const runDir = join(d, 'run'); const bootFile = join(d, 'boot'); writeFileSync(bootFile, 'boot-1');
  const inj = injectCase(id);
  const a = drive({ runDir, bootFile, plan: PLAN, inject: id }, inj.execArgv ?? []);
  const b = drive({ runDir, bootFile, plan: PLAN }); // same boot, no injection: must stay HOLD and spawn nothing
  const ev = events(runDir);
  const iStop = ev.findIndex((o) => STOPS.has(o.kind));
  assert.ok(iStop >= 0, `${id}: no FINDING/HOLD/sup-exit line (first: ${JSON.stringify(a.out)} ${a.signal} ${a.stderr.slice(-300)})`);
  if (cause) assert.ok(ev.some((o) => o.kind === 'finding' && cause.test(String(o.cause))), `${id}: cause ${cause} not in ${JSON.stringify(ev.filter((o) => o.kind === 'finding').map((o) => o.cause))}`);
  const stopSession = ev.slice(0, iStop).filter((o) => o.kind === 'session' || o.kind === 'resume').at(-1)?.session;
  assert.ok(!ev.slice(iStop).some((o) => o.kind === 'spawn' && o.session !== stopSession), `${id}: a later session spawned (continuation)`);
  assert.equal(b.out?.status, 'hold', `${id}: second session ${JSON.stringify(b.out)} ${b.stderr.slice(-200)}`);
  assert.ok(!ev.some((o) => o.kind === 'session-end' && o.reason === 'complete'), `${id}: run completed`);
  assert.throws(() => readFinalState({ plan: E.a8Plan({ ...PLAN, extra: { fault_injection: true } }), runDir, mirrorDir: `${runDir}/mirror`, key: E.KEY, binding: E.binding, fsync: () => {}, consumersFor: E.consumersFor, kTests: E.K }), `${id}: NOT-PASSED`);
  return { a, ev, runDir };
}

test('O-7: the case list covers J2 (a)-(e), 9 inadmissible T-CAUSE, T-CAP, T-ENOSPC (local, mirror), T-RSS', () => {
  assert.equal(J2.length, 7); assert.equal(T_CAUSE_INADMISSIBLE.length, 9); assert.equal(T_CAUSE_ADMISSIBLE.length, 3);
  for (const c of CASES) assert.doesNotThrow(() => injectCase(c), c);
  assert.throws(() => injectCase('nope'));
});

for (const [id, cause] of [['J2-a-helper', /exit|same-boot/], ['J2-a-parent', null], ['J2-b-helper', null], ['J2-b-parent', /heap-gate/], ['J2-c', /rss-gate/], ['J2-d', null], ['J2-e', null]]) {
  test(`O-7 J2 ${id}: HOLD + FINDING, no redraw or continuation, nothing completes`, async () => {
    const { a, ev } = await holdCase(id, { cause });
    if (id === 'J2-a-parent') assert.ok(ev.some((o) => o.kind === 'sup-exit' || (o.kind === 'finding' && /J2-a injected/.test(String(o.cause)))), 'the parent exception is recorded (sup-exit line, or a part FINDING naming it)');
    if (id === 'J2-d') assert.equal(a.signal, 'SIGSEGV');
    if (id === 'J2-a-helper') { const f = ev.find((o) => o.kind === 'finding' && 'helper_signal' in o); assert.equal(f.helper_exit_code, 3); assert.equal(f.helper_signal, null); }
    if (id === 'J2-b-helper') { // L-R3-4: the helper died of its own V8 heap limit (abort), distinct from J2-a's exit 3
      const f = ev.find((o) => o.kind === 'finding' && 'helper_signal' in o);
      assert.ok(f, 'helper death finding with its manner');
      assert.ok(f.helper_signal === 'SIGABRT' || f.helper_exit_code === 134, JSON.stringify(f)); // V8 fatal OOM aborts
      assert.notEqual(f.helper_exit_code, 3, 'not the J2-a exit 3');
    }
    if (id === 'J2-e') assert.ok(a.signal !== null || a.status !== 0, 'V8 fatal heap abort');
  });
}

for (const c of T_CAUSE_INADMISSIBLE.filter((x) => x !== 'watchdog-timeout')) {
  test(`O-7 T-CAUSE ${c}: inadmissible, FINDING + HOLD`, async () => { await holdCase(`T-CAUSE-${c}`); });
}

test('O-7 T-CAUSE unit level: the 9 inadmissible deaths HOLD in stopDecision; the 3 admissible ones RESUME', () => {
  const base = { boot_id_prev: 'b1', boot_id_now: 'b1', during_replay: false, cap_counters: { discarded_segments_after: 1, reboots_part_after: 0 },
    death: { role: 'helper', pid: 7, session_idx: 1, signal: null, exit_code: null, t_death_mono_ns: 10n, boot_id: 'b1', supexit_or_exception_line: false, oom_kill_delta_window: 0, sigterm_ack: false }, stop: null };
  const W = { operator_stop_window_s: 300 };
  const dth = (x) => ({ ...base, death: { ...base.death, ...x } });
  for (const r of [dth({ signal: 'SIGABRT' }), dth({ signal: 'SIGSEGV' }), dth({ signal: 'SIGBUS' }), dth({ exit_code: 3 }), dth({ signal: 'SIGKILL' }), dth({ signal: 'SIGTERM' }),
    dth({ exit_code: 1, supexit_or_exception_line: true }), dth({ signal: 'SIGKILL', oom_kill_delta_window: null })]) assert.equal(stopDecision(r, W).verdict, 'HOLD', `${r.death.signal} ${r.death.exit_code}`);
  const stop = { ref: 'r1', target_role: 'helper', target_pid: 7, session_idx: 1, reason: 'host-maintenance', t_line_mono_ns: 5n, boot_id: 'b1', consumed: false, mac_ok: true };
  assert.equal(stopDecision({ ...base, boot_id_now: 'b2' }, W).verdict, 'RESUME');
  assert.equal(stopDecision({ ...dth({ signal: 'SIGTERM' }), stop }, W).verdict, 'RESUME');
  assert.equal(stopDecision({ ...dth({ role: 'supervisor', exit_code: 143, sigterm_ack: true }), stop: { ...stop, target_role: 'supervisor' } }, W).verdict, 'RESUME');
  // watchdog timeout, ENOSPC and fsync errors never reach stopDecision: the supervisor HOLDs them directly (holdRun);
  // the process-level watchdog-timeout case is test/a25-8-pause.test.mjs (finding watchdog-timeout, mono seam).
  assert.match(readFileSync(join(E.ROOT, 'test/a25-8-pause.test.mjs'), 'utf8'), /o\.cause === 'watchdog-timeout'/);
});

test('O-7 T-CAP: an admissible stop that takes a stream from 4 to 5 discarded segments is a cap HOLD', () => {
  const rec = (n) => ({ boot_id_prev: 'b1', boot_id_now: 'b2', during_replay: false, cap_counters: { discarded_segments_after: n, reboots_part_after: 1 },
    death: { role: 'helper', pid: 7, session_idx: 1, signal: 'SIGKILL', exit_code: null, t_death_mono_ns: 1n, boot_id: 'b1', supexit_or_exception_line: false, oom_kill_delta_window: 0, sigterm_ack: false }, stop: null });
  assert.equal(DISCARD_CAP, 4);
  assert.equal(stopDecision(rec(4), { operator_stop_window_s: 300 }).verdict, 'RESUME');
  assert.deepEqual({ ...stopDecision(rec(5), { operator_stop_window_s: 300 }) }, { verdict: 'HOLD', reason: 'discard-cap-exceeded' });
});

for (const [id, where] of [['T-ENOSPC-local', 'local'], ['T-ENOSPC-mirror', 'mirror']]) {
  test(`O-7 ${id}: an ENOSPC on the WAL sync is HOLD + FINDING with no ingest of that batch; the failed file is the ${where} one`, async () => {
    const { ev, runDir } = await holdCase(id, { cause: /ENOSPC|IoError|WalError/ });
    assert.ok(ev.some((o) => o.kind === 'finding' && /ENOSPC/.test(String(o.cause))));
    const rec = JSON.parse(readFileSync(join(runDir, '..', 'inj-fsync-fail.json'), 'utf8'));
    assert.equal(rec.code, 'ENOSPC'); assert.match(rec.path, /\/wal\//, rec.path);
    if (where === 'mirror') assert.match(rec.path, /\/mirror\//, rec.path); else assert.doesNotMatch(rec.path, /\/mirror\//, rec.path);
  });
}

// L-R3-4: T-CAP at integration level. Repeated kill -9 + reboot (admissible boot-id-change resumes) discard the in-flight
// segments; the stop that takes the stream past DISCARD_CAP = 4 is a cap HOLD, and nothing spawns after it.
test('O-7 T-CAP integration: kill -9 + reboot cycles until the discard cap; the over-cap stop HOLDs (discard-cap-exceeded)', () => {
  const d = mkdtempSync(join(SCR, 'cap-')); const runDir = join(d, 'run'); const bootFile = join(d, 'boot'); writeFileSync(bootFile, 'boot-1');
  const plan = { M: 6000, N: 1, S: 12, B: 32 };
  let last = null;
  for (let i = 1; i <= 8 && !(last && last.out?.status === 'hold'); i++) {
    const a = drive({ runDir, bootFile, plan, kill: { point: 'after-fsync', n: 2 } });
    if (a.out?.status === 'hold') { last = a; break; }
    assert.equal(a.signal, 'SIGKILL', `cycle ${i}: ${JSON.stringify(a.out)} ${a.stderr.slice(-300)}`);
    writeFileSync(bootFile, `boot-${i + 1}`);
    last = null;
  }
  if (!last) last = drive({ runDir, bootFile, plan });
  const ev = events(runDir);
  const discards = ev.filter((o) => o.kind === 'discard').length;
  const h = ev.find((o) => o.kind === 'finding' && o.cause === 'discard-cap-exceeded');
  assert.ok(h, `no cap HOLD: ${JSON.stringify(ev.filter((o) => o.kind === 'finding' || o.kind === 'hold'))} discards ${discards}`);
  assert.equal(discards, DISCARD_CAP, 'exactly C = 4 discards were admitted before the cap HOLD');
  const iH = ev.indexOf(h);
  assert.ok(!ev.slice(iH).some((o) => o.kind === 'spawn'), 'no spawn after the cap HOLD');
  assert.ok(!ev.some((o) => o.kind === 'session-end' && o.reason === 'complete'));
});

test('O-7 T-RSS: two seeds, same plan, real VmHWM from /proc/self/status: both peaks within the plan bound; recorded', () => {
  const peaks = [];
  for (const seed of ['rss-a', 'rss-b']) {
    const d = mkdtempSync(join(SCR, 'r-')); const runDir = join(d, 'run'); const bootFile = join(d, 'boot'); writeFileSync(bootFile, 'boot-1');
    const x = drive({ runDir, bootFile, plan: PLAN, seed, realRss: true });
    assert.equal(x.out?.status, 'complete', x.stderr);
    const hb = events(runDir).filter((o) => o.kind === 'hb' && Number.isSafeInteger(o.vmhwm_kb)).map((o) => o.vmhwm_kb);
    peaks.push(Math.max(x.out.vmhwm_kb, ...hb)); // the supervisor's own VmHWM at session end (and any hb in the run)
  }
  const bound = E.a8Plan(PLAN).rss_bound_bytes / 1024;
  for (const p of peaks) assert.ok(p > 0 && p < bound, `peak ${p} kB within ${bound} kB`);
  process.stdout.write(`# T-RSS peaks kB: ${peaks.join(', ')} (bound pinned in T-K)\n`);
});

test('O-7: the T-K INJ list names exactly the inject module cases', async () => {
  const TK = await import('../verification/harness/a25-8-tk.mjs');
  assert.deepEqual([...TK.INJ_FIXTURE_CASES], CASES);
  const inj = TK.injList({ kTests: E.K }).filter((x) => x.kind === 'fixture');
  assert.deepEqual(inj.map((x) => x.case), CASES); assert.ok(inj.every((x) => x.module === 'test/hooks/a25-8-inject.mjs'));
});
