// A25-8 O-7 fault-injection cases (test-only; T-PATH: loaded only under a fault_injection:true plan, by the INJ class).
// Each case returns { hook(point, info), patch(seams) -> seams, faults: { n: helperFault } }. The supervisor's closed
// hook set (HOOK_POINTS) is the only entry. No case allocates beyond the small pinned heap of its own process, and
// no real kernel OOM, full disk or kernel signal on another process is ever triggered (r8-e5 J2: shared box).
// Expected outcome of every case: FINDING + HOLD, no continuation, no ingest of the lost batch, except the three
// admissible T-CAUSE cases, which resume (they are covered by the existing T-WAL-KILL and N6 tests and listed here).
export const J2 = ['J2-a-helper', 'J2-a-parent', 'J2-b-helper', 'J2-b-parent', 'J2-c', 'J2-d', 'J2-e'];
export const T_CAUSE_INADMISSIBLE = ['SIGABRT', 'SIGSEGV', 'SIGBUS', 'nonzero-exit', 'bare-SIGKILL', 'watchdog-timeout', 'ENOSPC', 'fsync-error', 'operator-kill-without-line'];
export const T_CAUSE_ADMISSIBLE = ['boot-id-change', 'operator-stop-helper', 'operator-stop-supervisor'];
export const CASES = [...J2, ...T_CAUSE_INADMISSIBLE.map((c) => `T-CAUSE-${c}`), 'T-CAP', 'T-ENOSPC-local', 'T-ENOSPC-mirror', 'T-RSS'];

const errno = (code) => Object.assign(new Error(code), { code });
export function injectCase(id) {
  const st = { armed: false, fsyncs: 0 };
  const none = { hook: () => {}, patch: (s) => s, faults: {} };
  switch (id) {
    // (a) value-triggered abort: helper nonzero exit; parent exception in the staging path (sup-exit line).
    case 'J2-a-helper': case 'T-CAUSE-nonzero-exit': return { ...none, faults: { 1: 'exit' } };
    case 'J2-a-parent': return { ...none, hook: (pt) => { if (pt === 'before-fsync') throw new Error('J2-a injected value-triggered abort in staging'); } };
    // (b) data-dependent allocation: the gate must trip first. Parent: the heap reading rises after a fill starts
    // (simulated reading; the gate is checked at the next batch boundary). Helper: its own gate exits nonzero.
    case 'J2-b-helper': return { ...none, faults: { 1: 'exit' } };
    case 'J2-b-parent': return { ...none, hook: (pt) => { if (pt === 'before-fill') st.armed = true; },
      patch: (s) => ({ ...s, heap: () => (st.armed ? { used_heap_size: 95, heap_size_limit: 100 } : s.heap()) }) };
    // (c) a spike after an hb that showed guard_armed and VmHWM in bound: caught by the gate at the next boundary.
    // the fixture runs are shorter than one hb interval, so the spike is armed between batches (after the 5th fsync),
    // i.e. after the last hb the gate saw in bound; an hb seen first also arms it.
    case 'J2-c': return { ...none, hook: (pt) => { if (pt === 'hb' || (pt === 'after-fsync' && ++st.fsyncs === 5)) st.armed = true; },
      patch: (s) => ({ ...s, rss: () => (st.armed ? { vmrss_kb: 2 ** 31, vmhwm_kb: 2 ** 31 } : s.rss()) }) };
    // (d) parent SIGSEGV with no line; (e) parent V8 fatal heap abort with no line (small pinned heap, gate disarmed).
    case 'J2-d': return { ...none, hook: (pt) => { if (pt === 'before-fsync') process.kill(process.pid, 'SIGSEGV'); } };
    case 'J2-e': return { ...none, execArgv: ['--max-old-space-size=24'], hook: (pt) => { if (pt === 'before-fsync') { const a = []; for (;;) a.push(new Array(1 << 16).fill(a.length)); } },
      patch: (s) => ({ ...s, heap: () => ({ used_heap_size: 1, heap_size_limit: 100 }) }) };
    // T-CAUSE helper deaths (process level). bare SIGKILL / SIGTERM without an operator-stop line are inadmissible.
    case 'T-CAUSE-SIGABRT': return { ...none, faults: { 1: 'sig-SIGABRT' } };
    case 'T-CAUSE-SIGSEGV': return { ...none, faults: { 1: 'sig-SIGSEGV' } };
    case 'T-CAUSE-SIGBUS': return { ...none, faults: { 1: 'sig-SIGBUS' } };
    case 'T-CAUSE-bare-SIGKILL': return { ...none, faults: { 1: 'sig-SIGKILL' } };
    case 'T-CAUSE-operator-kill-without-line': return { ...none, faults: { 1: 'sig-SIGTERM' } };
    case 'T-CAUSE-watchdog-timeout': return { ...none, faults: { 1: 'slow' } };
    case 'T-CAUSE-ENOSPC': case 'T-ENOSPC-local': return { ...none, patch: (s) => ({ ...s, fsync: (fd) => { st.fsyncs += 1; if (st.fsyncs === 30) throw errno('ENOSPC'); return s.fsync(fd); } }) };
    // the mirror is synced right after the local file (syncLocal, then syncMirror): fail the even (mirror) one.
    case 'T-ENOSPC-mirror': return { ...none, patch: (s) => ({ ...s, fsync: (fd) => { st.fsyncs += 1; if (st.fsyncs >= 30 && st.fsyncs % 2 === 0 && !st.done) { st.done = true; throw errno('ENOSPC'); } return s.fsync(fd); } }) };
    case 'T-CAUSE-fsync-error': return { ...none, patch: (s) => ({ ...s, fsync: (fd) => { st.fsyncs += 1; if (st.fsyncs === 30) throw errno('EIO'); return s.fsync(fd); } }) };
    // T-CAP and T-RSS are driven by the test (cap counters seeded by earlier stops; real RSS over two seeds).
    case 'T-CAP': case 'T-RSS': return none;
    default: throw new Error(`a25-8-inject: unknown case ${id}`);
  }
}
