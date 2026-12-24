// A25-8 INJ (tki) campaign list, frozen fixture oracle, injectedCause (R-FI 3) and the Rev 2 / INJ
// reference-list builder (HoQ P4: identity is (ord, events_sha256)). Does not start a live campaign.
import { injList, INJ_FIXTURE_CASES, INJ_KILL_OFFSETS, INJ_REPLAY_CLASSES } from './a25-8-tk.mjs';

const SHA256_HEX = /^[0-9a-f]{64}$/;

// Frozen per-case oracle for the 20 INJ fixture cases. Terminal state, required event kinds, and the
// process exit the harness records. injected_cause is the R-FI 3 matcher for FINDING.cause of that case.
export const INJ_ORACLE = Object.freeze({
  'J2-a-helper': Object.freeze({ terminal: 'hold', events: Object.freeze(['finding', 'hold']), exit_code: 0, injected_cause: /exit|same-boot|helper/i }),
  'J2-a-parent': Object.freeze({ terminal: 'hold', events: Object.freeze(['finding', 'hold', 'sup-exit']), exit_code: 0, injected_cause: /J2-a injected|sup-exit|staging|exception/i }),
  'J2-b-helper': Object.freeze({ terminal: 'hold', events: Object.freeze(['finding', 'hold']), exit_code: 0, injected_cause: /SIGABRT|heap|oom|134/i }),
  'J2-b-parent': Object.freeze({ terminal: 'hold', events: Object.freeze(['finding', 'hold']), exit_code: 0, injected_cause: /heap-gate/i }),
  'J2-c': Object.freeze({ terminal: 'hold', events: Object.freeze(['finding', 'hold']), exit_code: 0, injected_cause: /rss-gate/i }),
  'J2-d': Object.freeze({ terminal: 'hold', events: Object.freeze(['finding', 'hold']), exit_signal: 'SIGSEGV', injected_cause: /SIGSEGV|same-boot|no-session-end|parent/i }),
  'J2-e': Object.freeze({ terminal: 'hold', events: Object.freeze(['finding', 'hold']), exit_code: 0, injected_cause: /heap|abort|same-boot|oom/i }),
  'T-CAUSE-SIGABRT': Object.freeze({ terminal: 'hold', events: Object.freeze(['finding', 'hold']), exit_code: 0, injected_cause: /SIGABRT|helper-death|same-boot/i }),
  'T-CAUSE-SIGSEGV': Object.freeze({ terminal: 'hold', events: Object.freeze(['finding', 'hold']), exit_code: 0, injected_cause: /SIGSEGV|helper-death|same-boot/i }),
  'T-CAUSE-SIGBUS': Object.freeze({ terminal: 'hold', events: Object.freeze(['finding', 'hold']), exit_code: 0, injected_cause: /SIGBUS|helper-death|same-boot/i }),
  'T-CAUSE-nonzero-exit': Object.freeze({ terminal: 'hold', events: Object.freeze(['finding', 'hold']), exit_code: 0, injected_cause: /exit|nonzero|same-boot/i }),
  'T-CAUSE-bare-SIGKILL': Object.freeze({ terminal: 'hold', events: Object.freeze(['finding', 'hold']), exit_code: 0, injected_cause: /SIGKILL|bare|same-boot/i }),
  'T-CAUSE-watchdog-timeout': Object.freeze({ terminal: 'hold', events: Object.freeze(['finding', 'hold']), exit_code: 0, injected_cause: /watchdog-timeout/i }),
  'T-CAUSE-ENOSPC': Object.freeze({ terminal: 'hold', events: Object.freeze(['finding', 'hold']), exit_code: 0, injected_cause: /ENOSPC/i }),
  'T-CAUSE-fsync-error': Object.freeze({ terminal: 'hold', events: Object.freeze(['finding', 'hold']), exit_code: 0, injected_cause: /EIO|fsync|IoError|WalError/i }),
  'T-CAUSE-operator-kill-without-line': Object.freeze({ terminal: 'hold', events: Object.freeze(['finding', 'hold']), exit_code: 0, injected_cause: /SIGTERM|operator-kill|same-boot/i }),
  'T-CAP': Object.freeze({ terminal: 'hold', events: Object.freeze(['finding', 'hold']), exit_code: 0, injected_cause: /discard-cap-exceeded/i }),
  'T-ENOSPC-local': Object.freeze({ terminal: 'hold', events: Object.freeze(['finding', 'hold']), exit_code: 0, injected_cause: /ENOSPC/i }),
  'T-ENOSPC-mirror': Object.freeze({ terminal: 'hold', events: Object.freeze(['finding', 'hold']), exit_code: 0, injected_cause: /ENOSPC/i }),
  'T-RSS': Object.freeze({ terminal: 'complete', events: Object.freeze(['session-end']), exit_code: 0, injected_cause: /$^/ }),
});

export function injCampaign({ kTests, entries, classId = 'tki' } = {}) {
  const raw = injList({ kTests, entries, classId });
  return raw.map((x, ord) => ({
    ...x,
    ord,
    fault_injection: true,
    plan: x.plan ? { ...x.plan, fault_injection: true } : x.plan,
  }));
}

// R-FI 3: a FINDING whose cause is the injected fault of this execution. Replay kills are admissible
// (boot-id-change resume); any FINDING on a replay execution is foreign. T-RSS injects no fault.
export function injectedCause(o, exec) {
  if (!o || o.kind !== 'finding') return false;
  if (!exec || exec.kind === 'replay') return false;
  const row = INJ_ORACLE[exec.case];
  if (!row || !(row.injected_cause instanceof RegExp)) return false;
  return row.injected_cause.test(String(o.cause ?? ''));
}

function assertOrd(ord, where) {
  if (ord == null || !Number.isInteger(ord) || ord < 0) throw new Error(`reference-list: ${where} ord must be a non-null non-negative integer`);
}
function assertSha(sha, where) {
  if (typeof sha !== 'string' || !SHA256_HEX.test(sha)) throw new Error(`reference-list: ${where} events_sha256 must be 64-char lowercase hex`);
}

// HoQ P4: canonical identity (ord, events_sha256). Unique ord per class (COUNT vs INJ). Duplicate
// events_sha256 is HOLD / FINDING (two executions must not share an EVENTS digest).
export function buildReferenceList({ count = [], inj = [] } = {}) {
  const listed = [];
  const shaSeen = new Map();
  const take = (rows, injFlag) => {
    const ords = new Set();
    for (const x of rows) {
      const cls = injFlag ? 'INJ' : 'COUNT';
      assertOrd(x.ord, cls);
      assertSha(x.events_sha256, cls);
      if (ords.has(x.ord)) throw new Error(`reference-list: duplicate ord ${x.ord} in ${cls}`);
      ords.add(x.ord);
      const key = `${x.ord}:${x.events_sha256}:${injFlag ? 1 : 0}`;
      listed.push({ run_id: x.run_id, ord: x.ord, events_sha256: x.events_sha256, inj: injFlag, ...(injFlag ? { foreign_findings: x.foreign_findings ?? 0 } : {}) });
      if (shaSeen.has(x.events_sha256)) {
        return { status: 'HOLD', finding: true, why: `duplicate events_sha256 ${x.events_sha256} (FINDING)`, reference_list: listed };
      }
      shaSeen.set(x.events_sha256, key);
    }
    return null;
  };
  const h1 = take(count, false); if (h1) return h1;
  const h2 = take(inj, true); if (h2) return h2;
  const pairs = listed.map((x) => `${x.inj ? 'i' : 'c'}:${x.ord}:${x.events_sha256}`);
  if (new Set(pairs).size !== pairs.length) throw new Error('reference-list: duplicate (ord, events_sha256)');
  return { status: 'ok', finding: false, reference_list: listed };
}

export { INJ_FIXTURE_CASES, INJ_KILL_OFFSETS, INJ_REPLAY_CLASSES };
