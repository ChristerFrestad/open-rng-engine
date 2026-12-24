// A25-8 INJ (tki) campaign list, frozen fixture oracle, injectedCause (R-FI 3) and the Rev 2 / INJ
// reference-list builder (HoQ P4: identity is (ord, events_sha256)). Does not start a live campaign.
import { injList, executionPlan, TK_ENTRIES, INJ_FIXTURE_CASES, INJ_KILL_OFFSETS, INJ_REPLAY_CLASSES } from './a25-8-tk.mjs';

const SHA256_HEX = /^[0-9a-f]{64}$/;

// Frozen T-K INJ_KILL_OFFSETS stays the 8-offset list (NMIN.replay.offsets = 8; injList = 24 replays).
// It is not hashed into T-K plan_digest 62cac455…. Rev 2 adds the four r8 §10 user-space boundaries
// without rewriting the frozen T-K list.
export const INJ_REV2_KILL_OFFSETS = Object.freeze([
  ...INJ_KILL_OFFSETS,
  ['mid-consumer', 1],
  ['mid-checkpoint-write', 1],
  ['between-ckpt-and-journal', 1],
  ['between-wal-delete-and-unlink', 1],
]);

const SAME_BOOT = /^same-boot-death-without-operator-stop$/;

// Frozen per-case oracle for the 20 INJ fixture cases. Terminal state, required event kinds, and the
// process exit the harness records. injected_cause is the R-FI 3 matcher for FINDING.cause of that case.
// helper_signal / helper_exit_code, when set, must match the FINDING fields: helper deaths share the
// same-boot cause string, and the manner is recorded beside it (L-R3-4).
export const INJ_ORACLE = Object.freeze({
  'J2-a-helper': Object.freeze({ terminal: 'hold', events: Object.freeze(['finding', 'hold']), exit_code: 0, injected_cause: SAME_BOOT, helper_exit_code: 3, helper_signal: null }),
  'J2-a-parent': Object.freeze({ terminal: 'hold', events: Object.freeze(['finding', 'hold', 'sup-exit']), exit_code: 0, injected_cause: /^integrity: exception J2-a injected value-triggered abort in staging$/ }),
  'J2-b-helper': Object.freeze({ terminal: 'hold', events: Object.freeze(['finding', 'hold']), exit_code: 0, injected_cause: SAME_BOOT, helper_signal: 'SIGABRT' }),
  'J2-b-parent': Object.freeze({ terminal: 'hold', events: Object.freeze(['finding', 'hold']), exit_code: 0, injected_cause: /^integrity: memory gate: heap-gate-tripped$/ }),
  'J2-c': Object.freeze({ terminal: 'hold', events: Object.freeze(['finding', 'hold']), exit_code: 0, injected_cause: /^integrity: memory gate: rss-gate-tripped$/ }),
  'J2-d': Object.freeze({ terminal: 'hold', events: Object.freeze(['finding', 'hold']), exit_signal: 'SIGSEGV', injected_cause: SAME_BOOT, helper_signal: null, helper_exit_code: null }),
  'J2-e': Object.freeze({ terminal: 'hold', events: Object.freeze(['finding', 'hold']), exit_code: 0, injected_cause: SAME_BOOT, helper_signal: null, helper_exit_code: null }),
  'T-CAUSE-SIGABRT': Object.freeze({ terminal: 'hold', events: Object.freeze(['finding', 'hold']), exit_code: 0, injected_cause: SAME_BOOT, helper_signal: 'SIGABRT' }),
  'T-CAUSE-SIGSEGV': Object.freeze({ terminal: 'hold', events: Object.freeze(['finding', 'hold']), exit_code: 0, injected_cause: SAME_BOOT, helper_signal: 'SIGSEGV' }),
  'T-CAUSE-SIGBUS': Object.freeze({ terminal: 'hold', events: Object.freeze(['finding', 'hold']), exit_code: 0, injected_cause: SAME_BOOT, helper_signal: 'SIGBUS' }),
  'T-CAUSE-nonzero-exit': Object.freeze({ terminal: 'hold', events: Object.freeze(['finding', 'hold']), exit_code: 0, injected_cause: SAME_BOOT, helper_exit_code: 3, helper_signal: null }),
  'T-CAUSE-bare-SIGKILL': Object.freeze({ terminal: 'hold', events: Object.freeze(['finding', 'hold']), exit_code: 0, injected_cause: SAME_BOOT, helper_signal: 'SIGKILL' }),
  'T-CAUSE-watchdog-timeout': Object.freeze({ terminal: 'hold', events: Object.freeze(['finding', 'hold']), exit_code: 0, injected_cause: /^watchdog-timeout$/ }),
  'T-CAUSE-ENOSPC': Object.freeze({ terminal: 'hold', events: Object.freeze(['finding', 'hold']), exit_code: 0, injected_cause: /^integrity: io fdatasync ENOSPC$/ }),
  'T-CAUSE-fsync-error': Object.freeze({ terminal: 'hold', events: Object.freeze(['finding', 'hold']), exit_code: 0, injected_cause: /^integrity: io fdatasync EIO$/ }),
  'T-CAUSE-operator-kill-without-line': Object.freeze({ terminal: 'hold', events: Object.freeze(['finding', 'hold']), exit_code: 0, injected_cause: SAME_BOOT, helper_signal: 'SIGTERM' }),
  'T-CAP': Object.freeze({ terminal: 'hold', events: Object.freeze(['finding', 'hold']), exit_code: 0, injected_cause: /^discard-cap-exceeded$/ }),
  'T-ENOSPC-local': Object.freeze({ terminal: 'hold', events: Object.freeze(['finding', 'hold']), exit_code: 0, injected_cause: /^integrity: io fdatasync ENOSPC$/ }),
  'T-ENOSPC-mirror': Object.freeze({ terminal: 'hold', events: Object.freeze(['finding', 'hold']), exit_code: 0, injected_cause: /^integrity: io fdatasync ENOSPC$/ }),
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

export function injRev2Campaign({ kTests, entries = TK_ENTRIES, classId = 'tki' } = {}) {
  const by = new Map(entries.map((e) => [e.key, e]));
  const out = [];
  let idx = 0;
  for (const k of INJ_REPLAY_CLASSES) {
    const e = by.get(k); if (!e) throw new Error(`injRev2Campaign: missing entry ${k}`);
    for (const [point, n] of INJ_REV2_KILL_OFFSETS) {
      out.push({ kind: 'replay', entry: k, kill: { point, n }, plan: executionPlan({ classId, idx, e, segs: 2, wal: true, kTests, fault_injection: true }), fault_injection: true, ord: idx });
      idx += 1;
    }
  }
  for (const c of INJ_FIXTURE_CASES) out.push({ kind: 'fixture', case: c, module: 'test/hooks/a25-8-inject.mjs', plan: null, fault_injection: true, ord: idx++ });
  return out;
}

function mannerOk(row, o) {
  if (Object.prototype.hasOwnProperty.call(row, 'helper_signal') && (o.helper_signal ?? null) !== row.helper_signal) return false;
  if (Object.prototype.hasOwnProperty.call(row, 'helper_exit_code') && (o.helper_exit_code ?? null) !== row.helper_exit_code) return false;
  return true;
}

// R-FI 3: a FINDING whose cause is the injected fault of this execution. Replay kills are admissible
// (boot-id-change resume); any FINDING on a replay execution is foreign. T-RSS injects no fault.
export function injectedCause(o, exec) {
  if (!o || o.kind !== 'finding') return false;
  if (!exec || exec.kind === 'replay') return false;
  const row = INJ_ORACLE[exec.case];
  if (!row || !(row.injected_cause instanceof RegExp)) return false;
  if (!row.injected_cause.test(String(o.cause ?? ''))) return false;
  return mannerOk(row, o);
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
