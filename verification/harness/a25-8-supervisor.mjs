// A25-8 supervisor (I3 of A25-8-TK-SPLIT-INTERFACES-draft 1db8038e). SKELETON: seams contract and EVENTS wiring only.
// The D-frame path, gen-1 fallback, WAL delete, CB5/T-DEC, G-N1/G-N2 and hb fields land in later commits; the
// watchdog and clock-gap classification wait for the e5.4 freeze (HoQ). Seams are a PARAMETER only (T-PM, R6-C4):
// this module never imports a25-8-seams-prod.mjs and reads no env, argv, file or global for time, boot_id or memory.
import { validatePlan } from './a25-8-plan.mjs';
import { createEvents, eventsGenesis } from './a25-8-events.mjs';

export const SEAM_FNS = Object.freeze(['readBootId', 'readBtime', 'monoNs', 'wallMs', 'fsync', 'spawnPart', 'oomKillDelta', 'rss', 'heap']);
export const HOOK_POINTS = Object.freeze(['batch-start', 'before-fill', 'before-fsync', 'after-fsync', 'hb', 'seg-final', 'stop']);

export function checkSeams(seams) {
  if (!seams || typeof seams !== 'object') throw new TypeError('supervisor: seams object required (I3)');
  for (const k of SEAM_FNS) if (typeof seams[k] !== 'function') throw new TypeError(`supervisor: seam ${k} missing (I3)`);
  if (seams.hook !== undefined && typeof seams.hook !== 'function') throw new TypeError('supervisor: hook must be a function (I3)');
  const extra = Object.keys(seams).filter((k) => !SEAM_FNS.includes(k) && k !== 'hook');
  if (extra.length) throw new TypeError(`supervisor: unknown seams ${extra.join(',')} (I3 is closed)`);
  return seams;
}
// io: { events: { appendLocal, appendMirror, syncLocal, syncMirror } }; mac(bytes) -> 32-byte Buffer (keyed parent only).
export function createSupervisor(plan, runDir, seams, { io, mac, plan_digest } = {}) {
  const errs = validatePlan(plan);
  if (errs.length) throw new Error(`supervisor: plan invalid: ${errs.join(',')}`);
  if (typeof runDir !== 'string' || !runDir.startsWith('/')) throw new TypeError('supervisor: runDir must be absolute');
  checkSeams(seams);
  if (typeof mac !== 'function' || typeof plan_digest !== 'string' || !io || !io.events) throw new TypeError('supervisor: io.events, mac and plan_digest required');
  const boot_id = seams.readBootId();
  const state = { prevTag: eventsGenesis(mac, { run_id: plan.run_id, plan_digest }), seq: 0 };
  const emit = createEvents(io.events, mac, state, { boot_id, run_id: plan.run_id });
  const hook = (point, ctx) => { if (!HOOK_POINTS.includes(point)) throw new Error(`supervisor: unknown hook point ${point}`); seams.hook?.(point, ctx); };
  return Object.freeze({ plan, runDir, boot_id, emit, hook, seams, eventsState: state });
}
