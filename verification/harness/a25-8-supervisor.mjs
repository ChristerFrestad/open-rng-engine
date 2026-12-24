// A25-8 supervisor (I3 of A25-8-TK-SPLIT-INTERFACES-draft 1db8038e; main path built under t1849u, lean model).
// Frozen design: r8 4cd540e6 + e1 464b73dc + e2 701baf84 + e3 71553934 + e5 94f36426 + e5.1 d0cc4331 (K2) + e5.4
// 4f0410ad (HoQ FREEZE, F1-F3) + IMPL-NOTES N1-N6. Decisions closed in this build are listed in
// verification/harness/A25-8-BUILD-NOTES.md (B-1..B-n); none changes an outcome, a threshold, M, N, an entry or a seed.
//
// Seams are a PARAMETER only (T-PM, R6-C4, e5.4 P6 / SEC-PAUSE-3): this module never imports a25-8-seams-prod.mjs and
// reads no env, argv, global, clock or /proc file. Every timeout is on seams.monoNs (CLOCK_MONOTONIC, e5.4 P1);
// seams.wallMs is read only for the clock-gap classification and logging. The real tick interval is a plain timer
// (opts.tickMs); its length never enters a decision: decisions use the seam clock deltas.
//
// Main path per part (r8 §2): segments in order; per segment one helper spawn (A25-1 shape, fresh token); D frames are
// decoded and shape-checked into a fixed staging buffer of exactly B outcomes; walCommitThenIngest appends the batch to
// the local and mirror WAL, fdatasyncs both, and only then ingests it (accumulators, d_j midstate, payload). At the
// helper's T the segment is verified, then committed: payload fsync, checkpoint generation (tmp/fsync/rename/dirsync),
// JOURNAL line, EVENTS commit, mirror copy, then gen-2 and the WAL before gen-1's coverage are deleted (r8 §6).
import { createHash } from 'node:crypto';
import { join } from 'node:path';
import { truncateSync, linkSync, unlinkSync, writeFileSync, readFileSync, existsSync, renameSync, statSync } from 'node:fs';
import { validatePlan, memoryGate, hbGuardFields } from './a25-8-plan.mjs';
import { createEvents, eventsGenesis, verifyEvents, EventsError } from './a25-8-events.mjs';
import { walCommitThenIngest, verifyChain, genesisTag, headCheck, replay, WalError } from './a25-8-wal.mjs';
import { stopDecision, STOP_REASONS, DISCARD_CAP, SIGTERM_HANDLED_EXIT } from './a25-8-stop-decision.mjs';
import { encodeCkpt, decodeCkpt, checkBinding, checkSlice, CkptError, splitKey, zeroKeys, keyCommit, macFn, tagEq, journalGenesis, journalLine, verifyJournal, GENERATOR, EXIT_A25_8_BINDING } from './a25-8-ckpt.mjs';
import { makeIo, pairIo, IoError } from './a25-8-io.mjs';
import { Sha256 } from './sha256-resumable.mjs';
import { FrameReader, FRAME, codecFor } from './stream-frames.mjs';
import { outcomeShapeError, proofDirs } from './collector.mjs';
import { expectedWalks } from './run-plan.mjs';

export const SEAM_FNS = Object.freeze(['readBootId', 'readBtime', 'monoNs', 'wallMs', 'fsync', 'spawnPart', 'oomKillDelta', 'oomKillCount', 'rss', 'heap']);
export const HOOK_POINTS = Object.freeze(['batch-start', 'before-fill', 'before-fsync', 'after-fsync', 'hb', 'seg-final', 'stop', 'mid-consumer', 'mid-checkpoint-write', 'between-ckpt-and-journal', 'between-wal-delete-and-unlink']);
// TKL-5 (CoS 00:22): the finalize steps, in order; cx.finalize.step(point) is called after each (a test kill point).
export const FINALIZE_STEPS = Object.freeze(['composed', 'intent', 'zeroed', 'unlinked', 'signed']);
// e5.4 constants (pinned, in plan_digest) and the r5 G3 hb interval (M-A8-66: 600 s is a mutant).
export const TIMING = Object.freeze({ tick_s: 5, watch_w_s: 300, gap_g_s: 600, slack_s: 30, back_s: 1, hb_interval_s: 60 });
// M-1 (CONTROL-RESULT 88c9bb3b; CoS 2026-12-01 20:45): a boot-id-change resume is admissible only if the previous
// session's last MACed wall stamp (hb, session, resume) is newer than the new boot's btime minus this margin
// (2 hb intervals + SLACK = 150 s): a supervisor that died long before the reboot is not a reboot death. Build note B-20.
export const M1_MARGIN_S = 2 * 60 + 30;
// R18 F2 (CoS 20:15 CET; DIAG-R17; ERRATA E-R18-1): a host VM pause freezes the whole guest and CLOCK_MONOTONIC jumps
// on resume. A pause is detected ONLY from the supervisor's own tick gap (> tick_gap_s between its 5 s ticks), never
// from a child's silence, so a real helper hang still reaches watch_w_s of running time. On such a gap every in-flight
// part's silence deadline is extended by the gap and a 'pause' line is written (MACed, chained). Caps: one pause >
// single_cap_s, or cumulative pauses > cum_frac of the run's wall time once that wall time is >= cum_min_run_wall_s
// (CoS 20:30 CET amendment: before 10 h only the single cap applies; CoS 22:15 CET, E-R18-2: cum_frac 0.50, the measured
// host pause fraction was 34.8 %), set HOLD-FOR-REVIEW (never silent). A pause is
// not a 'finding' (never counts against the start-gate finding budget). Kept OUT of TIMING: TIMING is pinned in the
// plan and its digest, which this ruling leaves unchanged.
export const PAUSE_RULE = Object.freeze({ tick_gap_s: 30, single_cap_s: 3600, cum_frac: 0.50, cum_min_run_wall_s: 36000, witness_frac: 0.5, band_wall_tol_ms: 5000 });
// R17 lower finding (O-R17-5, CoS ruling R17): a 600-3600 s band gap is auto-extended only when the wall clock moved with
// the monotonic one (|wall gap - mono gap| <= band_wall_tol_ms, as a real VM pause does, DIAG-R17); otherwise case 2 review.
// R17-B: pauseWitness(a, b) may return null = the witness did not tick after the gap end within its bounded wait: a
// stall (witness 'no-tick'), not discounted.
// E-R18-3 (CoS 23:15 CET): (3) a single VM pause of G..single_cap_s (600-3600 s) is auto-extended and logged (pause line
// review_band: true), not a review; only > single_cap_s goes to e5.4 case 2 (review). (4) a tick gap is a VM pause only
// when the seams.pauseWitness 1 s heartbeat thread saw a gap covering >= witness_frac of it; otherwise it is a 'stall'
// line and is NOT discounted (silence as before; >= G still reviews). No witness seam = every gap is a stall (fail-closed).
export const C3_CAP = 4; // e5.4 P2: the 4th clock-gap line in one part sets HOLD-FOR-REVIEW
const NS = 1000000000n;

export function checkSeams(seams) {
  if (!seams || typeof seams !== 'object') throw new TypeError('supervisor: seams object required (I3)');
  for (const k of SEAM_FNS) if (typeof seams[k] !== 'function') throw new TypeError(`supervisor: seam ${k} missing (I3)`);
  if (seams.hook !== undefined && typeof seams.hook !== 'function') throw new TypeError('supervisor: hook must be a function (I3)');
  if (seams.pauseWitness !== undefined && typeof seams.pauseWitness !== 'function') throw new TypeError('supervisor: pauseWitness must be a function (E-R18-3)');
  const extra = Object.keys(seams).filter((k) => !SEAM_FNS.includes(k) && k !== 'hook' && k !== 'pauseWitness');
  if (extra.length) throw new TypeError(`supervisor: unknown seams ${extra.join(',')} (I3 is closed)`);
  return seams;
}
// io: { events: { appendLocal, appendMirror, syncLocal, syncMirror } }; mac(bytes) -> 32-byte Buffer (keyed parent only).
export function createSupervisor(plan, runDir, seams, { io, mac, plan_digest, start = null } = {}) {
  const errs = validatePlan(plan);
  if (errs.length) throw new Error(`supervisor: plan invalid: ${errs.join(',')}`);
  if (typeof runDir !== 'string' || !runDir.startsWith('/')) throw new TypeError('supervisor: runDir must be absolute');
  checkSeams(seams);
  if (typeof mac !== 'function' || typeof plan_digest !== 'string' || !io || !io.events) throw new TypeError('supervisor: io.events, mac and plan_digest required');
  const boot_id = seams.readBootId();
  const state = start ? { prevTag: start.prevTag, seq: start.seq } : { prevTag: eventsGenesis(mac, { run_id: plan.run_id, plan_digest }), seq: 0 };
  const emit = createEvents(io.events, mac, state, { boot_id, run_id: plan.run_id });
  const hook = (point, ctx) => { if (!HOOK_POINTS.includes(point)) throw new Error(`supervisor: unknown hook point ${point}`); seams.hook?.(point, ctx); };
  return Object.freeze({ plan, runDir, boot_id, emit, hook, seams, eventsState: state });
}

// ---------------- A25-8 plan ----------------
// plan = { run_id, plan_digest, counted, fault_injection, wal, workers, ...PLAN_KEYS, ...TIMING, helper,
//          streams: [{ id, rep, outcome_bytes, L, parts: [n_j], segs: [[seg lengths of part j]] }] }
export function validateA8Plan(p) {
  const errs = validatePlan(p);
  if (errs.length) return errs;
  if (typeof p.run_id !== 'string' || !/^[A-Za-z0-9._-]{1,64}$/.test(p.run_id)) errs.push('run_id');
  if (typeof p.plan_digest !== 'string' || !/^[0-9a-f]{64}$/.test(p.plan_digest)) errs.push('plan_digest');
  else if (p.plan_digest !== a8PlanDigest(p)) errs.push('plan_digest-mismatch'); // B-13
  for (const [k, v] of Object.entries(TIMING)) if (p[k] !== v) errs.push(`${k}-not-pinned`); // e5.4 constants, G > W (C1)
  if (!Number.isSafeInteger(p.workers) || p.workers < 1 || p.workers > 64) errs.push('workers');
  if (typeof p.counted !== 'boolean' || typeof p.fault_injection !== 'boolean' || typeof p.wal !== 'boolean') errs.push('flags');
  if (p.wal === false && p.counted !== false) errs.push('wal-off-only-in-uncounted'); // WAL-off exists only for the T-K grid pairs
  if (p.fault_injection === true && p.counted !== false) errs.push('fault-injection-only-in-uncounted');
  if (!Array.isArray(p.streams) || !p.streams.length) errs.push('streams');
  else for (const s of p.streams) {
    const B = p.wal_batch_outcomes[s.id];
    if (!Number.isSafeInteger(B)) errs.push(`${s.id}-no-B`); // B is plan-fixed per stream (M-A8-118)
    if (!Array.isArray(s.parts) || !Array.isArray(s.segs) || s.segs.length !== s.parts.length) { errs.push(`${s.id}-segs`); continue; }
    s.parts.forEach((n, j) => {
      const g = s.segs[j];
      if (!Array.isArray(g) || !g.length || g.some((x) => !Number.isSafeInteger(x) || x < 1 || x % s.L) || g.reduce((a, b) => a + b, 0) !== n) errs.push(`${s.id}-p${j}-segs`);
    });
  }
  return errs;
}
// Build note B-13: plan_digest covers the WHOLE A25-8 plan (streams, parts, segments, B, W, workers, the e5.4
// constants, counted, fault_injection, wal, memory keys), so every pinned key is "in plan_digest" as the design says.
const canon = (v) => (Array.isArray(v) ? `[${v.map(canon).join(',')}]` : v && typeof v === 'object' ? `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canon(v[k])}`).join(',')}}` : JSON.stringify(v));
export function a8PlanDigest(p) {
  const { plan_digest, ...rest } = p; void plan_digest;
  return createHash('sha256').update(`A25-8 plan v1\0${canon(rest)}`, 'utf8').digest('hex');
}
// S_j contiguous segments of a part, each a multiple of L (v2 §1): floor/ceil split of the part's L-units.
export function splitSegments(n, L, S) {
  if (!Number.isSafeInteger(n) || n % L || !Number.isSafeInteger(S) || S < 1 || S > n / L) throw new Error(`splitSegments: bad n=${n} L=${L} S=${S}`);
  const u = n / L, base = Math.floor(u / S), r = u % S;
  return Array.from({ length: S }, (_, i) => (base + (i < r ? 1 : 0)) * L);
}

// ---------------- layout ----------------
export function layout(runDir, mirrorDir) {
  const run = join(runDir, 'run'), m = mirrorDir;
  return Object.freeze({ run, mirror: m, ckpt: join(run, 'ckpt'), wal: join(run, 'wal'), payload: join(run, 'payload'), ctl: join(run, 'ctl'),
    mckpt: join(m, 'ckpt'), mwal: join(m, 'wal'), lock: join(run, 'LOCK'), journal: join(run, 'JOURNAL'), mjournal: join(m, 'JOURNAL'),
    events: (s) => join(run, `EVENTS.s${s}`), mevents: (s) => join(m, `EVENTS.s${s}`),
    walFile: (dir, sid, j, seg, session) => join(dir, `${sid}.p${j}.s${seg}.e${session}.wal`),
    ckptFile: (dir, sid, j, gen) => join(dir, `${sid}.p${j}.g${gen}.ckpt`) });
}
const run16 = (run_id) => createHash('sha256').update(`A25-8 run16\0${run_id}`).digest().subarray(0, 16);
const hexb = (h) => Buffer.from(h, 'hex');
const partKey = (sid, j) => `${sid}/${j}`;

// ---------------- the log: one EVENTS file per session, chained; local and mirror must agree ----------------
// Returns { lines, head: { prevTag, seq }, dropped }. The common verified prefix of local and mirror is the log; a
// line present in only one copy was never acted on (G-N1: act only after both syncs), so it is dropped and counted.
export function readLog(mac, L, run_id, plan_digest, io) {
  const lines = []; const tags = []; const droppedTails = []; let start = null; let dropped = 0; let s = 1;
  for (; io.exists(L.events(s)); s++) {
    const parse = (buf) => {
      const text = buf.toString('utf8'); const cut = text.lastIndexOf('\n') + 1;
      const whole = Buffer.from(text.slice(0, cut), 'utf8');
      return { v: verifyEvents(mac, whole, { run_id, plan_digest, start: start ?? { prevTag: eventsGenesis(mac, { run_id, plan_digest }), seq: 0 } }), torn: cut !== text.length };
    };
    const a = parse(io.read(L.events(s)));
    const b = io.exists(L.mevents(s)) ? parse(io.read(L.mevents(s))) : { v: Object.assign([], { headTag: start ? start.prevTag : eventsGenesis(mac, { run_id, plan_digest }) }), torn: false };
    const n = Math.min(a.v.length, b.v.length);
    if (Math.abs(a.v.length - b.v.length) > 1) throw new EventsError(`mirror-diverged s${s}`);
    for (let i = 0; i < n; i++) if (JSON.stringify(a.v[i]) !== JSON.stringify(b.v[i])) throw new EventsError(`mirror-mismatch s${s} line ${i}`);
    dropped += (a.v.length - n) + (b.v.length - n) + (a.torn ? 1 : 0) + (b.torn ? 1 : 0);
    // O-R7-1 (CoS 03:07): the bytes of each copy after the common prefix (one-copy lines and a torn segment) are recorded
    // by sha256 in events-tail-dropped, so a later substitution of a dropped tail is visible (closeout keylessView).
    for (const [side, f] of [['local', L.events(s)], ['mirror', L.mevents(s)]]) { const t = io.exists(f) ? eventsTail(io.read(f), n) : Buffer.alloc(0); if (t.length) droppedTails.push({ s, side, bytes: t.length, sha256: createHash('sha256').update(t).digest('hex') }); }
    const common = a.v.length === n ? a.v : b.v;
    lines.push(...common.slice(0, n));
    // re-derive the head tag of the common prefix
    const pt = start ?? { prevTag: eventsGenesis(mac, { run_id, plan_digest }), seq: 0 };
    const srcLines = io.read(L.events(s)).toString('utf8').split('\n').slice(0, n);
    for (const l of srcLines) tags.push(l.slice(l.lastIndexOf('\t') + 1)); // verified below (TKL-5 intent_ref)
    const srcBuf = srcLines.map((l) => `${l}\n`).join('');
    const vv = verifyEvents(mac, Buffer.from(srcBuf, 'utf8'), { run_id, plan_digest, start: pt });
    start = { prevTag: vv.headTag, seq: pt.seq + n };
  }
  return { lines, tags, head: start, dropped, droppedTails, nextSession: s };
}
// The bytes of an EVENTS copy after its first n lines (complete one-copy lines and a torn segment). Shared with the closeout.
export function eventsTail(buf, n) { return Buffer.from(Buffer.from(buf).toString('utf8').split('\n').slice(n).join('\n'), 'utf8'); }

// ---------------- run state from the log (no outcome-derived field is read: CB6) ----------------
export function logState(lines) {
  const st = { sessions: [], commits: new Map(), done: new Set(), holds: [], findings: [], hfr: null, c3: new Map(), discards: new Map(), reboots: new Map(),
    hb: new Map(), spawns: new Map(), commitLines: [], stops: [], consumed: new Set(), acks: new Map(), lifts: [], replayOpen: false, supExit: false, complete: false, gapSeqs: [], binding_halt: false, pauseMs: 0, firstWallMs: null };
  let cur = null;
  for (const o of lines) {
    switch (o.kind) {
      case 'session': case 'resume': cur = { session: o.session, pid: o.pid, boot_id: o.boot_id, ended: null, inflight: new Set(), lastLine: o, lastWallMs: null, oomFirst: isCount(o.oom_kill_count) ? o.oom_kill_count : null, oomLast: null }; st.sessions.push(cur); st.replayOpen = false; break;
      case 'session-end': if (cur) cur.ended = o.reason; if (o.reason === 'complete') st.complete = true; break;
      case 'spawn': st.spawns.set(partKey(o.stream, o.part), o); cur?.inflight.add(partKey(o.stream, o.part)); break;
      case 'commit': st.commits.set(partKey(o.stream, o.part), o); st.commitLines.push(o); break;
      case 'part-done': st.done.add(partKey(o.stream, o.part)); cur?.inflight.delete(partKey(o.stream, o.part)); break;
      case 'finding': st.findings.push(o); break;
      case 'hold': st.holds.push(o); break;
      case 'sup-exit': st.supExit = true; break;
      case 'key-destroyed': st.keyDestroyed = true; break;
      case 'key-destroy-intent': st.intent = o; break;
      case 'hold-for-review': st.hfr = { seqs: [...(st.hfr?.seqs ?? []), ...o.clock_gap_seqs] }; break;
      case 'hold-for-review-lift': st.hfr = null; st.lifts.push(o); break;
      case 'clock-gap': st.gapSeqs.push(o.seq); for (const k of o.parts) st.c3.set(k, (st.c3.get(k) ?? 0) + 1); break;
      case 'discard': st.discards.set(o.stream, (st.discards.get(o.stream) ?? 0) + 1); if (o.cause === 'boot-id-change') st.reboots.set(partKey(o.stream, o.part), (st.reboots.get(partKey(o.stream, o.part)) ?? 0) + 1); break;
      case 'hb': for (const p of o.parts) if (p.wal) st.hb.set(p.part, p.wal); break;
      case 'operator-stop': st.stops.push(o); break;
      case 'consumed': st.consumed.add(o.ref); break;
      case 'operator-stop-ack': st.acks.set(o.ref, o); break;
      case 'replay-start': st.replayOpen = true; break;
      case 'replay-end': st.replayOpen = false; break;
      case 'pause': if (typeof o.gap_ms === 'number' && o.gap_ms > 0) st.pauseMs += o.gap_ms; break; // R18 F2 cumulative cap
      default: break;
    }
    if (st.firstWallMs === null && (o.kind === 'session' || o.kind === 'resume') && typeof o.t_wall_ms === 'number') st.firstWallMs = o.t_wall_ms;
    if (cur) { cur.lastLine = o; if (typeof o.t_wall_ms === 'number') cur.lastWallMs = o.t_wall_ms; if (o.kind === 'session' || o.kind === 'resume' || o.kind === 'hb') cur.oomLast = isCount(o.oom_kill_count) ? o.oom_kill_count : null; }
  }
  return st;
}

// ---------------- the supervisor session ----------------
// opts: { plan, runDir, mirrorDir, keysDir, seams, key (64 B), grant { base, live(), next(), proof(child) },
//   expect { src }, helperExpect, consumersFor(stream) -> { fixed, seq }, kTests, binding, tickMs, ctl? }
// Resolves { status: 'complete' | 'hold' | 'hold-for-review' | 'stopped' | 'refused', why, session }.
// OBS-2: the derived keys of a session are zeroed on every exit path (return, refusal, throw).
export async function runSession(opts) {
  const held = [];
  try { return await runSessionKeyed(opts, held); } finally { for (const k of held) zeroKeys(k); }
}
async function runSessionKeyed(opts, held) {
  const { plan, runDir, mirrorDir, seams, key, grant, expect, helperExpect, consumersFor, kTests, binding } = opts;
  checkSeams(seams);
  const errs = validateA8Plan(plan);
  if (errs.length) throw new Error(`supervisor: A25-8 plan invalid: ${errs.join(',')}`);
  // T-PATH (r8-e4 / R-FI): the test-only injection hook is loaded only under a fault_injection:true plan (an INJ run_id).
  if (seams.hook !== undefined && plan.fault_injection !== true) throw new Error('supervisor: T-PATH: an injection hook outside a fault_injection plan');
  if (!grant || typeof grant.next !== 'function' || typeof grant.proof !== 'function' || typeof grant.live !== 'function') throw new Error('supervisor: a live evidence grant view is required (A25-1)');
  const keys = splitKey(key, plan.run_id); held.push(keys); const mac = macFn(keys.K_mac); const kc = keyCommit(key);
  const io = makeIo(seams.fsync); const L = layout(runDir, mirrorDir);
  for (const d of [L.run, L.ckpt, L.wal, L.payload, L.ctl, L.mirror, L.mckpt, L.mwal]) io.mkdir0700(d);
  const mono = () => { const v = seams.monoNs(); if (typeof v !== 'bigint') throw new Error('seam monoNs must return bigint'); return v; };
  const boot_now = seams.readBootId();
  // ---- T-RES: one supervisor per run (acquireRunLock) ----
  const lk = acquireRunLock(L.lock, boot_now);
  if (!lk.ok) return { status: 'refused', why: lk.why };
  const unlock = lk.unlock;
  try {
    return await sessionBody({ ...opts, keys, mac, kc, io, L, mono, boot_now, plan, seams, grant, expect, helperExpect, consumersFor, kTests, binding });
  } finally { unlock(); }
}

// T-RES: one supervisor per run (atomic link of a lock record; a lock of a dead or other-boot pid is stale). Exported
// for the run CLI's keyless close-out check (L-R5-3), which takes the same lock before any keyless mutation.
// Returns { ok: true, unlock } or { ok: false, why: 'alive' | 'lock-race' }.
export function acquireRunLock(lockPath, boot_now) {
  const lockRec = JSON.stringify({ pid: process.pid, boot_id: boot_now });
  const tmpLock = `${lockPath}.${process.pid}`;
  writeFileSync(tmpLock, lockRec);
  let locked = false;
  for (let i = 0; i < 2 && !locked; i++) {
    try { linkSync(tmpLock, lockPath); locked = true; } catch (e) {
      if (e.code !== 'EEXIST') { unlinkSync(tmpLock); throw e; }
      let raw = null, old = null; try { raw = readFileSync(lockPath, 'utf8'); old = JSON.parse(raw); } catch { /* torn lock record */ }
      // L-2: EPERM from kill(pid, 0) means the pid exists (another uid): alive. Only ESRCH is dead.
      let alive = false; if (old && old.boot_id === boot_now) { try { process.kill(old.pid, 0); alive = true; } catch (k) { alive = k.code === 'EPERM'; } }
      if (alive) { unlinkSync(tmpLock); return { ok: false, why: 'alive' }; }
      // L-2: take over a stale lock by an atomic rename to a private name, then check that what was renamed is the
      // record judged stale. If another starter replaced it in between, put it back and refuse (never steal a live lock).
      const grabbed = `${lockPath}.stale.${process.pid}`;
      try { renameSync(lockPath, grabbed); } catch (r) { if (r.code === 'ENOENT') continue; throw r; }
      let now = null; try { now = readFileSync(grabbed, 'utf8'); } catch { now = null; }
      if (now !== raw) { try { linkSync(grabbed, lockPath); } catch { /* a third starter holds it */ } unlinkSync(grabbed); unlinkSync(tmpLock); return { ok: false, why: 'lock-race' }; }
      unlinkSync(grabbed);
    }
  }
  unlinkSync(tmpLock);
  if (!locked) return { ok: false, why: 'lock-race' };
  return { ok: true, unlock: () => { try { unlinkSync(lockPath); } catch { /* gone */ } } };
}

async function sessionBody(cx) {
  const { plan, seams, io, L, mac, mono, boot_now } = cx;
  // obs-1 (CONTROL-RESULT-6): an EVENTS log that does not verify at session start (MAC, chain, mirror) is tagged so the
  // CLI names it (HOLD events-mac-invalid / events-invalid); nothing has been written in this session yet.
  let log; try { log = readLog(mac, L, plan.run_id, plan.plan_digest, io); } catch (e) { if (e instanceof EventsError) e.atRead = true; throw e; }
  const ls = logState(log.lines);
  const session = log.nextSession;
  const evLocal = io.openAppend(L.events(session)), evMirror = io.openAppend(L.mevents(session));
  const sup = createSupervisor(plan, cx.runDir, seams, { io: { events: pairIo(evLocal, evMirror) }, mac, plan_digest: plan.plan_digest, start: log.head });
  const jr = readJournal(cx, ls);
  const ctx = { ...cx, tickMs: cx.tickMs, sup, session, ls, jr, emit: sup.emit, hook: sup.hook, live: new Map(), parts: new Map(), held: new Set(), hfr: ls.hfr, haltRun: null,
    spawnSeq: 0, stopReq: null, metrics: { fsync_ns: [], seg: [], replay: [] }, reviewTicks: 0, c3: new Map(ls.c3), discards: new Map(ls.discards),
    pause: { cum_ms: ls.pauseMs, run_start_wall_ms: ls.firstWallMs ?? seams.wallMs() } };
  const emit = (ev) => sup.emit(ev);
  cx.onCtx?.(ctx);
  const closeAll = () => { try { evLocal.close(); evMirror.close(); } catch { /* closing */ } jr.close?.(); };
  try {
    if (log.dropped) emit({ kind: 'events-tail-dropped', count: log.dropped, tails: log.droppedTails });
    // K1/K2 (round 3) + TKL-5 (CoS 00:22): a complete run is finalized once, in this order:
    //   compose (final verify, composition.json once) -> MACed key-destroy-intent {key_commit, composition_sha256, key
    //   dev/ino}, fsynced local + mirror -> zero-overwrite + fsync, unlink + dir fsync -> MACed key-destroyed with
    //   intent_ref {seq, tag} (the key is still in memory to MAC it) -> session-end finalized.
    // A resume that finds the intent with the key file intact (the CLI's keyless pre-check) redoes the destroy and
    // signs key-destroyed against the existing intent; the composition must equal the intent's. Key gone after the
    // intent: the CLI writes the unsigned marker (verification/ops/a25-8-closeout.mjs) and never opens a session.
    if (ls.complete && cx.finalize && !ls.keyDestroyed) {
      const fin = cx.finalize;
      if (typeof fin.compose !== 'function' || typeof fin.destroy !== 'function' || typeof fin.keyId !== 'function') throw new TypeError('supervisor: finalize must be { compose, keyId, destroy }');
      const step = (p) => fin.step?.(p);
      emit({ kind: 'session', session, pid: process.pid, boot_id: boot_now, btime: seams.readBtime(), oom_kill_count: oomCount(seams), cause: 'finalize', t_wall_ms: seams.wallMs() });
      // M-C (CoS 23:35): a thrown finalize is a HOLD finalize-failed with its cause (never a sup-exit); the finalize
      // branch runs before the sticky-hold check, so every later resume retries it once the operator fixed the cause.
      let comp = null;
      try {
        comp = await fin.compose();
        if (!comp || typeof comp.composition_sha256 !== 'string') throw new Error('compose returned no composition');
        step('composed');
        let intent;
        if (ls.intent) {
          if (ls.intent.composition_sha256 !== comp.composition_sha256) throw new Error('composition differs from the signed key-destroy-intent');
          if (ls.intent.key_commit !== cx.kc) throw new Error('key differs from the signed key-destroy-intent');
          const i = log.lines.indexOf(ls.intent);
          intent = { seq: ls.intent.seq, tag: log.tags[i] };
        } else {
          const id = fin.keyId();
          const o = emit({ kind: 'key-destroy-intent', key_commit: cx.kc, composition_sha256: comp.composition_sha256, key_dev: id.dev, key_ino: id.ino, t_wall_ms: seams.wallMs() });
          intent = { seq: o.seq, tag: sup.eventsState.prevTag.toString('hex') };
        }
        step('intent');
        if (fin.destroy((p) => step(p)) !== true) throw new Error('key not destroyed');
        step('unlinked');
        emit({ kind: 'key-destroyed', key_commit: cx.kc, composition_sha256: comp.composition_sha256, intent_ref: intent, t_wall_ms: seams.wallMs() });
      } catch (e) {
        holdRun(ctx, 'finalize-failed', { why: String(e && e.message || e).slice(0, 200) }); emit({ kind: 'session-end', reason: 'hold' });
        return { status: 'hold', why: 'finalize-failed', session };
      }
      step('signed');
      emit({ kind: 'session-end', reason: 'finalized' });
      return { status: 'finalized', session, composition_sha256: comp.composition_sha256 };
    }
    if (ls.complete) { emit({ kind: 'refused', why: 'run-complete' }); return { status: 'refused', why: 'complete', session }; }
    // T-RES: resume during HOLD (or after a sup-exit, a 97 halt or a FINDING) starts nothing.
    if (ls.holds.length || ls.findings.length || ls.supExit) { emit({ kind: 'refused', why: 'hold', session }); return { status: 'hold', why: 'sticky-hold', session }; }
    // Classify the end of the previous session (J1, K2, N6). A previous session that did not end cleanly is a stop.
    const prev = ls.sessions.at(-1) ?? null;
    let cause = 'start';
    const inflight = prev && prev.ended === null ? [...prev.inflight].filter((k) => !ls.done.has(k)) : [];
    if (prev && prev.ended === null) {
      const r = classifyPrevious(ctx, prev, inflight);
      if (r.verdict === 'HOLD') {
        emit({ kind: 'session', session, pid: process.pid, boot_id: boot_now, btime: seams.readBtime(), oom_kill_count: oomCount(seams), cause: 'resume-refused', t_wall_ms: seams.wallMs() });
        holdRun(ctx, r.reason, { prev_session: prev.session });
        return { status: 'hold', why: r.reason, session };
      }
      cause = r.reason;
      emit({ kind: 'resume', session, pid: process.pid, boot_id: boot_now, btime: seams.readBtime(), oom_kill_count: oomCount(seams), cause, prev_session: prev.session, t_wall_ms: seams.wallMs() });
      if (r.consume) emit({ kind: 'consumed', ref: r.consume });
      for (const k of inflight) { const [sid, j] = splitKey2(k); const sp = ls.spawns.get(k); emit({ kind: 'discard', stream: sid, part: j, seg: sp ? sp.seg : null, cause, unseen: 'bound', boot_ids: [prev.boot_id, boot_now] }); ctx.discards.set(sid, (ctx.discards.get(sid) ?? 0) + 1); }
    } else {
      emit({ kind: 'session', session, pid: process.pid, boot_id: boot_now, btime: seams.readBtime(), oom_kill_count: oomCount(seams), cause: prev ? 'continue' : 'start', t_wall_ms: seams.wallMs() });
    }
    // Lift requests waiting in ctl/ are honoured before any part starts (P7).
    processLifts(ctx);
    if (ctx.hfr) { emit({ kind: 'refused', why: 'hold-for-review', session }); emit({ kind: 'session-end', reason: 'hold-for-review' }); return { status: 'hold-for-review', session }; }
    // Build part runtimes; restore every part that has a checkpoint or WAL (in-flight first).
    const queue = [];
    for (const s of plan.streams) {
      const consumers = await cx.consumersFor(s);
      s.parts.forEach((n, j) => { const k = partKey(s.id, j); if (!ls.done.has(k)) queue.push({ s, j, n, consumers, inflight: inflight.includes(k) || ls.commits.has(k) || ls.spawns.has(k) }); });
    }
    queue.sort((a, b) => (b.inflight - a.inflight) || (b.n - a.n)); // in-flight first, then longest-first (CPO-R120)
    if (queue.some((q) => q.inflight)) emit({ kind: 'replay-start', parts: queue.filter((q) => q.inflight).map((q) => partKey(q.s.id, q.j)) });
    for (const q of queue) {
      const p = newPart(ctx, q);
      if (q.inflight) { const t0 = mono(); restorePart(ctx, p); const t1 = mono(); const rm = { part: p.key, ns: String(t1 - t0), t0_mono_ns: String(t0), t1_mono_ns: String(t1), batches: p.replayed }; ctx.metrics.replay.push(rm); if (plan.tk) emit({ kind: 'tk-sample', sample: 'replay', ...rm }); }
      ctx.parts.set(p.key, p);
    }
    if (queue.some((q) => q.inflight)) emit({ kind: 'replay-end' });
    return await schedule(ctx, queue.map((q) => ctx.parts.get(partKey(q.s.id, q.j))));
  } catch (e) {
    if (e instanceof CkptError && e.code === EXIT_A25_8_BINDING) { try { emit({ kind: 'finding', cause: `binding-97 ${e.why}`, stream: null, part: null, seg: null, wal_head: null }); emit({ kind: 'hold', cause: 'binding-97' }); } catch { /* fail closed */ } return { status: 'hold', why: `97 ${e.why}`, session }; }
    // A checkpoint (96 with no usable generation), WAL, I/O or integrity failure during restore or scheduling is a
    // FINDING + sticky HOLD (never restart-0, r8 §5); anything else is a sup-exit and is rethrown (also sticky).
    if (e instanceof CkptError || e instanceof WalError || e instanceof IoError || e instanceof IntegrityError) {
      try { holdRun(ctx, `${e.constructor.name}-${e.code ?? ''} ${String(e.why ?? e.message).slice(0, 200)}`, {}); emit({ kind: 'session-end', reason: 'hold' }); } catch { /* EVENTS failed: fail closed, the next session sees no session-end */ }
      return { status: 'hold', why: String(e.why ?? e.message), session };
    }
    try { emit({ kind: 'sup-exit', cause: String(e && e.message || e).slice(0, 300) }); } catch { /* EVENTS failed: the next session sees no session-end */ }
    throw e;
  } finally { for (const p of ctx.parts.values()) p.close(); closeAll(); }
}
const splitKey2 = (k) => { const i = k.lastIndexOf('/'); return [k.slice(0, i), Number(k.slice(i + 1))]; };

// M-B (CoS 21:55): the previous supervisor's death never gets oom_kill 0 by default. Every session/resume/hb line
// records the cgroup's absolute oom_kill count (null if unknown). Same boot: window = count now - count at the
// previous session's start. Boot change: the counter restarted, so the window is the recorded one (last - first
// line of the previous session); the gap from its last line to the reboot is the named residual (B-26). Any
// unknown, missing or decreasing count gives null, which stopDecision HOLDs (oom-kill-increase).
const isCount = (x) => Number.isSafeInteger(x) && x >= 0;
function oomCount(seams) { try { const v = seams.oomKillCount(); return isCount(v) ? v : null; } catch { return null; } }
export function prevOomWindow(ctx, prev, boot_now) {
  const a = prev.oomFirst, b = prev.oomLast;
  if (!isCount(a) || !isCount(b) || b < a) return null;
  if (prev.boot_id !== boot_now) return b - a;
  const now = oomCount(ctx.seams);
  return now !== null && now >= b ? now - a : null;
}

function classifyPrevious(ctx, prev, inflight) {
  const { ls, boot_now, plan } = ctx;
  if (ls.replayOpen) return { verdict: 'HOLD', reason: 're-death-during-replay' };
  // M-1 (B-20): a boot_id change admits the death only if the previous session was alive shortly before this boot.
  if (prev.boot_id !== boot_now) {
    const bootMs = ctx.seams.readBtime() * 1000;
    if (typeof prev.lastWallMs !== 'number' || prev.lastWallMs < bootMs - M1_MARGIN_S * 1000) return { verdict: 'HOLD', reason: 'death-before-reboot' };
  }
  // The supervisor death record (N6): a handled SIGTERM is evidenced only by a MACed ack line naming an operator-stop.
  const stopLine = ls.stops.filter((s) => s.target_role === 'supervisor' && s.session_idx === prev.session && !ls.consumed.has(s.ref)).at(-1) ?? null;
  const ack = stopLine ? ls.acks.get(stopLine.ref) ?? null : null;
  let worst = { verdict: 'RESUME', reason: 'no-inflight' };
  const keys = inflight.length ? inflight : [null];
  for (const k of keys) {
    const sid = k ? splitKey2(k)[0] : null;
    const rec = {
      boot_id_prev: prev.boot_id, boot_id_now: boot_now, during_replay: false,
      cap_counters: { discarded_segments_after: (sid ? ctx.discards.get(sid) ?? 0 : 0) + 1, reboots_part_after: (k ? ls.reboots.get(k) ?? 0 : 0) + (prev.boot_id !== boot_now ? 1 : 0) },
      death: { role: 'supervisor', pid: prev.pid, session_idx: prev.session, signal: null, exit_code: ack ? SIGTERM_HANDLED_EXIT : null, t_death_mono_ns: ack ? BigInt(ack.t_mono_ns) : 0n,
        boot_id: ack ? ack.boot_id : prev.lastLine.boot_id, supexit_or_exception_line: ls.supExit, oom_kill_delta_window: prevOomWindow(ctx, prev, boot_now), sigterm_ack: ack !== null },
      stop: stopLine ? { ref: stopLine.ref, target_role: stopLine.target_role, target_pid: stopLine.target_pid, session_idx: stopLine.session_idx, reason: stopLine.reason,
        t_line_mono_ns: BigInt(stopLine.t_line_mono_ns), boot_id: stopLine.boot_id, consumed: ls.consumed.has(stopLine.ref), mac_ok: true } : null,
    };
    const d = stopDecision(rec, { operator_stop_window_s: plan.operator_stop_window_s });
    if (d.verdict === 'HOLD') return d;
    worst = d;
  }
  return worst;
}

function holdRun(ctx, cause, extra = {}) {
  ctx.emit({ kind: 'finding', cause, stream: extra.stream ?? null, part: extra.part ?? null, seg: extra.seg ?? null, wal_head: extra.wal_head ?? null, ...extra });
  ctx.emit({ kind: 'hold', cause, stream: extra.stream ?? null, part: extra.part ?? null });
  if (extra.stream) ctx.held.add(extra.stream); else ctx.haltRun = cause;
}

// ---------------- JOURNAL ----------------
function readJournal(cx, ls) {
  const { io, L, mac, plan } = cx;
  const buf = io.exists(L.journal) ? io.read(L.journal) : Buffer.alloc(0);
  const mbuf = io.exists(L.mjournal) ? io.read(L.mjournal) : Buffer.alloc(0);
  // A JOURNAL line is acted on only after both syncs; a line in one copy only (crash between) is not a generation.
  const cut = (b) => { const t = b.toString('utf8'); return Buffer.from(t.slice(0, t.lastIndexOf('\n') + 1), 'utf8'); };
  const a = verifyJournal(mac, cut(buf), plan.run_id, plan.plan_digest), b = verifyJournal(mac, cut(mbuf), plan.run_id, plan.plan_digest);
  const n = Math.min(a.lines.length, b.lines.length);
  for (let i = 0; i < n; i++) if (JSON.stringify(a.lines[i]) !== JSON.stringify(b.lines[i])) throw new CkptError(96, 'journal-mirror-mismatch');
  const lines = a.lines.slice(0, n);
  const prefix = (t) => Buffer.from(t.toString('utf8').split('\n').slice(0, n).map((l) => `${l}\n`).join(''), 'utf8');
  const head = verifyJournal(mac, prefix(buf), plan.run_id, plan.plan_digest).prevTag;
  // Continue in a fresh JOURNAL generation file per session would complicate readers; instead the JOURNAL is appended
  // only after the common prefix is whole on both copies. A one-sided tail is a crash artefact: refuse to append after it.
  const tornLocal = a.lines.length !== n || cut(buf).length !== buf.length, tornMirror = b.lines.length !== n || cut(mbuf).length !== mbuf.length;
  let state = { prevTag: head, seq: n };
  let hl = null, hm = null;
  const ensure = () => {
    if (tornLocal || tornMirror) throw new CkptError(96, 'journal-tail-one-sided'); // r8: integrity -> HOLD + FINDING
    if (!hl) { hl = io.openAppend(L.journal); hm = io.openAppend(L.mjournal); }
  };
  return {
    lines, byPart: (k) => lines.filter((l) => l.part_key === k),
    append(obj) { ensure(); const { line, tag } = journalLine(mac, state.prevTag, { seq: state.seq, ...obj }); hl.append(line); hm.append(line); hl.sync(); hm.sync(); state = { prevTag: tag, seq: state.seq + 1 }; },
    close() { if (hl) { hl.close(); hm.close(); } },
  };
}

// ---------------- parts ----------------
function newPart(ctx, q) {
  const { s, j, consumers } = q;
  const kRep = ctx.kTests.find((k) => k.id === s.rep);
  const codec = codecFor(kRep);
  if (codec.bytes !== s.outcome_bytes) throw new Error(`${s.id}: codec ${codec.bytes} B != plan ${s.outcome_bytes} B`);
  const segs = s.segs[j]; const segStart = []; let acc = 0; for (const g of segs) { segStart.push(acc); acc += g; }
  const segEnds = segs.map((g, i) => segStart[i] + g);
  const off = s.parts.slice(0, j).reduce((a, b) => a + b, 0);
  const accs = consumers.fixed.map((c) => c.create());
  const accArrays = accs.map((a) => Object.entries(a).filter(([, v]) => ArrayBuffer.isView(v)));
  accArrays.forEach((arr, x) => { if (!arr.length) throw new Error(`${s.id}: accumulator ${consumers.fixed[x].id} has no fixed typed-array state (CB3; v2 §2)`); });
  const p = {
    key: partKey(s.id, j), s, j, n: s.parts[j], segs, segStart, segEnds, off, kRep, codec, consumers, accs, accArrays,
    win: consumers.fixed.map((c) => ({ c, buf: [] })), sha: new Sha256(), k: 0, ingested: 0, segsDone: 0, gen: 0,
    genTag: ctx.mac(Buffer.from(`A25-8 gen0\0${ctx.plan.run_id}\0${s.id}\0${j}`, 'utf8')),
    counters: { gate_calls_sum: 0, walks_sum: 0, segs: [] }, payload: null, payloadPath: null, status: 'pending', inflight: null, replayed: 0,
    close() { if (this.payload) { try { this.payload.close(); } catch { /* closing */ } this.payload = null; } },
  };
  if (consumers.seq.length) { p.payloadPath = join(ctx.L.payload, `${s.id}.p${j}.payload`); }
  p.ingest = (vals, bytes) => {
    const midAt = vals.length ? Math.max(1, Math.ceil(vals.length / 2)) : 0;
    for (let i = 0; i < vals.length; i++) {
      const call = p.off + p.ingested + i;
      for (let x = 0; x < p.win.length; x++) {
        const { c, buf } = p.win[x];
        if (Math.floor(call / c.w) >= c.M) continue;
        buf.push(vals[i]);
        if (buf.length === c.w) { p.accs[x].add(buf); buf.length = 0; }
      }
      if (i + 1 === midAt) ctx.hook('mid-consumer', { part: p.key, ingested: p.ingested + i + 1, batch: vals.length });
    }
    p.sha.update(bytes);
    if (p.payloadPath) { if (!p.payload) p.payload = ctx.io.openAppend(p.payloadPath); p.payload.append(bytes); }
    p.ingested += vals.length;
  };
  return p;
}
const accLens = (p) => p.accArrays.flatMap((arr, x) => arr.map(([prop, v]) => [`acc:${x}:${prop}`, v.byteLength]));

function ckptHeader(ctx, p, gen) {
  return { v: 2, run_id: ctx.plan.run_id, plan_digest: ctx.plan.plan_digest, binding: ctx.binding, key_commit: ctx.kc, slice: { stream: p.s.id, j: p.j },
    gen, k: p.k, segs_done: p.segsDone, payload_len: p.payloadPath ? p.k * p.s.outcome_bytes : 0, generator: GENERATOR, events_seq: ctx.sup.eventsState.seq, session: ctx.session };
}
function ckptBlobs(p) {
  const blobs = [{ id: 'sha', bytes: Buffer.from(p.sha.exportState()) }, { id: 'counters', bytes: Buffer.from(JSON.stringify(p.counters), 'utf8') }];
  p.accArrays.forEach((arr, x) => arr.forEach(([prop, v]) => blobs.push({ id: `acc:${x}:${prop}`, bytes: Buffer.from(v.buffer, v.byteOffset, v.byteLength) })));
  return blobs;
}

// Segment commit (v2 §3 write order + r8 §6 retirement).
function commitSegment(ctx, p, rec) {
  const { io, L, emit } = ctx;
  if (p.win.some(({ buf }) => buf.length)) throw new IntegrityError('a window straddles the segment end');
  if (p.payload) p.payload.sync(); // step 1
  p.k = p.segEnds[p.segsDone]; p.segsDone += 1;
  if (p.ingested !== p.k) throw new IntegrityError(`ingested ${p.ingested} != segment end ${p.k}`);
  p.counters.segs.push(rec); p.counters.gate_calls_sum += rec.gate_calls; p.counters.walks_sum += rec.walks;
  const gen = p.gen + 1;
  const bytes = encodeCkpt(ckptHeader(ctx, p, gen), ckptBlobs(p), ctx.keys);
  const tag = bytes.subarray(bytes.length - 32);
  const file = L.ckptFile(L.ckpt, p.s.id, p.j, gen);
  io.writeAtomic(file, bytes, { mid: () => ctx.hook('mid-checkpoint-write', { part: p.key, seg: p.segsDone - 1, gen }) }); // step 2
  const ckpt_sha256 = createHash('sha256').update(bytes).digest('hex');
  ctx.hook('between-ckpt-and-journal', { part: p.key, seg: p.segsDone - 1, gen });
  ctx.jr.append({ part_key: p.key, gen, k: p.k, ckpt_sha256, ckpt_tag: tag.toString('hex') }); // step 3
  emit({ kind: 'commit', stream: p.s.id, part: p.j, seg: p.segsDone - 1, gen, k: p.k, ckpt_sha256, ckpt_tag: tag.toString('hex'), seg_record: rec }); // step 4
  io.writeAtomic(L.ckptFile(L.mckpt, p.s.id, p.j, gen), bytes); // step 5: mirror
  if (!io.read(L.ckptFile(L.mckpt, p.s.id, p.j, gen)).equals(bytes)) throw new IntegrityError('mirror checkpoint differs');
  // step 6: keep gen and gen-1; WAL is kept from gen-1's coverage on (r8 §6 1-3; M-A8-95/96/97).
  for (const d of [L.ckpt, L.mckpt]) { const old = L.ckptFile(d, p.s.id, p.j, gen - 2); if (gen - 2 >= 1 && io.exists(old)) io.unlink(old); }
  const delSeg = p.segsDone - 2; // the segment covered by gen-1 is still needed; the one before it lies before gen-1's coverage
  if (delSeg >= 0) {
    const files = io.list(L.wal).filter((f) => f.startsWith(`${p.s.id}.p${p.j}.s${delSeg}.e`));
    if (files.length) {
      emit({ kind: 'wal-delete', stream: p.s.id, part: p.j, seg: delSeg, files });
      ctx.hook('between-wal-delete-and-unlink', { part: p.key, seg: delSeg, files: files.length });
      for (const f of files) { io.unlink(join(L.wal, f)); if (io.exists(join(L.mwal, f))) io.unlink(join(L.mwal, f)); }
    }
  }
  p.gen = gen; p.genTag = Buffer.from(tag);
  ctx.hook('seg-final', { part: p.key, seg: p.segsDone - 1, gen });
}
class IntegrityError extends Error {}

// Restore (r8 §7): checkpoint gen (or gen-1 after 96), then replay every verified WAL record after it, then the part
// continues from the journaled head with fresh entropy. Replay draws nothing and emits no outcome data.
function restorePart(ctx, p) {
  const { io, L, ls, jr, emit } = ctx;
  const jl = jr.byPart(p.key);
  const evCommit = ls.commits.get(p.key) ?? null;
  // Rollback guard (v2 §3 step 4): the JOURNAL may not be behind the last MACed commit.
  if (evCommit && (!jl.length || jl.at(-1).gen < evCommit.gen)) throw holdErr('rollback-guard', p);
  let base = null, fellBack = false;
  for (let i = jl.length - 1; i >= Math.max(0, jl.length - 2); i--) {
    try { base = loadGen(ctx, p, jl[i]); break; } catch (e) {
      if (e instanceof CkptError && e.code === EXIT_A25_8_BINDING) throw e;
      emit({ kind: 'gen-fallback', stream: p.s.id, part: p.j, gen: jl[i].gen, why: e.why ?? String(e.message) });
      fellBack = true;
    }
  }
  if (!base && jl.length >= 2) throw holdErr('both-generations-corrupt', p);
  if (base) {
    const { header, blobs, line } = base;
    p.sha = Sha256.fromState(new Uint8Array(blobs.get('sha')));
    p.counters = JSON.parse(blobs.get('counters').toString('utf8'));
    p.accArrays.forEach((arr, x) => arr.forEach(([prop, v]) => { const b = blobs.get(`acc:${x}:${prop}`); Buffer.from(v.buffer, v.byteOffset, v.byteLength).set(b); }));
    p.k = header.k; p.ingested = header.k; p.segsDone = header.segs_done; p.gen = jl.at(-1).gen; p.genTag = hexb(line.ckpt_tag);
  } else { p.gen = jl.length ? jl.at(-1).gen : 0; }
  // L-4: the payload must hold at least the checkpointed prefix; it is only ever shortened, never zero-extended.
  if (p.payloadPath) { const why = restorePayload(p.payloadPath, p.k * p.s.outcome_bytes); if (why) throw holdErr(why, p); }
  // Replay: after a gen-1 fallback the segment that gen covered is replayed in full and re-committed as a new
  // generation from its MACed commit record. A fully journaled segment with no commit record (death after the last
  // fsync, before T was verified) has no attestation and no continuation: HOLD + FINDING (build note B-6).
  while (p.segsDone < p.segs.length) {
    const seg = p.segsDone;
    const r = replaySegment(ctx, p, seg);
    if (r.journaled === p.segs[seg]) {
      const rec = findSegRecord(ctx, p, seg);
      if (!rec) throw holdErr('fully-journaled-segment-without-T', p);
      commitSegment(ctx, p, rec);
      continue;
    }
    p.inflight = { seg, ...r };
    break;
  }
  if (p.segsDone === p.segs.length) p.status = 'committed-all';
}
// L-4: a resumed part's payload file must exist and hold at least need = k·outcome_bytes bytes; a longer file (bytes
// past the checkpoint, from the WAL tail being replayed) is shortened to need. Never zero-extended. Returns null when
// usable, else the HOLD cause. need 0 (nothing checkpointed yet) accepts a missing file.
export function restorePayload(path, need) {
  let have = -1; try { have = statSync(path).size; } catch (e) { if (e.code !== 'ENOENT') throw e; }
  if (need > 0 && have < need) return `payload-short ${have} < ${need}`;
  if (have > need) truncateSync(path, need);
  return null;
}
function holdErr(cause, p) { const e = new IntegrityError(cause); e.hold = { cause, stream: p.s.id, part: p.j }; return e; }
function findSegRecord(ctx, p, seg) {
  // the MACed commit lines of this part (EVENTS) carry every committed seg_record
  let rec = null;
  for (const o of ctx.ls.commitLines) if (o.stream === p.s.id && o.part === p.j && o.seg === seg) rec = o.seg_record;
  return rec;
}
function loadGen(ctx, p, line) {
  const { io, L } = ctx;
  const file = L.ckptFile(L.ckpt, p.s.id, p.j, line.gen);
  if (!io.exists(file)) throw new CkptError(96, 'missing');
  const buf = io.read(file);
  if (createHash('sha256').update(buf).digest('hex') !== line.ckpt_sha256) throw new CkptError(96, 'journal-sha');
  const d = decodeCkpt(buf, ctx.keys);
  checkBinding(d.header, { run_id: ctx.plan.run_id, plan_digest: ctx.plan.plan_digest, key_commit: ctx.kc, binding: ctx.binding });
  checkSlice(d.header, d.blobs, { stream: p.s.id, j: p.j, segEnds: p.segEnds, outcome_bytes: p.s.outcome_bytes, payload: !!p.payloadPath, accLens: accLens(p) });
  if (d.header.gen !== line.gen || d.header.k !== line.k) throw new CkptError(96, 'journal-gen-k');
  return { header: d.header, blobs: d.blobs, line };
}
// SUP93 (CoS 03:01): the WAL genesis anchor of segment seg >= 1 is the tag of the FIRST journaled generation at the
// segment's start k = segEnds[seg-1] (a MAC-chained JOURNAL line), not the part's current genTag. A gen-1 fallback
// re-commits that boundary as a new generation with a new tag (fresh session, fresh iv); WAL of the next segment that was
// written before the crash is anchored to the original generation and must still verify, and every later spawn of the
// segment uses the same anchor, so all WAL files of one segment share one genesis. Without a fallback there is one line
// per k and this equals p.genTag. jr.lines is the session-start snapshot; a line appended in this session is only the
// first for its k when the snapshot has none, and then p.genTag is that line's tag. seg 0 keeps the gen0 anchor.
function walGenTag(ctx, p, seg) {
  if (seg === 0) return ctx.mac(Buffer.from(`A25-8 gen0\0${ctx.plan.run_id}\0${p.s.id}\0${p.j}`, 'utf8'));
  const k = p.segEnds[seg - 1];
  const first = ctx.jr.byPart(p.key).find((l) => l.k === k);
  return first ? hexb(first.ckpt_tag) : p.genTag;
}
// Verify every WAL file of (part, seg) in session order: local and mirror chains, common prefix only, torn tail logged,
// head check against the last MACed hb head (W4). Ingest the records after p.ingested. Returns { journaled, prevTag, batch }.
function replaySegment(ctx, p, seg) {
  const { io, L, mac, plan, emit } = ctx;
  const B = plan.wal_batch_outcomes[p.s.id];
  const files = io.list(L.wal).filter((f) => f.startsWith(`${p.s.id}.p${p.j}.s${seg}.e`)).sort((a, b) => Number(a.split('.e').at(-1).slice(0, -4)) - Number(b.split('.e').at(-1).slice(0, -4)));
  let prev = genesisTag(mac, { run_id: run16(plan.run_id), part: p.j, seg, gen_tag: walGenTag(ctx, p, seg), plan_digest: hexb(plan.plan_digest) });
  let journaled = 0, batch = 0;
  for (const f of files) {
    const expect = { run_id: run16(plan.run_id), part: p.j, seg, B, outcome_bytes: p.s.outcome_bytes, seg_outcomes: p.segs[seg], genesis: prev, start_batch: batch, start_idx: journaled };
    const a = verifyChain(mac, io.read(join(L.wal, f)), expect);
    const b = io.exists(join(L.mwal, f)) ? verifyChain(mac, io.read(join(L.mwal, f)), expect) : { records: [] };
    const n = Math.min(a.records.length, b.records.length);
    if (a.records.length - n > 1 || b.records.length - n > 1) throw new WalError(99, 'mirror-diverged');
    if (a.torn || b.torn || a.records.length !== b.records.length) emit({ kind: 'wal-torn-tail', stream: p.s.id, part: p.j, seg, file: f, dropped_records: Math.abs(a.records.length - b.records.length) + (a.torn ? 1 : 0) + (b.torn ? 1 : 0) });
    const recs = a.records.slice(0, n);
    for (let i = 0; i < n; i++) if (!tagEq(recs[i].tag, b.records[i].tag)) throw new WalError(99, 'mirror-record-mismatch');
    const segIngested = p.ingested - p.segStart[seg];
    replay(recs, segIngested, (h, bytes) => {
      const vals = []; for (let i = 0; i < h.count; i++) vals.push(p.codec.decode(bytes, i * p.s.outcome_bytes));
      p.ingest(vals, bytes); p.replayed += 1;
    });
    if (n) { prev = recs[n - 1].tag; journaled = recs[n - 1].hdr.first_outcome_idx + recs[n - 1].hdr.count; batch = recs[n - 1].hdr.batch + 1; }
  }
  const hb = ctx.ls.hb.get(p.key);
  if (hb && hb.seg === seg) headCheck({ batch: batch - 1, tag: prev, journaled }, { batch: hb.batch, tag: hexb(hb.tag) }, 0); // M-A8-104b
  return { journaled, prevTag: prev, batch };
}

// ---------------- scheduling, ticks, hb, clock-gap, watchdog ----------------
async function schedule(ctx, parts) {
  const { plan, emit, mono, seams } = ctx;
  let lastMono = mono(), lastWall = seams.wallMs(), lastHb = lastMono;
  { const fs = seams.pauseWitness && typeof seams.pauseWitness.forkSeq === 'function' ? seams.pauseWitness.forkSeq : null; ctx.forkSeq0 = fs ? fs() : undefined; } // R18-A finding 3 baseline
  const pending = parts.filter((p) => p.status !== 'committed-all');
  for (const p of parts) if (p.status === 'committed-all') { try { finishPart(ctx, p); } catch (e) { onPartError(ctx, p, e); } }
  const running = new Set();
  let stopped = false; let tickErr = null;
  const canStart = () => !ctx.haltRun && !ctx.hfr && !ctx.stopReq;
  await new Promise((resolve) => {
    const startMore = () => {
      while (canStart() && running.size < plan.workers && pending.length) {
        const p = pending.shift();
        if (ctx.held.has(p.s.id)) continue;
        running.add(p);
        runPart(ctx, p).catch((e) => onPartError(ctx, p, e)).finally(() => { running.delete(p); if (!running.size && (!pending.length || !canStart())) { stopped = true; resolve(); } else startMore(); });
      }
      if (!running.size) { stopped = true; resolve(); }
    };
    const tick = () => {
      if (stopped) return;
      try {
        const m = mono(), w = seams.wallMs();
        const dm = m - lastMono, dw = w - lastWall;
        lastMono = m; lastWall = w;
        classifyTick(ctx, dm, dw, m, w);
        if (m - lastHb >= BigInt(plan.hb_interval_s) * NS) { writeHb(ctx, m); lastHb = m; }
        processCtl(ctx);
      } catch (e) { tickErr = e; }
      if (tickErr) { ctx.haltRun = ctx.haltRun ?? 'tick-error'; for (const l of ctx.live.values()) { l.timedOut = true; l.child.kill('SIGKILL'); } }
      if (!stopped) setTimeout(tick, ctx.tickMs ?? plan.tick_s * 1000).unref?.();
    };
    setTimeout(tick, ctx.tickMs ?? plan.tick_s * 1000);
    startMore();
  });
  if (tickErr) throw tickErr;
  if (ctx.stopReq?.role === 'supervisor') return { status: 'stopped', session: ctx.session, ref: ctx.stopReq.ref };
  if (ctx.haltRun || ctx.held.size) { emit({ kind: 'session-end', reason: 'hold' }); return { status: 'hold', why: ctx.haltRun ?? [...ctx.held].join(','), session: ctx.session }; }
  if (ctx.hfr) { emit({ kind: 'session-end', reason: 'hold-for-review' }); return { status: 'hold-for-review', session: ctx.session }; }
  const left = parts.filter((p) => p.status !== 'done');
  if (left.length) { emit({ kind: 'session-end', reason: 'stopped-parts', parts: left.map((p) => p.key) }); return { status: 'stopped', session: ctx.session, parts: left.map((p) => p.key) }; }
  emit({ kind: 'session-end', reason: 'complete' });
  return { status: 'complete', session: ctx.session, metrics: ctx.metrics };
}

function onPartError(ctx, p, e) {
  const h = e && e.hold ? e.hold : { cause: e instanceof IntegrityError ? `integrity: ${e.message}` : e instanceof WalError ? `wal-${e.code} ${e.why}` : e instanceof IoError ? `io ${e.op} ${e.code ?? ''}` : e instanceof EventsError ? `events ${e.why}` : e instanceof CkptError ? `ckpt-${e.code} ${e.why}` : `exception ${String(e && e.message || e).slice(0, 200)}`, stream: p.s.id, part: p.j };
  p.status = 'hold';
  if (e instanceof EventsError) { ctx.haltRun = h.cause; throw e; } // cannot write the FINDING line: the run halts without session-end
  if (e instanceof CkptError && e.code === EXIT_A25_8_BINDING) { holdRun(ctx, `binding-97 ${e.why}`); return; }
  holdRun(ctx, h.cause, { stream: p.s.id, part: p.j, seg: p.segsDone });
}

function finishPart(ctx, p) {
  if (ctx.plan.counted && p.counters.gate_calls_sum < ctx.helperExpect.part_floor) throw new IntegrityError(`part gate calls ${p.counters.gate_calls_sum} below the part floor ${ctx.helperExpect.part_floor} (A25-4b; M-A8-10)`);
  ctx.emit({ kind: 'part-done', stream: p.s.id, part: p.j, k: p.k, gen: p.gen });
  p.status = 'done'; p.close();
}

async function runPart(ctx, p) {
  p.status = 'running';
  while (p.segsDone < p.segs.length) {
    if (ctx.haltRun || ctx.held.has(p.s.id) || ctx.stopReq) { p.status = 'paused'; return; }
    if (ctx.hfr) { p.status = 'paused'; return; } // e5.4 P2 case 2: the current segment may commit; nothing new starts
    const seg = p.segsDone;
    const c = p.inflight && p.inflight.seg === seg ? p.inflight.journaled : 0;
    const res = await spawnSegment(ctx, p, seg, c);
    if (res !== 'ok') { p.status = res; return; }
    p.inflight = null;
  }
  finishPart(ctx, p);
}

// CoS ruling R17-D (2026-12-03 01:30 CET): in T-K plans every committed segment ends with a final hb line for its part,
// written while the part is still live, so exposureFromHb counts the running time after the last periodic hb (it was
// lost: up to hb_interval_s per segment). final: true; no 'hb' hook (the injection offsets on the hb hook are unchanged);
// the periodic hb cadence is unchanged.
function writeFinalHb(ctx, p, m) { writePartHb(ctx, p, m, 'final'); }
// R18-A finding 2 (CoS 02:55 CET): the same one-part hb with start: true when a T-K part-segment's helper becomes live (its
// spawn line); with the R17-D final hb the counted exposure spans the segment's whole live time.
function writePartHb(ctx, p, m, flag) {
  const l = ctx.live.get(p.key);
  const parts = [{ part: p.key, helper_live: !!l, seg: p.segsDone, k: p.k, gen: p.gen, wal: l && l.wal && l.wal.batch > 0 ? { seg: l.seg, batch: l.wal.batch - 1, tag: l.wal.prevTag.toString('hex') } : null }];
  const r = ctx.seams.rss();
  ctx.emit({ kind: 'hb', session: ctx.session, t_mono_ns: String(m), t_wall_ms: ctx.seams.wallMs(), oom_kill_count: oomCount(ctx.seams), parts, [flag]: true, ...hbGuardFields(true, r.vmhwm_kb) });
}
function writeHb(ctx, m) {
  const parts = [];
  for (const p of ctx.parts.values()) if (p.status === 'running' || ctx.live.has(p.key)) {
    const l = ctx.live.get(p.key);
    parts.push({ part: p.key, helper_live: !!l, seg: p.segsDone, k: p.k, gen: p.gen, wal: l && l.wal && l.wal.batch > 0 ? { seg: l.seg, batch: l.wal.batch - 1, tag: l.wal.prevTag.toString('hex') } : null });
  }
  const r = ctx.seams.rss();
  ctx.emit({ kind: 'hb', session: ctx.session, t_mono_ns: String(m), t_wall_ms: ctx.seams.wallMs(), oom_kill_count: oomCount(ctx.seams), parts, ...hbGuardFields(true, r.vmhwm_kb) });
  ctx.hook('hb', { parts: parts.length });
}

// e5.4 P2 (first match wins), P3 (a gap is never a stop), P4, C3, SEC-PAUSE-1/2/4.
export function classifyTick(ctx, dm, dw, m, w = ctx.seams.wallMs()) {
  const { plan } = ctx;
  const G = BigInt(plan.gap_g_s) * NS, SLACK = BigInt(plan.slack_s) * NS, W = BigInt(plan.watch_w_s) * NS;
  const liveKeys = [...ctx.live.keys()];
  const gapLine = (cls) => {
    const parts = liveKeys.length ? liveKeys : [...ctx.parts.values()].filter((p) => p.status === 'running').map((p) => p.key);
    const o = ctx.emit({ kind: 'clock-gap', mono_delta_ms: String(dm / 1000000n), wall_delta_ms: String(dw), class: cls, t_mono_ns: String(m), parts,
      wal_heads: parts.map((k) => { const l = ctx.live.get(k); return l && l.wal ? { part: k, seg: l.seg, batch: l.wal.batch - 1 } : { part: k }; }) });
    const capped = [];
    for (const k of parts) { const n = (ctx.c3.get(k) ?? 0) + 1; ctx.c3.set(k, n); if (n >= C3_CAP) capped.push(k); }
    return { seq: o.seq, capped };
  };
  if (dm < 0n) { holdRun(ctx, 'clock-mono-back', { mono_delta_ns: String(dm) }); killLive(ctx); return 'mono-back'; } // case 1 (C2; M-A8-169)
  const SINGLE = BigInt(PAUSE_RULE.single_cap_s) * NS;
  if (dm > BigInt(PAUSE_RULE.tick_gap_s) * NS) { // R18 F2 / E-R18-3: before case 2/4
    let wallOk = Math.abs(Number(dw) - Number(dm / 1000000n)) <= PAUSE_RULE.band_wall_tol_ms; // O-R17-5
    // R18-A finding 3 (CoS 02:55 CET): a VM fork inside a pause >= G moves the wall clock past the monotonic one; a wall
    // EXCESS explained by a new kmsg fork line (sequence number above the last one seen) is tolerated and logged.
    ctx.forkTolerated = false;
    const fs = ctx.seams.pauseWitness && typeof ctx.seams.pauseWitness.forkSeq === 'function' ? ctx.seams.pauseWitness.forkSeq : null;
    if (!wallOk && dm >= G && Number(dw) > Number(dm / 1000000n) && fs) {
      const s = fs(); if (s != null && ctx.forkSeq0 !== undefined && (ctx.forkSeq0 === null || s > ctx.forkSeq0)) { wallOk = true; ctx.forkTolerated = { fork_seq: s, prev_fork_seq: ctx.forkSeq0 }; }
      if (s != null) ctx.forkSeq0 = s;
    }
    const pz = pauseTick(ctx, dm, dw, m, w, dm <= SINGLE && (dm < G || wallOk));
    if (pz.kind === 'pause' && dm >= G && dm <= SINGLE && wallOk) { evaluateTimeouts(ctx, m, W); return 'pause-band'; } // E-R18-3 (3): auto-extended, no review
  }
  if (dm >= G) { // case 2: review. Log before act (SEC-PAUSE-4), then re-arm, no timeout evaluation on this tick.
    const g = gapLine('review');
    for (const l of ctx.live.values()) l.lastMono = m; // re-arm (M-A8-166)
    ctx.reviewTicks += 1;
    setHfr(ctx, [g.seq], `review clock-gap seq ${g.seq}`);
    return 'review';
  }
  if (dm <= SLACK && (dw > plan.gap_g_s * 1000 || dw < -plan.back_s * 1000)) { // case 3: pure pause, log-only (SEC-PAUSE-1)
    const g = gapLine('pure');
    if (g.capped.length) setHfr(ctx, [g.seq], `C3 cap: ${g.capped.join(',')} reached ${C3_CAP} clock-gap lines`);
    evaluateTimeouts(ctx, m, W);
    return 'pure';
  }
  evaluateTimeouts(ctx, m, W); // case 4 (fail-closed band C1)
  return 'ordinary';
}
// R18 F2: the supervisor's own tick gap. Log before act (SEC-PAUSE-4): the 'pause' line is written, then every live
// helper's silence deadline moves by the gap (never past now, so the frozen time is discounted, not credited twice).
// For dm >= G case 2 still runs unchanged after this (review clock-gap, re-arm, HOLD-FOR-REVIEW): extend=false here,
// and the cap (recorded on the line) is carried by case 2's HOLD-FOR-REVIEW, which this tick always sets.
export function pauseTick(ctx, dm, dw, m, w, extend) {
  const gapMs = Number(dm / 1000000n);
  // E-R18-3 (4): the witness (own-thread 1 s heartbeat) must have seen this gap, else it is a supervisor stall
  const wf = ctx.seams && ctx.seams.pauseWitness; const wit = wf ? wf(m - dm, m) : null;
  const vm = typeof wit === 'number' && wit >= PAUSE_RULE.witness_frac * gapMs;
  if (!vm) {
    const o = ctx.emit({ kind: 'stall', session: ctx.session, start_mono_ns: String(m - dm), end_mono_ns: String(m), gap_ms: gapMs, start_wall_ms: w - dw, end_wall_ms: w,
      wall_gap_ms: dw, t_wall_ms: w, witness_gap_ms: wit, witness: !wf ? 'no-witness' : wit === null ? 'no-tick' : 'no-matching-gap', parts: [...ctx.live.keys()] });
    return { ...o, kind: 'stall' };
  }
  const ps = ctx.pause ?? (ctx.pause = { cum_ms: 0, run_start_wall_ms: null });
  if (ps.run_start_wall_ms === null) ps.run_start_wall_ms = w - dw;
  const cum = ps.cum_ms + gapMs, runWall = Math.max(0, w - ps.run_start_wall_ms);
  const cap = gapMs > PAUSE_RULE.single_cap_s * 1000 ? 'single'
    : runWall >= PAUSE_RULE.cum_min_run_wall_s * 1000 && cum > PAUSE_RULE.cum_frac * runWall ? 'cumulative' : null; // CoS 20:30: 10 h floor
  const parts = [...ctx.live.keys()];
  const wiv = typeof wf.within === 'function' ? wf.within(m - dm, m).map(([s, e]) => [String(s), String(e)]) : null; // R17-C
  const o = ctx.emit({ kind: 'pause', session: ctx.session, start_mono_ns: String(m - dm), end_mono_ns: String(m), gap_ms: gapMs,
    start_wall_ms: w - dw, end_wall_ms: w, wall_gap_ms: dw, t_wall_ms: w, parts, extended: extend ? parts : [], cum_pause_ms: cum, run_wall_ms: runWall, cap,
    review_band: dm >= BigInt(TIMING.gap_g_s) * NS && extend, witness_gap_ms: wit, witness_intervals: wiv, wall_agrees: Math.abs(Number(dw) - gapMs) <= PAUSE_RULE.band_wall_tol_ms, ...(ctx.forkTolerated ? { fork_tolerated: ctx.forkTolerated } : {}) });
  ps.cum_ms = cum;
  if (extend) for (const l of ctx.live.values()) { const t = l.lastMono + dm; l.lastMono = t < m ? t : m; }
  if (cap && extend) setHfr(ctx, [o.seq], `pause cap ${cap}`);
  return { ...o, kind: 'pause' };
}
function setHfr(ctx, seqs, why) {
  const all = [...(ctx.hfr?.seqs ?? []), ...seqs];
  ctx.emit({ kind: 'hold-for-review', clock_gap_seqs: seqs, why: why ?? 'hold-for-review' });
  ctx.hfr = { seqs: all };
}
function evaluateTimeouts(ctx, m, W) {
  for (const l of [...ctx.live.values()]) if (m - l.lastMono > W && !l.timedOut) {
    l.timedOut = true;
    holdRun(ctx, 'watchdog-timeout', { stream: l.p.s.id, part: l.p.j, seg: l.seg, wal_head: l.wal ? l.wal.batch - 1 : null });
    l.child.kill('SIGKILL');
  }
}
function killLive(ctx) { for (const l of ctx.live.values()) { l.timedOut = true; l.child.kill('SIGKILL'); } }

// ---------------- control requests (ctl/): operator stop (K2, N2, N6) and HOLD-FOR-REVIEW lift (P7, F3) ----------------
export function processCtl(ctx) {
  const { io, L } = ctx;
  for (const f of io.list(L.ctl).filter((x) => x.startsWith('stop-') && x.endsWith('.json')).sort()) {
    let req; try { req = JSON.parse(io.read(join(L.ctl, f)).toString('utf8')); } catch { req = null; }
    io.unlink(join(L.ctl, f));
    if (!req || !STOP_REASONS.includes(req.reason) || !['supervisor', 'helper'].includes(req.target_role)) { ctx.emit({ kind: 'refused', why: 'operator-stop-request-invalid', file: f }); continue; }
    let target_pid = process.pid;
    let l = null;
    if (req.target_role === 'helper') { l = ctx.live.get(req.part) ?? null; if (!l) { ctx.emit({ kind: 'refused', why: 'operator-stop-no-such-helper', part: req.part ?? null }); continue; } target_pid = l.child.pid; }
    const ref = `${ctx.session}-${f.slice(5, -5)}`;
    // N2: MACed, appended and fdatasync'd (local and mirror) BEFORE the signal is sent.
    ctx.emit({ kind: 'operator-stop', ref, target_role: req.target_role, target_pid, session_idx: ctx.session, reason: req.reason, t_line_mono_ns: String(ctx.mono()), part: req.part ?? null });
    ctx.opStops = [...(ctx.opStops ?? []), { ref, target_role: req.target_role, target_pid, session_idx: ctx.session, reason: req.reason, t_line_mono_ns: ctx.mono(), boot_id: ctx.sup.boot_id, consumed: false }];
    if (req.target_role === 'helper') l.child.kill('SIGTERM');
    else { ctx.stopReq = { role: 'supervisor', ref }; ctx.hook('stop', { ref }); process.kill(process.pid, 'SIGTERM'); } // the signal after the line (N2); the CLI handler acks and exits 143 (N6)
  }
  processLifts(ctx);
}
// The CLI calls this from its SIGTERM handler after an operator-stop for the supervisor (N6): ack line, kill helpers,
// and the process exits with exactly 143.
export function supervisorSigterm(ctx) {
  const ref = ctx.stopReq?.ref ?? null;
  if (!ref) return null; // a SIGTERM without a line: no ack, the process dies by the signal and resume HOLDs (M-A8-152d)
  ctx.emit({ kind: 'operator-stop-ack', ref, t_mono_ns: String(ctx.mono()) });
  killLive(ctx);
  return SIGTERM_HANDLED_EXIT;
}
function processLifts(ctx) {
  const { io, L } = ctx;
  for (const f of io.list(L.ctl).filter((x) => x.startsWith('lift-') && x.endsWith('.json')).sort()) {
    let req; try { req = JSON.parse(io.read(join(L.ctl, f)).toString('utf8')); } catch { req = null; }
    io.unlink(join(L.ctl, f));
    const fail = (why) => ctx.emit({ kind: 'refused', why: `lift ${why}`, file: f });
    if (!ctx.hfr) { fail('no-hold-for-review'); continue; }
    if (!req || typeof req.ruling_path !== 'string' || !req.ruling_path.startsWith('/') || !/^[0-9a-f]{64}$/.test(String(req.ruling_sha256)) || !Array.isArray(req.clock_gap_seqs)) { fail('malformed'); continue; }
    if (!existsSync(req.ruling_path) || createHash('sha256').update(readFileSync(req.ruling_path)).digest('hex') !== req.ruling_sha256) { fail('ruling-sha'); continue; } // F3
    const want = [...ctx.hfr.seqs].sort((a, b) => a - b), got = [...req.clock_gap_seqs].sort((a, b) => a - b);
    if (want.length !== got.length || want.some((v, i) => v !== got[i])) { fail('clock-gap-seqs'); continue; } // F3: exactly the hold's seqs
    ctx.emit({ kind: 'hold-for-review-lift', ruling_sha256: req.ruling_sha256, part: req.part ?? null, clock_gap_seqs: want });
    ctx.hfr = null; // a lift never clears a FINDING or sticky HOLD and never resets C3 (ctx.c3 is untouched)
  }
}

// ---------------- one helper spawn for (part, segment) from journaled offset c ----------------
function spawnSegment(ctx, p, seg, c) {
  const { plan, seams, grant, mac, io, L, emit, mono } = ctx;
  const B = plan.wal_batch_outcomes[p.s.id];
  const segLen = p.segs[seg], calls = segLen - c;
  if (calls < 1) throw new IntegrityError('nothing to spawn');
  if (c % B) throw new IntegrityError('journaled head not at a batch boundary');
  if (!grant.live()) throw new IntegrityError('evidence grant is not live (A25-1)');
  const token = grant.next();
  if (typeof token !== 'string' || !token.startsWith(`${grant.base}#`) || (ctx.tokens ??= new Set()).has(token)) throw new IntegrityError('spawn token is not fresh (A25-1; M-A8-12)');
  ctx.tokens.add(token);
  const spawnIdx = ++ctx.spawnSeq;
  const from = p.off + p.segStart[seg] + c;
  const prevSpawn = c > 0 ? (ctx.ls.spawns.get(p.key) ?? null) : null;
  const wal = plan.wal ? {
    run_id: run16(plan.run_id), part: p.j, seg, session: ctx.session, batch: c / B, next: c, outcome_bytes: p.s.outcome_bytes, expectCount: Math.min(B, segLen - c),
    prevTag: c > 0 ? p.inflight.prevTag : genesisTag(mac, { run_id: run16(plan.run_id), part: p.j, seg, gen_tag: walGenTag(ctx, p, seg), plan_digest: hexb(plan.plan_digest) }),
  } : null;
  let walIo = null;
  if (wal) walIo = pairIo(io.openAppend(L.walFile(L.wal, p.s.id, p.j, seg, ctx.session)), io.openAppend(L.walFile(L.mwal, p.s.id, p.j, seg, ctx.session)));
  const child = seams.spawnPart(p.s, p.j, calls, token, { seg, from, session: ctx.session });
  // R11 (CoS 11:13 item 1): the proof is read after 'close' (grant.proof below): keep its dir now, release it in a
  // finally around the close-handler body (pass, void, HOLD, binding halt, throw).
  const PD = proofDirs(); PD?.keep(child);
  const t0 = mono();
  const l = { p, child, seg, wal, lastMono: t0, spawnMono: t0, timedOut: false, token };
  ctx.live.set(p.key, l);
  const reader = new FrameReader(); const segHash = createHash('sha256');
  const staging = Buffer.allocUnsafe(B * p.s.outcome_bytes); let sFill = 0; let vals = [];
  let H = null, T = null, voidWhy = null, count = 0, lostStaged = 0;
  const hx = ctx.helperExpect;
  const fail = (why) => { if (!voidWhy) voidWhy = why; };
  const fsyncSamples = []; const fsyncEnds = []; // R17-A: per-batch end time, so a pause excludes only the batch it hit
  let finalPending = false;
  const batchSize = () => (wal ? wal.expectCount : Math.min(B, segLen - (count - sFill / p.s.outcome_bytes)));
  const commitBatch = () => {
    const bytes = Buffer.from(staging.subarray(0, sFill));
    const g = memoryGate(plan, seams.heap(), seams.rss().vmhwm_kb * 1024); // e5 J2: at every batch boundary
    if (g) throw new IntegrityError(`memory gate: ${g}`);
    ctx.hook('batch-start', { part: p.key, seg });
    if (wal) {
      let tf = 0n;
      const wio = { appendLocal: walIo.appendLocal, appendMirror: walIo.appendMirror,
        syncLocal: () => { tf = mono(); walIo.syncLocal(); }, syncMirror: () => { walIo.syncMirror(); const te = mono(); fsyncSamples.push(String(te - tf)); fsyncEnds.push(String(te)); },
        ingest: (h, b) => p.ingest(vals, b),
        // WAL injection points onto the closed I4 hook set: between append and fsync, and between fsync and ingest.
        hook: (pt, h) => { if (pt === 'before-fsync') ctx.hook('before-fsync', { part: p.key, seg, batch: h.batch }); else if (pt === 'before-ingest') ctx.hook('after-fsync', { part: p.key, seg, batch: h.batch }); } };
      walCommitThenIngest(wio, mac, wal, bytes);
      wal.expectCount = Math.min(B, segLen - wal.next);
    } else p.ingest(vals, bytes);
    sFill = 0; vals = [];
  };
  return new Promise((resolve) => {
    let settled = false;
    const done = (r) => { if (!settled) { settled = true; ctx.live.delete(p.key); try { walIo?.close(); } catch { /* closing */ } resolve(r); } };
    child.stdio[3].on('data', (chunk) => {
      l.lastMono = mono();
      if (voidWhy) return;
      try {
        for (const f of reader.push(chunk)) {
          if (f.type === FRAME.H) {
            if (H) { fail('second H frame'); break; }
            H = f.json;
            if (H.run_id !== plan.run_id || H.stream !== p.s.id || H.rep !== p.s.rep) { fail('H names another run, stream or entry'); break; }
            if (H.j !== p.j || H.calls !== calls) { fail(`H j/calls ${H.j}/${H.calls} differ from the plan ${p.j}/${calls}`); break; }
            if (H.src_before !== ctx.expect.src.sha256) { fail('H src_before differs from srcDigest_before'); break; }
            const man = new Map(ctx.expect.src.list);
            if (!Array.isArray(H.loaded) || !H.loaded.some(([q]) => q === 'src/index.ts')) { fail('H has no load-hook digest of src/index.ts (D22-4)'); break; }
            if (H.loaded.some(([q, s]) => man.get(q) !== s)) { fail('src file as loaded differs from srcDigest_before (D22-4)'); break; }
            const b = H.backstop;
            if (!b || b.mode !== hx.mode || b.sample_k !== hx.sample_k || b.first_walk !== hx.first_walk || b.part_floor !== hx.part_floor || b.backstop_sha256 !== hx.backstop_sha256) { fail('H helper state differs from the plan (A25-1/A25-4)'); break; }
            if (b.grant !== token) { fail('H grant is not this spawn\'s token (A25-1)'); break; }
            if (H.gate_leak_check !== true) { fail('H gate leak check did not run (A25-3)'); break; }
            // e1 E5 (a): a continuation's H must match the crashed attempt's H (src_before and manifest): else 97.
            if (prevSpawn && prevSpawn.seg === seg && (prevSpawn.src_before !== H.src_before || prevSpawn.manifest_sha256 !== (hx.manifest_sha256 ?? null))) { const e = new CkptError(EXIT_A25_8_BINDING, 'continuation H differs from the prefix H (e1 E5 a)'); fail(e.message); l.bindErr = e; break; }
            emit({ kind: 'spawn', stream: p.s.id, part: p.j, seg, session: ctx.session, spawn: spawnIdx, from_c: c, calls, token, src_before: H.src_before, manifest_sha256: hx.manifest_sha256 ?? null, pid: child.pid });
            if (plan.tk) writePartHb(ctx, p, mono(), 'start'); // R18-A finding 2: the running time before the first periodic hb is counted
            continue;
          }
          if (f.type === FRAME.D) {
            if (!H || T) { fail('D frame outside H..T'); break; }
            const b = f.payload, ob = p.s.outcome_bytes;
            if (!b.length || b.length % ob) { fail('D payload not whole outcomes'); break; }
            segHash.update(b);
            for (let i = 0; i < b.length / ob; i++) {
              if (count >= calls) { fail(`more than ${calls} outcomes`); break; }
              if (sFill === 0) ctx.hook('before-fill', { part: p.key, seg });
              let v; try { v = p.codec.decode(b, i * ob); } catch (e) { fail(e.message); break; }
              const bad = outcomeShapeError(p.kRep, v); if (bad) { fail(`outcome ${count}: ${bad}`); break; }
              b.copy(staging, sFill, i * ob, (i + 1) * ob); sFill += ob; vals.push(v); count += 1;
              // Build note B-6: the segment's final batch stays in staging until T is verified, so a death between the
              // last WAL fsync and T can never leave a fully journaled segment without its T (it is lost staging instead).
              if (sFill / ob === batchSize()) { if (count === calls) finalPending = true; else commitBatch(); }
            }
            if (voidWhy) break;
            continue;
          }
          if (T) { fail('second T frame'); break; }
          T = f.json;
        }
      } catch (e) { if (e && e.hold) { l.holdErr = e; } fail(e instanceof WalError ? `wal-${e.code} ${e.why}` : e instanceof IoError ? `io ${e.op} ${e.code ?? ''}` : e instanceof EventsError ? `events ${e.why}` : e instanceof IntegrityError ? e.message : `exception ${e && e.message}`); l.exc = e; }
      if (voidWhy) child.kill('SIGKILL');
    });
    child.on('error', (e) => fail(`spawn error ${e.message}`));
    const onClose = (code, signal) => {
      const clean = code === 0 && !signal;
      if (clean && !voidWhy) { try { reader.end(); } catch (e) { fail(e.message); } } // a killed helper may leave a partial frame
      lostStaged = sFill / p.s.outcome_bytes;
      ctx.metrics.fsync_ns.push(...fsyncSamples.map((ns) => ({ part: p.key, seg, ns, t0_mono_ns: String(t0) })));
      if (l.timedOut) return done('hold'); // FINDING already written (watchdog timeout, mono-back or tick error)
      if (l.bindErr) { holdRun(ctx, `binding-97 ${l.bindErr.why}`); return done('hold'); }
      if (l.exc instanceof EventsError) { ctx.haltRun = 'events'; return done('hold'); }
      if (voidWhy) { holdRun(ctx, `integrity: ${voidWhy}`, { stream: p.s.id, part: p.j, seg }); return done('hold'); } // protocol/IO/WAL void found while reading
      if (clean) {
        const pr = grant.proof(child);
        const proofOk = pr && typeof pr === 'object' && !pr.invalid && pr.token === token && pr.preload_sha256 === hx.backstop_sha256 && pr.pid === child.pid
          && (hx.manifest_sha256 == null || pr.manifest_sha256 === hx.manifest_sha256);
        const a = T && T.a25;
        if (!proofOk) fail('helper did not prove the backstop preload (A25-1)');
        else if (!H || !T) fail('no H or T frame');
        else if (count !== calls || T.count !== count) fail(`count ${count}/${T.count} != ${calls}`);
        else if (T.payload_sha256 !== segHash.digest('hex')) fail('trailer digest differs from the launcher digest');
        else if (T.src_after !== ctx.expect.src.sha256) fail('src changed during the segment (srcDigest_after)');
        else if (sFill && !(finalPending && sFill / p.s.outcome_bytes === batchSize())) fail('staging not empty at T');
        else if (!a || !Number.isSafeInteger(a.gate_calls) || a.gate_calls <= hx.first_walk) fail('segment gate calls not above first_walk (R-2; M-A8-24)');
        else if (a.walks !== expectedWalks(a.gate_calls, hx) || a.walks < 1) fail('segment walks differ from expectedWalks (R-2)');
        if (voidWhy) { holdRun(ctx, `integrity: ${voidWhy}`, { stream: p.s.id, part: p.j, seg }); return done('hold'); }
        const rec = { seg, from: p.segStart[seg], to: p.segStart[seg] + segLen, continued: c > 0,
          attempts: [...(c > 0 ? [{ prefix_calls: c, prev_spawn: prevSpawn ? { session: prevSpawn.session, spawn: prevSpawn.spawn } : null }] : []), { session: ctx.session, spawn: spawnIdx, token, calls }],
          gate_calls: a.gate_calls, walks: a.walks, seg_sha256: T.payload_sha256, proof_ok: true };
        try {
          if (finalPending) { commitBatch(); finalPending = false; }
          commitSegment(ctx, p, rec);
          const wf = wal ? L.walFile(L.wal, p.s.id, p.j, seg, ctx.session) : null;
          const t1 = mono();
          const sm = { part: p.key, seg, t0_mono_ns: String(t0), t1_mono_ns: String(t1), wall_ns: String(t1 - t0), wal: plan.wal, wal_bytes: wf && ctx.io.exists(wf) ? ctx.io.read(wf).length : 0, mirror_wal_bytes: wf && ctx.io.exists(L.walFile(L.mwal, p.s.id, p.j, seg, ctx.session)) ? ctx.io.read(L.walFile(L.mwal, p.s.id, p.j, seg, ctx.session)).length : 0, vmhwm_kb: seams.rss().vmhwm_kb, ckpt_write: true };
          ctx.metrics.seg.push(sm);
          // T-K samples (only in T-K plans): one MACed EVENTS line per committed segment with its fdatasync latencies.
          // Exclusion is per segment: a segment whose [t0, t1] overlaps a review tick interval is excluded (B-8).
          // R18-A finding 1 (CoS 02:55 CET): every witness-ring gap (> 2.5 s) inside the segment, pause line or not
          const pw = seams.pauseWitness; const wg = pw && typeof pw.within === 'function' ? pw.within(t0, t1).map(([a, b]) => [String(a), String(b)]) : null;
          if (plan.tk) emit({ kind: 'tk-sample', sample: 'segment', ...sm, fsync_ns: fsyncSamples.slice(), fsync_end_ns: fsyncEnds.slice(), witness_gaps: wg });
          if (plan.tk) writeFinalHb(ctx, p, t1); // R17-D: the partial final minute of the part's running time is counted
          return done('ok');
        } catch (e) { onPartError(ctx, p, e); return done('hold'); }
      }
      // A helper death with the supervisor alive: classify (J1, K2, N6). OOM evidence is read through the seam.
      const now = mono();
      const stop = (ctx.opStops ?? []).filter((s) => s.target_role === 'helper' && s.target_pid === child.pid).at(-1) ?? null;
      const rec = { boot_id_prev: ctx.sup.boot_id, boot_id_now: seams.readBootId(), during_replay: false,
        cap_counters: { discarded_segments_after: (ctx.discards.get(p.s.id) ?? 0) + 1, reboots_part_after: 0 },
        death: { role: 'helper', pid: child.pid, session_idx: ctx.session, signal: signal ?? null, exit_code: signal ? null : code, t_death_mono_ns: now, boot_id: seams.readBootId(),
          supexit_or_exception_line: false, oom_kill_delta_window: seams.oomKillDelta({ pid: child.pid, since_mono_ns: t0, until_mono_ns: now }), sigterm_ack: false },
        stop: stop ? { ...stop, consumed: stop.consumed === true, mac_ok: true } : null };
      const d = stopDecision(rec, { operator_stop_window_s: plan.operator_stop_window_s });
      if (d.verdict === 'HOLD') { holdRun(ctx, d.reason, { stream: p.s.id, part: p.j, seg, wal_head: wal ? wal.batch - 1 : null, lost_staged_calls: lostStaged, helper_signal: signal ?? null, helper_exit_code: signal ? null : code }); return done('hold'); } // L-R3-4: the death manner is recorded
      if (stop) stop.consumed = true;
      emit({ kind: 'consumed', ref: d.consume });
      emit({ kind: 'discard', stream: p.s.id, part: p.j, seg, cause: d.reason, journaled: wal ? wal.next : null, unseen: 'exact', unseen_calls: lostStaged, boot_ids: [ctx.sup.boot_id] });
      ctx.discards.set(p.s.id, (ctx.discards.get(p.s.id) ?? 0) + 1);
      p.inflight = wal ? { seg, journaled: wal.next, prevTag: wal.prevTag, batch: wal.batch } : null;
      return done('stopped'); // never automatic: the part continues only in a new session (e2 N1)
    };
    child.on('close', (code, signal) => { try { onClose(code, signal); } finally { PD?.release(child); } });
  });
}

// ---------------- final state and composition (D22-8: only after every part is done) ----------------
// Reads each part's last JOURNAL generation (verified, bound) and returns { parts: { key: { d, k, accs: [[id, Buffer]], counters } } }.
// Accumulator state is never read before composition (T-L "inspect is refused before composition"): refused unless the
// log has session-end complete.
export function readFinalState({ plan, runDir, mirrorDir, key, binding, fsync, consumersFor, kTests }) {
  const keys = splitKey(key, plan.run_id); const mac = macFn(keys.K_mac); const io = makeIo(fsync); const L = layout(runDir, mirrorDir);
  let jl;
  try {
    const log = readLog(mac, L, plan.run_id, plan.plan_digest, io);
    if (!logState(log.lines).complete) throw new Error('A25-8: final state refused before the run is complete (D22-8)');
    jl = verifyJournal(mac, io.read(L.journal), plan.run_id, plan.plan_digest).lines;
  } catch (e) { zeroKeys(keys); throw e; }
  const out = {};
  return (async () => { try {
    for (const s of plan.streams) {
      const consumers = await consumersFor(s);
      for (let j = 0; j < s.parts.length; j++) {
        const k = partKey(s.id, j); const line = jl.filter((l) => l.part_key === k).at(-1);
        const buf = io.read(L.ckptFile(L.ckpt, s.id, j, line.gen));
        if (createHash('sha256').update(buf).digest('hex') !== line.ckpt_sha256) throw new CkptError(96, 'final journal sha');
        const d = decodeCkpt(buf, keys);
        checkBinding(d.header, { run_id: plan.run_id, plan_digest: plan.plan_digest, key_commit: keyCommit(key), binding });
        if (d.header.k !== s.parts[j]) throw new Error(`${k}: final k ${d.header.k} != n_j ${s.parts[j]}`);
        const accs = consumers.fixed.map((c) => c.create());
        accs.forEach((a, x) => Object.entries(a).filter(([, v]) => ArrayBuffer.isView(v)).forEach(([prop, v]) => Buffer.from(v.buffer, v.byteOffset, v.byteLength).set(d.blobs.get(`acc:${x}:${prop}`))));
        out[k] = { d: Sha256.fromState(new Uint8Array(d.blobs.get('sha'))).hex(), k: d.header.k, accs, counters: JSON.parse(d.blobs.get('counters').toString('utf8')) };
      }
      const N = s.parts.length;
      const dj = Array.from({ length: N }, (_, j) => out[partKey(s.id, j)].d);
      const stats = {};
      consumers.fixed.forEach((c, x) => { const m = c.create(); for (let j = 0; j < N; j++) m.merge(out[partKey(s.id, j)].accs[x]); stats[c.id] = c.finish(m); });
      out[s.id] = { d: dj, digest: createHash('sha256').update(`${s.id}\n${plan.run_id}\n${s.parts.join(',')}\n${dj.join('\n')}`).digest('hex'), statistics: stats };
    }
    void kTests;
    return out;
  } finally { zeroKeys(keys); } })(); // OBS-2
}
