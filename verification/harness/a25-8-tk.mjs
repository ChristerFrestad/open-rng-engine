// A25-8 T-K runner (t1849u build) for the frozen prereg 697dfdaf (O3) + sizing 19474f05 + HoQ R-FI ef3d9327.
// Builds the COUNT plan (grid pairs, then fill rounds in a plan_digest-seeded order), the INJ list, the stop rule
// (measured non-injection hb part-hours >= H_REF_TARGET AND every n_min row met; k_ref is never read for stopping),
// the metrics report with review-tick exclusions (e5.4 P5; M-A8-171/173), k_ref/H_ref and the start gate (5e38732f).
// NOT RUN: nothing here starts T-K. Execution goes through runTk(opts.runExecution), which the caller binds to the
// supervisor under the evidence gate (closed in this build). Labels: values taken from the frozen files are cited;
// ANTATT marks a build choice that the frozen files do not pin.
import { createHash } from 'node:crypto';
import { splitSegments, TIMING, a8PlanDigest } from './a25-8-supervisor.mjs';
import { exposureFromHb, poissonUpper } from './a25-8-tq.mjs';
import * as P from './run-plan.mjs';

export const PREREG_SHA256 = '697dfdaf2524ceca41b05499dfcc2ed72520d75e9b70530b609126e1e7b2f18b';
export const SIZING_SHA256 = '19474f05762d3677ca8f5b7c639de21ced1e28c47426a7b9129cdf1480829377';
export const SEGS_SHA256 = 'af5d0e162cd4bb516a22f7f23ef49d3976151fd1fb18a6c96cbf61d5475cbbf5';
export const H_RUN_PLAN = 1431.7; // prereg §1
export const H_REF_TARGET = 715.9; // prereg §2: max(190.2, 0.5 * 1431.7)
export const LAMBDA_MAX = 1 / H_RUN_PLAN; // prereg §3 (201f3ba5 (a))
export const ALPHA = 0.05;
export const W_PARTS = 8; // sizing: one segment = 8 parts x seg wall, W = 8 (ANTATT in the sizing itself)
export const GRID_PAIRS = 5; // prereg §2 / sizing: 10 paired segments = 5 WAL-on + 5 WAL-off
export const FILL_CHUNK = 3; // ANTATT: fill segments run as parts of up to 3 consecutive segments (gives the WAL-bytes row its 3 consecutive WAL-on segments)
// R17-A/R17-C (CoS rulings R17 00:45 and R17-C 01:05 CET): pause re-runs per grid pair, only for an fsync shortfall caused
// by pause drops (R17-C safety net); one re-run, the second shortfall sends the COUNT loop to HOLD-FOR-REVIEW (not HOLD).
export const PAUSE_RERUN_CAP = 1; // R17-C: a pause fsync shortfall re-runs a pair once; the second = HOLD-FOR-REVIEW
export const NMIN = Object.freeze({ // prereg §4
  fsync: { min_batches: 299, max_excl: 0.20 },
  overhead: { pairs: 5, max_frac: 0.02, max_excl: 0 },
  wal_bytes: { consecutive_segments: 3, max_excl: 0 },
  replay: { offsets: 8, classes: 3, max_excl: 0 },
  rss: { segments: 2, with_ckpt_write: true, max_excl: 0 },
});
// Sizing table (19474f05) x seg-candidates r5 (af5d0e16, 12-min-target S_j) x r8 §3 B. rep = the K entry whose shape
// the T-K stream uses: ANTATT (the sizing names the family and "worst shape" only).
export const TK_ENTRIES = Object.freeze([
  { key: 'randomInt/1', run: 1, rep: 'randomInt/chi2/min-0-max-281474976710656', part_outcomes: 31250000, S: 1, B: 32768, grid: 10, fill: 2 },
  { key: 'weightedPick/1', run: 1, rep: 'weightedPick/chi2/weights-1-3-6', part_outcomes: 31250000, S: 1, B: 32768, grid: 10, fill: 2 },
  { key: 'sample/1', run: 1, rep: 'sample/positional/n-80-k-20-position-1', part_outcomes: 31250000, S: 3, B: 4096, grid: 10, fill: 4 }, // B: not in r8 §3 (ANTATT: 4096)
  { key: 'shuffle-52/1', run: 1, rep: 'shuffle/positional/n-52', part_outcomes: 31250000, S: 7, B: 4096, grid: 10, fill: 10 },
  { key: 'shuffle-54/1', run: 1, rep: 'shuffle/positional/n-54', part_outcomes: 31250000, S: 7, B: 4096, grid: 10, fill: 10 },
  { key: 'shuffle-104/1', run: 1, rep: 'shuffle/positional/n-104', part_outcomes: 3125000, S: 2, B: 2048, grid: 10, fill: 3 },
  { key: 'shuffle-312/1', run: 1, rep: 'shuffle/positional/n-312', part_outcomes: 3125000, S: 5, B: 512, grid: 10, fill: 7 },
  { key: 'shuffle-416/1', run: 1, rep: 'shuffle/positional/n-416', part_outcomes: 3125000, S: 6, B: 512, grid: 10, fill: 8 },
  { key: 'shuffle-1000/1', run: 1, rep: 'shuffle/positional/n-1000', part_outcomes: 3125000, S: 12, B: 256, grid: 10, fill: 16 },
  { key: 'shuffle-104/2', run: 2, rep: 'shuffle/positional/n-104', part_outcomes: 31250000, S: 13, B: 2048, grid: 10, fill: 18 },
  { key: 'shuffle-312/2', run: 2, rep: 'shuffle/positional/n-312', part_outcomes: 31250000, S: 41, B: 1024, grid: 10, fill: 54 },
  { key: 'shuffle-416/2', run: 2, rep: 'shuffle/positional/n-416', part_outcomes: 31250000, S: 52, B: 512, grid: 10, fill: 69 },
  { key: 'shuffle-1000/2', run: 2, rep: 'shuffle/positional/n-1000', part_outcomes: 31250000, S: 119, B: 256, grid: 10, fill: 157 },
]);
// O-4 (CoS ruling 2026-12-01 20:45, DECISIONS.md): the WAL-bytes row (3 consecutive WAL-on segments) is N/A for the
// one-segment entries; their report carries the measured two-segment peak instead. By name, not by a rule. No sizing change.
export const O4_NA_WAL_BYTES = Object.freeze(['randomInt/1', 'weightedPick/1']);
// INJ class (R-FI 1, 2, 5): separate run_id, fault_injection:true; excluded from H_ref and k_ref except R-FI 3.
export const INJ_REPLAY_CLASSES = Object.freeze(['randomInt/1', 'shuffle-52/1', 'shuffle-1000/2']);
export const INJ_FIXTURE_CASES = Object.freeze(['J2-a-helper', 'J2-a-parent', 'J2-b-helper', 'J2-b-parent', 'J2-c', 'J2-d', 'J2-e', ...['SIGABRT', 'SIGSEGV', 'SIGBUS', 'nonzero-exit', 'bare-SIGKILL', 'watchdog-timeout', 'ENOSPC', 'fsync-error', 'operator-kill-without-line'].map((c) => `T-CAUSE-${c}`), 'T-CAP', 'T-ENOSPC-local', 'T-ENOSPC-mirror', 'T-RSS']);
export const INJ_KILL_OFFSETS = Object.freeze([['batch-start', 1], ['before-fill', 1], ['before-fsync', 1], ['after-fsync', 1], ['before-fsync', 3], ['after-fsync', 3], ['seg-final', 1], ['hb', 1]]); // ANTATT: 8 offsets over the I4 hook set

const sha = (s) => createHash('sha256').update(s).digest();
// Deterministic order from plan_digest (sizing: "a fixed shuffled order, seeded from the plan_digest"). Not entropy:
// a public, reproducible permutation (Fisher-Yates over SHA-256 counter words).
export function seededOrder(n, seedHex) {
  const a = Array.from({ length: n }, (_, i) => i);
  for (let i = n - 1; i > 0; i--) {
    const w = sha(`A25-8 tk order v1\0${seedHex}\0${i}`).readUInt32BE(0);
    const lim = 2 ** 32 - (2 ** 32 % (i + 1));
    let x = w, c = 0; while (x >= lim) x = sha(`A25-8 tk order v1\0${seedHex}\0${i}\0${++c}`).readUInt32BE(0);
    const j = x % (i + 1); [a[i], a[j]] = [a[j], a[i]];
  }
  return a;
}
// Segment length for an entry: the part split of seg-candidates r5 (first segment of splitSegments, multiple of L).
export function segOutcomes(e, L) { return splitSegments(Math.floor(e.part_outcomes / L) * L, L, e.S)[0]; }

// One execution = one supervisor run: one stream of W_PARTS parts, each of `segs` segments of the entry's length.
export function executionPlan({ classId, idx, e, segs, wal, kTests, workers = W_PARTS, fault_injection = false }) {
  const k = kTests.find((t) => t.id === e.rep); if (!k) throw new Error(`tk: ${e.rep} is not a K entry`);
  const probe = P.buildPlan({ runId: 'probe', M: { [e.rep]: 1 }, N: 1, kTests });
  const L = probe.streams[0].L, w = probe.streams[0].entries[0].w;
  const seg = segOutcomes(e, L);
  const callsPart = seg * segs;
  const run_id = `${classId}-e${String(idx).padStart(4, '0')}`;
  const base = P.buildPlan({ runId: run_id, M: { [e.rep]: Math.ceil((callsPart * W_PARTS) / w) }, N: W_PARTS, kTests });
  const s = base.streams[0];
  const stream = { ...s, segs: s.parts.map((n) => splitSegments(n, s.L, Math.min(segs, n / s.L))) };
  const p = { run_id, base_plan_digest: P.planDigest(base), counted: false, fault_injection, wal, workers, v8_old_space_mb_helper: 256, v8_old_space_mb_parent: 1024,
    heap_gate_frac: 0.9, rss_bound_bytes: 2 ** 34, operator_stop_window_s: 300, wal_batch_outcomes: { [s.id]: e.B }, ...TIMING, helper: P.HELPER_PLAN, streams: [stream],
    tk: { entry: e.key, segs, seg_outcomes: seg, prereg_sha256: PREREG_SHA256, sizing_sha256: SIZING_SHA256 } };
  return { ...p, plan_digest: a8PlanDigest(p) };
}

// The COUNT plan: grid first (per entry, per pair: WAL-on then WAL-off), then fill chunks in the seeded order.
export function buildTkPlan({ kTests, entries = TK_ENTRIES, classId = 'tkc' }) {
  const items = [];
  for (const e of entries) for (let p = 0; p < e.grid / 2; p++) { items.push({ kind: 'grid', pair: p, e, segs: 1, wal: true }); items.push({ kind: 'grid', pair: p, e, segs: 1, wal: false }); }
  const fill = [];
  for (const e of entries) { let left = e.fill; while (left > 0) { const c = Math.min(FILL_CHUNK, left); fill.push({ kind: 'fill', e, segs: c, wal: true }); left -= c; } }
  const head = sha(`A25-8 tk plan v1\0${PREREG_SHA256}\0${SIZING_SHA256}\0${SEGS_SHA256}\0${JSON.stringify(entries.map((e) => [e.key, e.rep, e.S, e.B, e.grid, e.fill]))}`).toString('hex');
  const order = seededOrder(fill.length, head);
  const all = [...items, ...order.map((i) => fill[i])];
  return { plan_digest: head, executions: all.map((x, idx) => ({ ...x, idx, entry: x.e.key, plan: executionPlan({ classId: `${classId}-${head.slice(0, 8)}`, idx, e: x.e, segs: x.segs, wal: x.wal, kTests }) })) };
}
export function injList({ kTests, entries = TK_ENTRIES, classId = 'tki' }) {
  const by = new Map(entries.map((e) => [e.key, e])); const out = []; let idx = 0;
  for (const k of INJ_REPLAY_CLASSES) for (const [point, n] of INJ_KILL_OFFSETS) out.push({ kind: 'replay', entry: k, kill: { point, n }, plan: executionPlan({ classId, idx: idx++, e: by.get(k), segs: 2, wal: true, kTests, fault_injection: true }) });
  // O-7 (round 3): the short fixture cases, run by test/hooks/a25-8-inject.mjs (CASES; T-PATH: fault_injection only).
  for (const c of INJ_FIXTURE_CASES) out.push({ kind: 'fixture', case: c, module: 'test/hooks/a25-8-inject.mjs', plan: null }); // sizing: UKJENT, < 1 h
  return out;
}

// hb lines (one per tick interval, parts array) -> exposureFromHb records.
// R17 lower finding (O-R17-3): every line is tagged with the session of the last session/resume line before it (an
// execution resumed after a reboot restarts the monotonic clock); a pause or review interval only meets hb deltas and
// samples of its own session. No session line (unit fixtures): untagged, matches all, as before.
export function sessionTags(events) { let s = null; return events.map((o) => { if ((o.kind === 'session' || o.kind === 'resume') && o.session != null) s = o.session; return s; }); }
export function hbRecords(events) {
  const out = []; const tg = sessionTags(events);
  events.forEach((o, i) => { if (o.kind === 'hb') for (const p of o.parts) out.push({ part: p.part, t_mono_ns: BigInt(o.t_mono_ns), boot_id: o.boot_id, helper_live: p.helper_live === true, session: tg[i] }); });
  return out;
}
// E-R18-3 (1)/(2): the recorded VM pause intervals of one execution (supervisor 'pause' lines; a 'stall' is not a pause).
// Pause lines are within one session, so one boot's monotonic clock, like the hb lines they are subtracted from.
// R17-C (CoS ruling R17-C, 2026-12-03 01:05 CET): a pause line that carries the witness's own gap intervals
// (witness_intervals, 1 s witness tick) contributes THOSE, not the supervisor tick interval [start, end] (up to one 5 s
// supervisor tick wider). Older lines without them (unit fixtures): [start, end] as before.
export const pauseIntervals = (events) => { const tg = sessionTags(events); return events.flatMap((o, i) => {
  if (o.kind !== 'pause') return [];
  const s = o.session ?? tg[i];
  if (Array.isArray(o.witness_intervals) && o.witness_intervals.length) return o.witness_intervals.map(([a, b]) => [BigInt(a), BigInt(b), o.seq, s]);
  return [[BigInt(o.start_mono_ns), BigInt(o.end_mono_ns), o.seq, s]];
}); };
const sameS = (a, b) => a == null || b == null || a === b;
// merge overlapping intervals per session (a pause line's witness interval and the same ring gap are one gap)
export function unionIv(iv) {
  const by = new Map(); for (const x of iv) { const k = x[3] ?? null; if (!by.has(k)) by.set(k, []); by.get(k).push(x); }
  const out = [];
  for (const [k, a] of by) { a.sort((x, y) => (x[0] < y[0] ? -1 : x[0] > y[0] ? 1 : 0)); let cur = null;
    for (const [s, e] of a) { if (cur && s <= cur[1]) { if (e > cur[1]) cur[1] = e; } else { if (cur) out.push(cur); cur = [s, e, null, k]; } }
    if (cur) out.push(cur); }
  return out;
}
const pauseOverlapNs = (pv, t0, t1, s) => { let ns = 0n; for (const [a, b, , is] of pv) { if (!sameS(is, s)) continue; const lo = a > t0 ? a : t0, hi = b < t1 ? b : t1; if (hi > lo) ns += hi - lo; } return ns; };
// F-R16-1: H is running time: every pause interval's overlap is subtracted from each part's exposure.
export function partHours(events) { return exposureFromHb(hbRecords(events), pauseIntervals(events)); }
// Review ticks (e5.4 P5): [t - dm, t] of every clock-gap line of class review. A pure tick excludes nothing (M-A8-173).
export const reviewIntervals = (events) => { const tg = sessionTags(events); return events.flatMap((o, i) => (o.kind === 'clock-gap' && o.class === 'review' ? [[BigInt(o.t_mono_ns) - BigInt(o.mono_delta_ms) * 1000000n, BigInt(o.t_mono_ns), o.seq, o.session ?? tg[i]]] : [])); };
const overlaps = (iv, t0, t1, s = null) => iv.some(([a, b, , is]) => sameS(is, s) && BigInt(t0) <= b && BigInt(t1) >= a);
// One execution's samples from its EVENTS (tk-sample lines). Exclusion is per segment (B-8): every fdatasync sample of
// a segment whose [t0, t1] overlaps a review interval is excluded, with the clock-gap seqs listed.
// R17-A (CoS ruling R17, 2026-12-03 00:45 CET; CONTROL-RESULT-17 F-R17-2; supersedes E-R18-3 (2)): a pause interval
// touches ONLY time-valued samples. (i) fsync latencies: a batch whose own [end - ns, end] (fsync_end_ns, per batch;
// older lines without it: the segment's [t0, t1]) overlaps a pause is DROPPED from the pool: neither kept nor counted in
// the frozen exclusion numerator or denominator (pause_dropped_fsync). (ii) the grid execution wall (overhead pair): R17-C
// (01:05 CET) the pause running time inside [t0, t1] (witness intervals) is SUBTRACTED from the wall (pause_wall_ns);
// pause_hit_wall marks it; no re-run for a pause (runTk: only the fsync-shortfall safety net). rss, wal_bytes and replay are
// non-time rows: pause-overlapping samples are kept as normal. Review intervals (measurement exclusions) are unchanged:
// flagged review, counted in the frozen limits. excluded = the per-execution counts, logged by runTk.
export function samplesFromEvents(events) {
  const pv = pauseIntervals(events), iv = reviewIntervals(events); const tg = sessionTags(events);
  const segs = []; const reps = [];
  events.forEach((o, i) => { if (o.kind === 'tk-sample' && o.sample === 'segment') segs.push([o, tg[i]]); else if (o.kind === 'tk-sample' && o.sample === 'replay') reps.push([o, tg[i]]); });
  const out = { fsync: [], walSegs: [], replay: [], rss: [], wall_ns: 0, review: false, pause_hit_wall: false, excluded_by: iv.map((x) => x[2]),
    pause_wall_ns: 0, excluded: { segments: 0, fsync: 0, replay: 0, pauses: pv.length, pause_dropped_fsync: 0, pause_hit_wall: false, pause_wall_ms: 0, witness_gaps: 0 } };
  const bySeg = new Map();
  for (const [g, sg] of segs) {
    const review = overlaps(iv, g.t0_mono_ns, g.t1_mono_ns, sg);
    out.review = out.review || review;
    if (review) { out.excluded.segments += 1; out.excluded.fsync += g.fsync_ns.length; }
    const ends = Array.isArray(g.fsync_end_ns) && g.fsync_end_ns.length === g.fsync_ns.length ? g.fsync_end_ns : null;
    g.fsync_ns.forEach((ns, j) => {
      if (!review) {
        const hit = ends ? overlaps(pv, BigInt(ends[j]) - BigInt(ns), ends[j], sg) : overlaps(pv, g.t0_mono_ns, g.t1_mono_ns, sg);
        if (hit) { out.excluded.pause_dropped_fsync += 1; return; } // R17-A: dropped, outside the frozen exclusion counts
      }
      out.fsync.push({ ns, review });
    });
    out.rss.push({ vmhwm_kb: g.vmhwm_kb, ckpt_write: g.ckpt_write === true, review });
    if (g.wal) { const prev = bySeg.get(g.part) ?? 0; bySeg.set(g.part, prev + 1); out.walSegs.push({ part: g.part, seg: g.seg, bytes: g.wal_bytes, mirror_bytes: g.mirror_wal_bytes, run_len: prev + 1, consecutive: prev + 1 >= 3, review }); }
  }
  for (const [r, sr] of reps) { const rv = overlaps(iv, r.t0_mono_ns, r.t1_mono_ns, sr); if (rv) out.excluded.replay += 1; out.replay.push({ ns: r.ns, review: rv }); }
  if (segs.length) {
    const t0 = segs.reduce((a, [g]) => (BigInt(g.t0_mono_ns) < a ? BigInt(g.t0_mono_ns) : a), BigInt(segs[0][0].t0_mono_ns)); const t1 = BigInt(segs.at(-1)[0].t1_mono_ns);
    // R18-A finding 1 (CoS 02:55 CET): the union of the pause lines' witness intervals and EVERY witness-ring gap the
    // segments carry (witness_gaps, > 2.5 s, pause line or not), clipped to the execution, is subtracted from the wall.
    const wg = segs.flatMap(([g, sg]) => (Array.isArray(g.witness_gaps) ? g.witness_gaps.map(([a, b]) => [BigInt(a), BigInt(b), null, sg]) : []));
    const pz = pauseOverlapNs(unionIv([...pv, ...wg]), t0, t1, segs.at(-1)[1]); // R17-C: pause running time subtracted from the wall
    out.witness_gaps = wg.length; out.excluded.witness_gaps = wg.length;
    out.wall_ns = Number(t1 - t0 - pz); out.pause_wall_ns = Number(pz); out.excluded.pause_wall_ms = Number(pz / 1000000n);
    out.pause_hit_wall = pz > 0n; out.excluded.pause_hit_wall = out.pause_hit_wall;
  }
  return out;
}

// Metrics. samples: { fsync: [{ns, review}], pairs: [{entry, on_ns, off_ns, review}], walSegs: [{entry, consecutive, review}],
// replay: [{cls, offset, ns, review}], rss: [{entry, ckpt_write, vmhwm_kb, review}] }. review = the sample's interval
// contains a review tick (P5); a pure tick never excludes (M-A8-173).
export function metricsReport(s) {
  const rows = {};
  const ex = (arr) => ({ n: arr.length, kept: arr.filter((x) => !x.review), n_excluded: arr.filter((x) => x.review).length, excluded_frac: arr.length ? arr.filter((x) => x.review).length / arr.length : 0 });
  { const r = ex(s.fsync ?? []); const v = r.kept.map((x) => Number(x.ns)).sort((a, b) => a - b);
    const q = (f) => (v.length ? v[Math.min(v.length - 1, Math.ceil(f * v.length) - 1)] : null);
    const mean = v.reduce((a, b) => a + b, 0) / (v.length || 1); const seq = r.kept.map((x) => Number(x.ns));
    let num = 0, den = 0; for (let i = 0; i < seq.length; i++) { den += (seq[i] - mean) ** 2; if (i) num += (seq[i] - mean) * (seq[i - 1] - mean); }
    const ok = r.kept.length >= NMIN.fsync.min_batches && r.excluded_frac <= NMIN.fsync.max_excl;
    rows.fsync = { status: ok ? 'PASS' : 'HOLD', n: r.n, n_kept: r.kept.length, n_excluded: r.n_excluded, excluded_frac: r.excluded_frac, p50_ns: q(0.5), p99_ns: q(0.99), max_ns: v.at(-1) ?? null, lag1: den ? num / den : null,
      why: ok ? null : r.kept.length < NMIN.fsync.min_batches ? `n ${r.kept.length} < ${NMIN.fsync.min_batches}` : `excluded ${r.excluded_frac} > ${NMIN.fsync.max_excl}` }; }
  { const pairs = s.pairs ?? []; const rerun = pairs.filter((p) => p.review); const kept = pairs.filter((p) => !p.review);
    const fr = kept.map((p) => (Number(p.on_ns) - Number(p.off_ns)) / Number(p.off_ns));
    const ok = rerun.length === 0 && kept.length >= NMIN.overhead.pairs && fr.every((f) => f <= NMIN.overhead.max_frac);
    rows.overhead = { status: ok ? 'PASS' : 'HOLD', n: kept.length, n_excluded: 0, rerun: rerun.length, fractions: fr, why: ok ? null : rerun.length ? 'pairs spanning a review tick must be re-run' : kept.length < NMIN.overhead.pairs ? `pairs ${kept.length} < 5` : 'a pair > 2%' }; }
  for (const [k, need, arr] of [['wal_bytes', NMIN.wal_bytes.consecutive_segments, (s.walSegs ?? []).filter((x) => x.consecutive)], ['replay', NMIN.replay.offsets * NMIN.replay.classes, s.replay ?? []], ['rss', NMIN.rss.segments, s.rss ?? []]]) {
    const r = ex(arr); const kept = k === 'rss' ? r.kept : r.kept; const ckpt = k === 'rss' ? kept.some((x) => x.ckpt_write) : true;
    const ok = r.n_excluded === 0 && kept.length >= need && ckpt;
    rows[k] = { status: ok ? 'PASS' : 'HOLD', n: r.n, n_kept: kept.length, n_excluded: r.n_excluded, why: ok ? null : r.n_excluded ? 'max excluded is 0' : !ckpt ? 'no RSS segment with a checkpoint write' : `n ${kept.length} < ${need}` };
  }
  return { rows, pass: Object.values(rows).every((r) => r.status === 'PASS') };
}
export const nminMet = (report) => report.pass;

// Per-entry report (prereg §4 "n_min per (entry, W=8)"). Build notes: B-14 the statistical rows (fsync, overhead) and
// the structural wal_bytes/rss rows are judged per entry; an entry whose sizing fill cannot give 3 consecutive WAL-on
// segments in one part (fill < 3: randomInt, weightedPick) has an UNREACHABLE wal_bytes row, reported as HOLD and
// raised as an open HoQ question (never papered over). O-4 ruling: for O4_NA_WAL_BYTES the row is N/A + 2-segment peak. B-15 the replay row comes from the INJ class, which runs after
// COUNT, so it is checked in the final report, not in the COUNT stop rule.
export function tkReport(samples, entries = TK_ENTRIES, { withReplay = false } = {}) {
  const per = {}; let pass = true; const unreachable = [];
  for (const e of entries) {
    const pick = (k) => (samples[k] ?? []).filter((x) => x.entry === e.key);
    const r = metricsReport({ fsync: pick('fsync'), pairs: pick('pairs'), walSegs: pick('walSegs'), rss: pick('rss'), replay: Array.from({ length: 24 }, () => ({ review: false })) });
    delete r.rows.replay;
    if (O4_NA_WAL_BYTES.includes(e.key)) { // O-4: N/A, report the measured two-segment peak (never a PASS, never blocking)
      const two = pick('walSegs').filter((x) => x.run_len >= 2 && !x.review);
      r.rows.wal_bytes = { status: 'N/A', ruling: 'O-4 CoS 2026-12-01 20:45', n_two_segment: two.length, peak_two_segment_bytes: two.length ? Math.max(...two.map((x) => x.bytes)) : null,
        peak_two_segment_mirror_bytes: two.length ? Math.max(...two.map((x) => x.mirror_bytes)) : null };
    } else if (e.fill < NMIN.wal_bytes.consecutive_segments && r.rows.wal_bytes.status !== 'PASS') { r.rows.wal_bytes.unreachable = true; unreachable.push(`${e.key}:wal_bytes`); }
    r.pass = Object.values(r.rows).every((x) => x.status === 'PASS' || x.status === 'N/A');
    per[e.key] = r.rows; pass = pass && r.pass;
  }
  let replay = null;
  if (withReplay) { replay = metricsReport({ fsync: [], pairs: [], walSegs: [], rss: [], replay: samples.replay ?? [] }).rows.replay; pass = pass && replay.status === 'PASS'; }
  return { entries: per, replay, pass, unreachable };
}

// Stop rule (prereg §2, sizing "Order and stop"): exposure-only. Takes no outcome and no k_ref.
export function stopRule({ H_measured, report }) {
  if (H_measured >= H_REF_TARGET && nminMet(report)) return 'stop';
  if (report.unreachable?.length && Object.entries(report.entries ?? {}).every(([k, rows]) => Object.entries(rows).every(([m, x]) => x.status === 'PASS' || x.status === 'N/A' || report.unreachable.includes(`${k}:${m}`)))) return H_measured >= H_REF_TARGET ? 'hold-unreachable' : 'continue';
  return 'continue';
}
// Extra fill rounds append WAL-on fill executions only. They add fsync batches, WAL-on consecutive segments, RSS
// segments and exposure H. They never add grid WAL-on/off pairs, so the overhead row is grid-only: extra fill cannot
// repair it. fsync is NOT grid-only (fill executions contribute fsync samples too). wal_bytes and rss are likewise
// fill-repairable. replay is an INJ row, checked after COUNT, not in this stop rule.
export const GRID_ONLY_NMIN = Object.freeze(['overhead']);
export function nminFailingRows(report) {
  const out = [];
  for (const [k, rows] of Object.entries(report?.entries ?? {})) {
    for (const [m, x] of Object.entries(rows ?? {})) if (x && x.status !== 'PASS' && x.status !== 'N/A') out.push(`${k}:${m}`);
  }
  return out;
}
export function extraFillCanRepair(report) {
  for (const rows of Object.values(report?.entries ?? {})) {
    for (const [m, x] of Object.entries(rows ?? {})) {
      if (!x || x.status === 'PASS' || x.status === 'N/A') continue;
      if (GRID_ONLY_NMIN.includes(m)) continue;
      if (x.unreachable) continue;
      // Review exclusions on wal_bytes / rss cannot be undone by extra fill (max excluded is 0).
      if ((m === 'wal_bytes' || m === 'rss') && (x.n_excluded ?? 0) > 0) continue;
      return true;
    }
  }
  return false;
}

// k_ref over the COUNT executions (J4 l.101): every not-counted event, i.e. every FINDING line. INJ executions are
// excluded except a FINDING whose cause is not the injected fault (R-FI 3): it counts with H 0 and is listed.
export function kRefH({ count, inj = [] }) {
  let k = 0, H = 0; const listed = [];
  for (const x of count) { k += x.events.filter((o) => o.kind === 'finding').length; H += partHours(x.events); listed.push({ run_id: x.run_id, ord: x.ord ?? null, events_sha256: x.events_sha256, inj: false }); }
  for (const x of inj) { const foreign = x.events.filter((o) => o.kind === 'finding' && !x.injectedCause(o)); k += foreign.length; listed.push({ run_id: x.run_id, ord: x.ord ?? null, events_sha256: x.events_sha256, inj: true, foreign_findings: foreign.length }); }
  return { k_ref: k, H_ref: H, reference_list: listed };
}
// Start gate (5e38732f): no counted start iff P(Poisson(lambda_max * H_ref) >= k_ref) < 0.05. Disclosure if
// k_ref > lambda_max * H_ref without rejection.
export function startGate({ k_ref, H_ref, lambda_max = LAMBDA_MAX }) {
  if (!Number.isInteger(k_ref) || k_ref < 0 || !(H_ref > 0)) throw new Error('startGate: bad input');
  const mu = lambda_max * H_ref; const p = k_ref === 0 ? 1 : poissonUpper(mu, k_ref);
  const hold = p < ALPHA;
  return { mu, p, decision: hold ? 'HOLD-FOR-REVIEW' : 'GO', finding: hold, disclose: !hold && k_ref > mu };
}

// M-2 (CONTROL-RESULT 88c9bb3b): pre-start check. From the built COUNT plan and INJ list alone (no execution), every
// n_min row of every entry must be reachable at the frozen sizing; else T-K is refused before anything runs.
// fsync: WAL-on batches >= 299; overhead: >= 5 grid pairs; wal_bytes: a WAL-on execution of >= 3 segments (O-4 N/A
// entries: >= 2, for the reported peak); rss: >= 2 segments (each segment end writes a checkpoint); replay (INJ):
// 3 classes x 8 offsets with a plan each.
export function preflight(tk, entries = TK_ENTRIES, inj = null) {
  const rows = {}; const refused = [];
  for (const e of entries) {
    const xs = tk.executions.filter((x) => x.entry === e.key);
    const B = e.B; let batches = 0, segsTotal = 0, maxRun = 0;
    for (const x of xs) { const st = x.plan.streams[0]; segsTotal += x.segs; if (x.wal) { maxRun = Math.max(maxRun, x.segs); for (const part of st.segs) for (const n of part) batches += Math.ceil(n / B); } }
    const pairs = Math.min(xs.filter((x) => x.kind === 'grid' && x.wal).length, xs.filter((x) => x.kind === 'grid' && !x.wal).length);
    const na = O4_NA_WAL_BYTES.includes(e.key);
    const r = { fsync: batches >= NMIN.fsync.min_batches, overhead: pairs >= NMIN.overhead.pairs, wal_bytes: maxRun >= (na ? 2 : NMIN.wal_bytes.consecutive_segments), rss: segsTotal >= NMIN.rss.segments };
    rows[e.key] = { fsync_batches: batches, grid_pairs: pairs, max_wal_run: maxRun, wal_bytes: na ? 'N/A (O-4)' : 'row', segments: segsTotal, ok: Object.values(r).every(Boolean) };
    for (const [k, v] of Object.entries(r)) if (!v) refused.push(`${e.key}:${k}`);
  }
  if (inj) {
    const rp = inj.filter((x) => x.kind === 'replay' && x.plan);
    const cls = new Set(rp.map((x) => x.entry));
    if (cls.size < NMIN.replay.classes || rp.length < NMIN.replay.offsets * NMIN.replay.classes) refused.push(`INJ:replay ${cls.size} classes, ${rp.length} offsets`);
  }
  return { ok: refused.length === 0, refused, rows };
}

// Orchestration. runExecution(plan, { kill? }) -> { run_id, events, events_sha256, samples }. Executions run one at a
// time (COUNT before INJ, never concurrent). Extra whole fill rounds (same mix, same order) are appended until the
// stop rule holds; maxRounds bounds this. k_ref is computed only after the COUNT loop ends.
export async function runTk({ kTests, runExecution, entries = TK_ENTRIES, maxExtraRounds = 3, onProgress = () => {}, pauseRerunCap = PAUSE_RERUN_CAP }) {
  const tk = buildTkPlan({ kTests, entries });
  const pf = preflight(tk, entries, injList({ kTests, entries: TK_ENTRIES }));
  if (!pf.ok) return { status: 'REFUSED', why: `pre-start: n_min rows unmeetable at this sizing: ${pf.refused.join(', ')} (M-2)`, preflight: pf, H: 0, count: [] };
  const count = []; const samples = { fsync: [], pairs: [], walSegs: [], replay: [], rss: [] };
  const fillMix = tk.executions.filter((x) => x.kind === 'fill');
  let queue = [...tk.executions]; let extra = 0; let H = 0; let report = tkReport(samples, entries); let idx = tk.executions.length;
  const pending = new Map(); const pauseReruns = new Map();
  for (;;) {
    while (queue.length) {
      const x = queue.shift();
      const r = await runExecution(x.plan, {});
      const smp = samplesFromEvents(r.events);
      const ex = { ...smp.excluded, pair_rerun: false };
      count.push({ ...r, kind: x.kind, entry: x.entry, excluded: ex }); H += partHours(r.events);
      for (const k of Object.keys(samples)) if (k !== 'pairs') samples[k].push(...(smp[k] ?? []).map((v) => ({ ...v, entry: x.entry })));
      if (x.kind === 'grid') { // pair the WAL-on and WAL-off walls
        // R17-C (CoS ruling R17-C, 01:05 CET; supersedes the re-run part of R17-A): a pause never re-runs a pair; its
        // witness-interval running time is already subtracted from each side's wall (samplesFromEvents). Safety net: a pair
        // whose kept fsync batches (both sides) fell below the frozen NMIN.fsync.min_batches BECAUSE of pause drops (the pair
        // dropped >= 1 batch and would have met it without the drops) is re-run once; a second shortfall on the same pair =
        // HOLD-FOR-REVIEW. A review tick re-runs the pair as before (measurement exclusion, frozen counts).
        const key = `${x.entry}#${x.pair}`; const w = smp.wall_ns; const rv = smp.review === true;
        const kept = smp.fsync.filter((f) => !f.review).length, dropped = smp.excluded.pause_dropped_fsync;
        const side = x.wal ? 'on' : 'off';
        if (!pending.has(key)) pending.set(key, { [side]: w, review: rv, kept, dropped, items: { [side]: x } });
        else { const p = pending.get(key); p[side] = w; p.items[side] = x; p.review = p.review || rv; p.kept += kept; p.dropped += dropped; pending.delete(key);
          const short = !p.review && p.dropped > 0 && p.kept < NMIN.fsync.min_batches && p.kept + p.dropped >= NMIN.fsync.min_batches;
          if (p.review || short) {
            ex.pair_rerun = true; ex.pair_rerun_cause = p.review ? 'review' : 'pause-fsync-shortfall';
            if (short) {
              const n = (pauseReruns.get(key) ?? 0) + 1; pauseReruns.set(key, n); ex.pause_reruns = n; ex.pair_fsync_kept = p.kept; ex.pair_fsync_dropped = p.dropped;
              if (n > pauseRerunCap) { onProgress({ idx: x.idx, kind: x.kind, entry: x.entry, H, excluded: ex });
                return { status: 'HOLD-FOR-REVIEW', why: `pause fsync shortfall again: pair ${key} kept ${p.kept} < ${NMIN.fsync.min_batches} fsync batches after ${n - 1} re-run (R17-C)`, H, report: tkReport(samples, entries), count, pause_reruns: Object.fromEntries(pauseReruns) }; }
            }
            // re-run the pair in its planned order with each side's own plan (R17: was both sides with the second's plan)
            const a = p.items.on, b = p.items.off; const first = a.idx < b.idx ? a : b, second = first === a ? b : a;
            queue.unshift({ ...first, idx: idx++ }, { ...second, idx: idx++ });
          } else samples.pairs.push({ entry: x.entry, on_ns: p.on, off_ns: p.off, review: false }); }
      }
      onProgress({ idx: x.idx, kind: x.kind, entry: x.entry, H, excluded: ex }); // E-R18-3 (2): per-execution exclusion count
    }
    report = tkReport(samples, entries);
    const sr = stopRule({ H_measured: H, report });
    if (sr === 'stop') break;
    if (sr === 'hold-unreachable') return { status: 'HOLD', why: `n_min rows unreachable at the frozen sizing: ${report.unreachable.join(', ')} (open for HoQ)`, H, report, count, extra_rounds: extra };
    // Extra fill can raise H and repair fill-sampled rows (fsync, wal_bytes, rss). Once H is already at the target,
    // a remaining failure that extra fill cannot repair (grid-only overhead) is HOLD at once: more fill cannot help.
    if (H >= H_REF_TARGET && nminFailingRows(report).length && !extraFillCanRepair(report)) {
      const failing = nminFailingRows(report);
      return { status: 'HOLD', why: `n_min grid rows failed; extra fill cannot repair them: ${failing.join(', ')}`, H, report, count, extra_rounds: extra };
    }
    if (extra >= maxExtraRounds) return { status: 'HOLD', why: 'stop rule not met after the extra fill rounds', H, report, count, extra_rounds: extra };
    extra += 1; queue = fillMix.map((x) => ({ ...x, idx: idx++ }));
  }
  return { status: 'COUNT-DONE', H, report, count, extra_rounds: extra, pause_reruns: Object.fromEntries(pauseReruns) };
}
