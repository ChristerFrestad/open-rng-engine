#!/usr/bin/env node
// A6 calibration of the 26 wave-2 EBC entries (CoS 22:32): THE wave-2 statistic module fed the labkit AES-256-CTR
// reference stream by wave2-source.mjs. VERIFICATION, not a counted evidence run: no battery tool, evidence gate CLOSED.
// R = 1000 reps x 26 entries; M_cal 4.2e6 pairs (serial d = 641), 500,000 otherwise (W2-C1).
// WRITTEN, NOT RUN: it runs only after the control of this code (CONTROL-REQUEST-3), on the box, at idle priority,
// within a hard budget of 10 core-hours. Guards (all refuse before any work):
//   --after-control <release file>  required; exact first-line verdict, the commit = repo HEAD, the DIGEST_FILES digests
//                                   (3 wave-2 files + wave1-statistic, labkit stream, wave1-source: L-R3-1, L-R4-3);
//   process niceness must be 19 (start it with: nice -n 19 ionice -c3 node ... ); SCHED_IDLE is the operator's choice;
//   cumulative worker CPU time is checked after every task; at >= the cap the run stops (entries done are kept).
// Inputs (CoS 00:33, L-R5-1):
//   --mcal-file F     JSON object keyed by entry id -> M_cal (positive safe integer); entries not named keep the W2-C1
//                     default. The values used are recorded in the results (rule.M_cal and per row); the file is covered
//                     by the release ("mcal-file: <sha256>" must equal it; a release naming one refuses a run without it).
//   --cap-core-h N    core-hour cap enforced by the meter; default 10, hard maximum 60.
// L-R5-6 (CONTROL-RESULT-5): the release binds the run shape: "cap-core-h: N", "reps: R" and "entries: i,j,..." (or
// "entries: all"), each exactly once and each equal to the effective argv (defaults included); --reps/--entries are
// strict (positive integer; distinct indices 0..25 in canonical decimal, no leading zero: obs-2 of CONTROL-RESULT-6) and may be given once.
// Resumable per entry (<run-dir>/entry-NN.json, atomic, with digests). Default run dir under /workspace/rng-backup.
// Usage: nice -n 19 ionice -c3 node verification/calibration/wave2-calibrate.mjs --after-control F [--entries i,j] [--reps R] [--run-dir D] [--out F]
//        [--mcal-file F] [--cap-core-h N]
import { Worker, isMainThread, parentPort } from 'node:worker_threads';
import { createHash } from 'node:crypto';
import { appendFileSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { availableParallelism, getPriority } from 'node:os';
import { fileURLToPath } from 'node:url';
import { ENTRIES, STATISTIC as S, mCal, replicate } from './wave2-source.mjs';
import { a6Verdict, A6 } from '../statistic/wave1-statistic.mjs';
import { ADAPTER_ID, KEY_HEX } from '../labkit/aes-ctr-ref.mjs';

export const BUDGET_CORE_S = 10 * 3600; // the default cap (10 core-h)
export const CAP_CORE_H_DEFAULT = 10, CAP_CORE_H_MAX = 60;
const oneArg = (argv, k) => { const at = argv.flatMap((a, i) => (a === k ? [i] : [])); if (at.length > 1) throw new Error(`${k} given more than once`); return at.length ? (argv[at[0] + 1] ?? null) : undefined; };
// --cap-core-h: a decimal number in (0, 60]; absent = 10. Returns core-seconds for the meter.
export function parseCap(argv) {
  const v = oneArg(argv, '--cap-core-h');
  if (v === undefined) return { cap_core_h: CAP_CORE_H_DEFAULT, budget_core_s: CAP_CORE_H_DEFAULT * 3600 };
  if (v === null || !/^\d+(\.\d+)?$/.test(v)) throw new Error(`--cap-core-h ${v}: not a number`);
  const n = Number(v);
  if (!(n > 0) || n > CAP_CORE_H_MAX) throw new Error(`--cap-core-h ${v}: must be > 0 and <= ${CAP_CORE_H_MAX}`);
  return { cap_core_h: n, budget_core_s: n * 3600 };
}
// L-R5-6: --reps (default A6.R) and --entries (default all, in index order); returns the release form of each.
export function parseRun(argv) {
  const r = oneArg(argv, '--reps'); const e = oneArg(argv, '--entries');
  if (r === null || (r !== undefined && !/^[1-9]\d{0,6}$/.test(r))) throw new Error(`--reps ${r}: must be a positive integer`);
  const R = r === undefined ? A6.R : Number(r);
  let idx = ENTRIES.map((_, i) => i);
  if (e !== undefined) {
    if (e === null || !/^(0|[1-9]\d?)(,(0|[1-9]\d?))*$/.test(e)) throw new Error(`--entries ${e}: must be i,j,... (entry indices, canonical decimal: no leading zero)`);
    idx = e.split(',').map(Number);
    for (const i of idx) if (i >= ENTRIES.length) throw new Error(`--entries: ${i} is not an entry index (0..${ENTRIES.length - 1})`);
    if (new Set(idx).size !== idx.length) throw new Error('--entries: an index is named more than once');
  }
  return { R, idx, entries: e === undefined ? 'all' : idx.join(',') };
}
// --mcal-file: null when absent; else { path, sha256, values } (values: entry id -> M_cal). Unknown ids, non-integers,
// zero/negative, duplicate keys in the text and an empty object are refused.
export function loadMcal(argv, { readBytes = (f) => readFileSync(f) } = {}) {
  const f = oneArg(argv, '--mcal-file');
  if (f === undefined) return null;
  if (!f) throw new Error('--mcal-file needs a path');
  let bytes; try { bytes = readBytes(f); } catch (e) { throw new Error(`--mcal-file ${f}: ${e.code || e.message}`); }
  let o; try { o = JSON.parse(Buffer.from(bytes).toString('utf8')); } catch { throw new Error(`--mcal-file ${f}: not JSON`); }
  if (!o || typeof o !== 'object' || Array.isArray(o)) throw new Error(`--mcal-file ${f}: must be a JSON object keyed by entry id`);
  const keys = Object.keys(o); if (!keys.length) throw new Error(`--mcal-file ${f}: empty`);
  const ids = new Set(ENTRIES.map((e) => e.id));
  const raw = Buffer.from(bytes).toString('utf8');
  for (const k of keys) {
    if (!ids.has(k)) throw new Error(`--mcal-file: unknown entry id ${k}`);
    if (!Number.isSafeInteger(o[k]) || o[k] < 1) throw new Error(`--mcal-file: ${k}: M_cal must be a positive integer`);
    if (raw.split(JSON.stringify(k)).length > 2) throw new Error(`--mcal-file: ${k} named more than once`);
  }
  return { path: f, sha256: createHash('sha256').update(bytes).digest('hex'), values: Object.freeze({ ...o }) };
}
export const mCalFor = (e, mc) => (mc && Object.hasOwn(mc.values, e.id) ? mc.values[e.id] : mCal(e));
// L-R3-2 (CoS 23:35): the core-second total is kept in <run-dir>/cpu-total.json across invocations (atomic rewrite after
// every task, checked at start). A missing file is 0; an unreadable or malformed file refuses (fail closed).
export const CPU_FILE = 'cpu-total.json';
export function cpuMeter(runDir, budget = BUDGET_CORE_S) {
  const f = join(runDir, CPU_FILE);
  let total = 0;
  if (existsSync(f)) {
    let o = null; try { o = JSON.parse(readFileSync(f, 'utf8')); } catch { o = null; }
    if (!o || typeof o.core_s !== 'number' || !Number.isFinite(o.core_s) || o.core_s < 0) throw new Error(`wave2-calibrate: ${f} is malformed (refusing)`);
    total = o.core_s;
  }
  const save = () => { writeFileSync(`${f}.tmp`, JSON.stringify({ core_s: total, budget_core_s: budget, updated: new Date().toISOString() }) + '\n'); renameSync(`${f}.tmp`, f); };
  return { get total() { return total; }, over: () => total >= budget, add(s) { if (!(s >= 0)) throw new Error('cpu delta'); total += s; save(); return total >= budget; } };
}
// The M_cal record of a run (results rule.M_cal): the source, the file digest, and the value used per entry run.
export function mCalRecord(mc, idx) {
  return { default: 'W2-C1: 4.2e6 pairs (serial d = 641), 500,000 otherwise', mcal_file: mc ? { path: mc.path, sha256: mc.sha256 } : null,
    values: Object.fromEntries(idx.map((i) => { const e = ENTRIES[i]; return [e.id, { M_cal: mCalFor(e, mc), source: mc && Object.hasOwn(mc.values, e.id) ? 'mcal-file' : 'default' }]; })) };
}
const SELF = fileURLToPath(import.meta.url);
// L-R3-1 (CoS 23:35): the release file is a dedicated file whose FIRST line is exactly one of RELEASE_VERDICTS, and which
// names the controlled commit ("commit: <7-40 hex>", a prefix of the repo HEAD) and one "<name>: <sha256>" line per
// DIGEST_FILES entry, each equal to the file on disk. Anything else refuses.
// L-R4-3 (CoS 00:22): besides the three wave-2 files, every other file the run imports is pinned: wave1-statistic.mjs
// (lumpExact, pearson, a6Verdict), the labkit stream labkit/aes-ctr-ref.mjs, and wave1-source.mjs (lazyShuffle, the
// Lehmer reference source). A tree at HEAD with one of them edited is refused.
export const RELEASE_VERDICTS = Object.freeze(['VERDICT: PASS', 'VERDICT: PASS-WITH-FINDINGS (no Medium or higher)']);
export const DIGEST_FILES = Object.freeze({ 'wave2-statistic.mjs': '../statistic/wave2-statistic.mjs', 'wave2-source.mjs': './wave2-source.mjs', 'wave2-calibrate.mjs': './wave2-calibrate.mjs',
  'wave1-statistic.mjs': '../statistic/wave1-statistic.mjs', 'labkit/aes-ctr-ref.mjs': '../labkit/aes-ctr-ref.mjs', 'wave1-source.mjs': './wave1-source.mjs' });
export function currentDigests() { return Object.fromEntries(Object.entries(DIGEST_FILES).map(([k, f]) => [k, createHash('sha256').update(readFileSync(new URL(f, import.meta.url))).digest('hex')])); }
// HEAD of the repo this file is in, read from .git without a child process (dir or worktree "gitdir:" file; loose or packed ref).
export function repoHead(root = fileURLToPath(new URL('../..', import.meta.url))) {
  try {
    let g = join(root, '.git');
    if (!statSync(g).isDirectory()) { const m = /^gitdir: (.+)$/m.exec(readFileSync(g, 'utf8')); if (!m) return null; g = resolve(root, m[1].trim()); }
    const head = readFileSync(join(g, 'HEAD'), 'utf8').trim();
    if (/^[0-9a-f]{40}$/.test(head)) return head;
    const ref = /^ref: (.+)$/.exec(head); if (!ref) return null;
    const common = existsSync(join(g, 'commondir')) ? resolve(g, readFileSync(join(g, 'commondir'), 'utf8').trim()) : g;
    for (const base of [g, common]) { const f = join(base, ref[1]); if (existsSync(f)) return readFileSync(f, 'utf8').trim(); }
    const packed = join(common, 'packed-refs');
    if (existsSync(packed)) for (const l of readFileSync(packed, 'utf8').split('\n')) { const [sha, name] = l.split(' '); if (name === ref[1]) return sha; }
    return null;
  } catch { return null; }
}
export function guard(argv, { priority = getPriority(), exists = existsSync, read = (f) => readFileSync(f, 'utf8'), digests = currentDigests, head = repoHead, readBytes } = {}) {
  const i = argv.indexOf('--after-control'); const f = i > 0 ? argv[i + 1] : null;
  if (!f) return 'refused: --after-control <release file> is required (runs only after control)';
  if (!exists(f)) return `refused: ${f} is missing`;
  const lines = read(f).split('\n').map((l) => l.replace(/\r$/, ''));
  if (!RELEASE_VERDICTS.includes(lines[0])) return `refused: first line of ${f} is not exactly one of: ${RELEASE_VERDICTS.join(' | ')}`;
  const field = (k) => { const hits = lines.filter((l) => l.startsWith(`${k}: `)); return hits.length === 1 ? hits[0].slice(k.length + 2).trim() : null; };
  const c = field('commit'); const h = head();
  if (!c || !/^[0-9a-f]{7,40}$/.test(c)) return 'refused: release file must name exactly one commit (7-40 lowercase hex)';
  if (!h || !h.startsWith(c)) return `refused: release commit ${c} is not the repo HEAD ${h}`;
  const want = digests();
  for (const [k, v] of Object.entries(want)) { const got = field(k); if (got !== v) return `refused: ${k} digest ${got} != file ${v}`; }
  // CoS 00:33: the per-entry M_cal input is covered by the release; the cap is checked here too (before any work).
  let mc; try { mc = loadMcal(argv, readBytes ? { readBytes } : {}); parseCap(argv); } catch (e) { return `refused: ${e.message}`; }
  const rel = lines.filter((l) => l.startsWith('mcal-file: ')).length > 1 ? 'dup' : field('mcal-file');
  if (rel === 'dup') return 'refused: release file names mcal-file more than once';
  if (mc && rel !== mc.sha256) return `refused: mcal-file digest ${rel} != file ${mc.sha256}`;
  if (!mc && rel !== null) return 'refused: the release names an mcal-file but --mcal-file was not given';
  // L-R5-6: the release binds cap, reps and entries (each line exactly once, equal to the effective argv).
  let cap, run; try { cap = parseCap(argv); run = parseRun(argv); } catch (e) { return `refused: ${e.message}`; }
  const rc = field('cap-core-h'), rr = field('reps'), re = field('entries');
  if (rc === null || !/^\d+(\.\d+)?$/.test(rc) || Number(rc) !== cap.cap_core_h) return `refused: release cap-core-h ${rc} != effective --cap-core-h ${cap.cap_core_h} (one line required)`;
  if (rr === null || rr !== String(run.R)) return `refused: release reps ${rr} != effective --reps ${run.R} (one line required)`;
  if (re === null || re !== run.entries) return `refused: release entries ${re} != effective --entries ${run.entries} (one line required)`;
  if (priority !== 19) return `refused: niceness ${priority}, must be 19 (nice -n 19 ionice -c3)`;
  return null;
}
if (!isMainThread) {
  parentPort.on('message', ({ ei, r0, r1, M, map, cells }) => {
    // L-R3-2: this worker thread's own CPU (the process-wide cpuUsage counter overcounts in worker_threads).
    const e = ENTRIES[ei]; const lumped = { map, cells }; const c0 = process.threadCpuUsage();
    const out = []; for (let rep = r0; rep < r1; rep++) out.push({ rep, ...replicate(e, rep, M, lumped) });
    const c = process.threadCpuUsage(c0);
    parentPort.postMessage({ ei, out, cpu_s: (c.user + c.system) / 1e6 });
  });
} else if (process.argv[1] === SELF) {
  const why = guard(process.argv);
  if (why) { console.error(`wave2-calibrate: ${why}`); process.exit(2); }
  const arg = (k, d) => { const i = process.argv.indexOf(k); return i > 0 ? process.argv[i + 1] : d; };
  const { R, idx } = parseRun(process.argv); // validated and bound to the release by guard (L-R5-6)
  const outFile = arg('--out', fileURLToPath(new URL('./wave2-results.json', import.meta.url)));
  const runDir = arg('--run-dir', '/workspace/rng-backup/calibration-run-w2');
  const mc = loadMcal(process.argv); const { cap_core_h, budget_core_s } = parseCap(process.argv); // validated by guard
  mkdirSync(runDir, { recursive: true });
  const log = (m) => appendFileSync(join(runDir, 'progress.log'), `${new Date().toISOString()} ${m}\n`);
  const sha = (f) => createHash('sha256').update(readFileSync(new URL(f, import.meta.url))).digest('hex');
  const digests = { wave1_source: sha('./wave1-source.mjs'), adapter: sha('../labkit/aes-ctr-ref.mjs'), statistic: sha('../statistic/wave2-statistic.mjs'), wave1_statistic: sha('../statistic/wave1-statistic.mjs'), 'wave2-source.mjs': sha('./wave2-source.mjs'), 'wave2-calibrate.mjs': sha('./wave2-calibrate.mjs'), R };
  const nW = Math.max(1, Math.min(availableParallelism(), 8));
  const CH = 25; const meter = cpuMeter(runDir, budget_core_s); let over = meter.over();
  if (over) { log(`budget ${budget_core_s} core-s (cap ${cap_core_h} core-h) already used (${meter.total}): refusing to start`); console.error('wave2-calibrate: refused: core-hour budget already used'); process.exit(3); }
  const workers = Array.from({ length: nW }, () => new Worker(SELF));
  const runEntry = (ei, M, lumped) => new Promise((done, fail) => {
    const tasks = []; for (let r = 0; r < R; r += CH) tasks.push({ ei, r0: r, r1: Math.min(R, r + CH), M, map: lumped.map, cells: lumped.cells });
    const out = []; let next = 0, pending = 0;
    const finish = () => { for (const w of workers) { w.removeAllListeners('message'); w.off('error', fail); } done({ out }); };
    const feed = (wk) => { if (!over && next < tasks.length) { pending += 1; wk.postMessage(tasks[next++]); } else if (pending === 0) finish(); };
    for (const wk of workers) {
      wk.on('message', (m) => { out.push(...m.out); if (meter.add(m.cpu_s)) over = true; pending -= 1; feed(wk); });
      wk.once('error', fail);
    }
    for (const wk of workers) feed(wk);
  });
  const t0 = Date.now(); const rows = [];
  for (const ei of idx) {
    if (over) { log(`budget ${budget_core_s} core-s (cap ${cap_core_h} core-h) reached: stopping before entry ${ei}`); break; }
    const e = ENTRIES[ei];
    const f = join(runDir, `entry-${String(ei).padStart(2, '0')}.json`);
    if (existsSync(f)) {
      const prev = JSON.parse(readFileSync(f, 'utf8'));
      if (JSON.stringify(prev.digests) === JSON.stringify(digests) && prev.row.M_cal === mCalFor(e, mc)) { rows.push(prev.row); log(`entry ${ei} ${e.id}: reused ${prev.row.verdict}`); continue; }
      log(`entry ${ei} ${e.id}: stale file (digests or M_cal differ), recomputing`);
    }
    const te = Date.now(); log(`entry ${ei} ${e.id}: start`);
    const M = mCalFor(e, mc); const lumped = S.lumpExact(S.lawExact(e), M);
    const { out } = await runEntry(ei, M, lumped);
    if (out.length < R) { log(`entry ${ei} ${e.id}: INCOMPLETE (${out.length}/${R} reps, budget) - not recorded`); break; }
    const reps = out.sort((a, b) => a.rep - b.rep);
    const ps = reps.map((x) => x.p); const os = reps.map((x) => x.outcomes);
    let minOut = Infinity, maxOut = 0, sum = 0; for (const o of os) { minOut = Math.min(minOut, o); maxOut = Math.max(maxOut, o); sum += o; }
    let mE = Infinity; for (const p of lumped.cells) mE = Math.min(mE, p * M);
    const v = a6Verdict(ps, minOut);
    const row = { id: e.id, stream: e.stream, reps: reps.length, M_cal: M, cells: lumped.cells.length, df: lumped.cells.length - 1, minE: +mE.toFixed(3),
      outcomes_min: minOut, outcomes_max: maxOut, outcomes_mean: sum / os.length, ks_D: +v.ks.D.toFixed(5), ks_p_asymptotic_stephens: +v.ks.p.toPrecision(4),
      flags_0_01: v.flags, verdict: v.pass ? 'PASS' : 'FAIL', pvalue_sha256: createHash('sha256').update(JSON.stringify(ps)).digest('hex'), pvalues: ps };
    writeFileSync(`${f}.tmp`, JSON.stringify({ digests, row }) + '\n'); renameSync(`${f}.tmp`, f);
    rows.push(row);
    log(`entry ${ei} ${e.id}: done in ${Math.round((Date.now() - te) / 1000)} s (cpu total ${Math.round(meter.total)} s): D ${row.ks_D} KS p ${row.ks_p_asymptotic_stephens} flags ${v.flags} ${row.verdict}`);
  }
  for (const w of workers) await w.terminate();
  const doc = {
    what: 'A6 calibration of the 26 wave-2 EBC entries through THE wave-2 statistic module on the labkit reference stream (verification, NOT a counted evidence run; evidence gate stays CLOSED). No automatic re-run on a FAIL (CoS 21:55).',
    date: new Date().toISOString(), node: process.version, openssl: process.versions.openssl,
    statistic: { id: S.STATISTIC_ID, file: 'verification/statistic/wave2-statistic.mjs', sha256: digests.statistic, wave1_statistic_sha256: digests.wave1_statistic },
    adapter: { id: ADAPTER_ID, key_hex: KEY_HEX, iv: 'BE32(stream) || BE32(rep) || 0^64; stream = entry index + 101, rep = 0..R-1', file_sha256: digests.adapter },
    harness_sha256: { 'wave2-source.mjs': digests['wave2-source.mjs'], 'wave2-calibrate.mjs': digests['wave2-calibrate.mjs'], 'wave1-source.mjs': digests.wave1_source },
    rule: { R, M_cal: mCalRecord(mc, idx), ks_alpha: A6.KS_ALPHA, flag_level: A6.FLAG, flag_interval: A6.FLAGS, budget_core_s, cap_core_h },
    cpu_core_s_cumulative: Math.round(meter.total), budget_reached: over, seconds_this_invocation: Math.round((Date.now() - t0) / 1000), results: rows,
  };
  writeFileSync(outFile, JSON.stringify(doc) + '\n');
  log(`assembled ${rows.length} entries -> ${outFile}`);
  console.log(`${rows.filter((r) => r.verdict === 'PASS').length}/${rows.length} PASS -> ${outFile}`);
}
