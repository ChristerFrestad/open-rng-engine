#!/usr/bin/env node
// A6 calibration of the 26 wave-2 EBC entries (CoS 22:32): THE wave-2 statistic module fed the labkit AES-256-CTR
// reference stream by wave2-source.mjs. VERIFICATION, not a counted evidence run: no battery tool, evidence gate CLOSED.
// R = 1000 reps x 26 entries; M_cal 4.2e6 pairs (serial d = 641), 500,000 otherwise (W2-C1).
// WRITTEN, NOT RUN: it runs only after the control of this code (CONTROL-REQUEST-3), on the box, at idle priority,
// within a hard budget of 10 core-hours. Guards (all refuse before any work):
//   --after-control <release file>  required; exact first-line verdict, the commit = repo HEAD, the DIGEST_FILES digests
//                                   (3 wave-2 files + wave1-statistic, labkit stream, wave1-source: L-R3-1, L-R4-3);
//   process niceness must be 19 (start it with: nice -n 19 ionice -c3 node ... ); SCHED_IDLE is the operator's choice;
//   cumulative worker CPU time is checked after every task; at >= 10 core-h the run stops (entries done are kept).
// Resumable per entry (<run-dir>/entry-NN.json, atomic, with digests). Default run dir under /workspace/rng-backup.
// Usage: nice -n 19 ionice -c3 node verification/calibration/wave2-calibrate.mjs --after-control F [--entries i,j] [--reps R] [--run-dir D] [--out F]
import { Worker, isMainThread, parentPort } from 'node:worker_threads';
import { createHash } from 'node:crypto';
import { appendFileSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { availableParallelism, getPriority } from 'node:os';
import { fileURLToPath } from 'node:url';
import { ENTRIES, STATISTIC as S, mCal, replicate } from './wave2-source.mjs';
import { a6Verdict, A6 } from '../statistic/wave1-statistic.mjs';
import { ADAPTER_ID, KEY_HEX } from '../labkit/aes-ctr-ref.mjs';

export const BUDGET_CORE_S = 10 * 3600;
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
export function guard(argv, { priority = getPriority(), exists = existsSync, read = (f) => readFileSync(f, 'utf8'), digests = currentDigests, head = repoHead } = {}) {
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
  const R = Number(arg('--reps', A6.R));
  const which = arg('--entries', null);
  const idx = which ? which.split(',').map(Number) : ENTRIES.map((_, i) => i);
  const outFile = arg('--out', fileURLToPath(new URL('./wave2-results.json', import.meta.url)));
  const runDir = arg('--run-dir', '/workspace/rng-backup/calibration-run-w2');
  mkdirSync(runDir, { recursive: true });
  const log = (m) => appendFileSync(join(runDir, 'progress.log'), `${new Date().toISOString()} ${m}\n`);
  const sha = (f) => createHash('sha256').update(readFileSync(new URL(f, import.meta.url))).digest('hex');
  const digests = { wave1_source: sha('./wave1-source.mjs'), adapter: sha('../labkit/aes-ctr-ref.mjs'), statistic: sha('../statistic/wave2-statistic.mjs'), wave1_statistic: sha('../statistic/wave1-statistic.mjs'), 'wave2-source.mjs': sha('./wave2-source.mjs'), 'wave2-calibrate.mjs': sha('./wave2-calibrate.mjs'), R };
  const nW = Math.max(1, Math.min(availableParallelism(), 8));
  const CH = 25; const meter = cpuMeter(runDir); let over = meter.over();
  if (over) { log(`budget ${BUDGET_CORE_S} core-s already used (${meter.total}): refusing to start`); console.error('wave2-calibrate: refused: core-hour budget already used'); process.exit(3); }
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
    if (over) { log(`budget ${BUDGET_CORE_S} core-s reached: stopping before entry ${ei}`); break; }
    const e = ENTRIES[ei];
    const f = join(runDir, `entry-${String(ei).padStart(2, '0')}.json`);
    if (existsSync(f)) {
      const prev = JSON.parse(readFileSync(f, 'utf8'));
      if (JSON.stringify(prev.digests) === JSON.stringify(digests)) { rows.push(prev.row); log(`entry ${ei} ${e.id}: reused ${prev.row.verdict}`); continue; }
      log(`entry ${ei} ${e.id}: stale file (digests differ), recomputing`);
    }
    const te = Date.now(); log(`entry ${ei} ${e.id}: start`);
    const M = mCal(e); const lumped = S.lumpExact(S.lawExact(e), M);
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
    rule: { R, M_cal: 'W2-C1: 4.2e6 pairs (serial d = 641), 500,000 otherwise', ks_alpha: A6.KS_ALPHA, flag_level: A6.FLAG, flag_interval: A6.FLAGS, budget_core_s: BUDGET_CORE_S },
    cpu_core_s_cumulative: Math.round(meter.total), budget_reached: over, seconds_this_invocation: Math.round((Date.now() - t0) / 1000), results: rows,
  };
  writeFileSync(outFile, JSON.stringify(doc) + '\n');
  log(`assembled ${rows.length} entries -> ${outFile}`);
  console.log(`${rows.filter((r) => r.verdict === 'PASS').length}/${rows.length} PASS -> ${outFile}`);
}
