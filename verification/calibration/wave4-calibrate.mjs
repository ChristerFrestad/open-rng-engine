#!/usr/bin/env node
// A6 calibration of the 3 wave-4 weightedPick entries (df-design-v3-wave4 §0, §4; CoS 05:52): THE wave-4 statistic fed
// the labkit AES-256-CTR reference stream by wave4-source.mjs. VERIFICATION, not a counted evidence run; evidence gate
// CLOSED. R = 1000 reps x 3 entries at the entry's M_cal (coupon 10^7, duplicates 10^6 blocks of b = 60 urns, overlaps 10^7),
// on the layout FIXED at M_cal (Q-W4-1). WRITTEN, NOT RUN: it runs only after control, with a
// release in the wave-2 shape (calib-lib.mjs: verdict line, commit = HEAD, the DIGEST_FILES digests, mcal-file,
// cap-core-h / reps / entries lines), at niceness 19, within the core-hour cap (default 10, max 60), resumable per entry
// (WAL + checkpoint, cpu-total.json). Before any work the pinned layout must accept every selected M (layoutAt).
//   --dry-run  validates the argv (no release needed) and prints the cost estimate; it runs nothing and writes nothing.
// Usage: nice -n 19 ionice -c3 node verification/calibration/wave4-calibrate.mjs --after-control F [--entries i,j] [--reps R]
//        [--run-dir D] [--out F] [--mcal-file F] [--cap-core-h N] | --dry-run [same flags]
import { Worker, isMainThread, parentPort } from 'node:worker_threads';
import { appendFileSync, mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { availableParallelism, getPriority } from 'node:os';
import { fileURLToPath } from 'node:url';
import * as L from './calib-lib.mjs';
import { ENTRIES, STATISTIC as S, mCal, meanOutcomes, replicate } from './wave4-source.mjs';
import * as W1 from '../statistic/wave1-statistic.mjs';
import { ADAPTER_ID, KEY_HEX } from '../labkit/aes-ctr-ref.mjs';

export const WAVE = 4;
export const DIGEST_FILES = Object.freeze({ 'wave4-statistic.mjs': '../statistic/wave4-statistic.mjs', 'wave4-source.mjs': './wave4-source.mjs', 'wave4-calibrate.mjs': './wave4-calibrate.mjs',
  'calib-lib.mjs': './calib-lib.mjs', 'wave1-statistic.mjs': '../statistic/wave1-statistic.mjs', 'labkit/aes-ctr-ref.mjs': '../labkit/aes-ctr-ref.mjs' });
export const currentDigests = () => L.fileDigests(DIGEST_FILES, import.meta.url);
export const parseRun = (argv) => L.parseRun(argv, ENTRIES.length, W1.A6.R);
// an mcal-file value may only raise M_cal (the layout is fixed at the entry's M_cal; layoutAt refuses a smaller M)
const validateM = (e, v) => { try { S.layoutAt(e, v); } catch (x) { throw new Error(`--mcal-file: ${x.message}`); } };
export const loadMcal = (argv, o = {}) => L.loadMcal(argv, ENTRIES, validateM, o);
export const mCalFor = (e, mc) => L.mCalFor(e, mc, mCal);
export const DEFAULT_TEXT = 'wave4-statistic ENTRIES M_cal (Q-W4-1: the layout is fixed at it): coupon 1e7, duplicates 1e6 blocks, overlaps 1e7';
export const guard = (argv, o = {}) => L.guard(argv, { priority: getPriority(), ...o }, { digests: currentDigests, loadMcal, parseRun });
// Cost basis (design §4): 4.3e-8 core-s per pick (WAVE2-CAL-RUN weightedPick rows) x 1.25; picks per rep = M_cal x
// mean outcomes per observation (exact). The design's 3.8 core-h was for first-duplicate; block collisions at b = 60 read
// u b = 360 picks per observation (D-W, Q-W4-5), so duplicates now costs more (see the dry run).
export const C_PER_PICK = 4.3e-8;
export const COST_BASIS = 'df-design-v3-wave4 §4: R x M_cal x mean outcomes x 4.3e-8 core-s per pick (WAVE2-CAL-RUN weightedPick rows) x 1.25; duplicates as block collisions u = 6, b = 60 (360 picks per block); not measured on the wave-4 code';
export function dryRun(argv) {
  const { R, idx } = parseRun(argv); const mc = loadMcal(argv); const { cap_core_h } = L.parseCap(argv);
  const rows = idx.map((i) => { const e = ENTRIES[i]; const M = mCalFor(e, mc); const lay = S.layoutAt(e, M); let mE = Infinity; for (const p of lay.cells) mE = Math.min(mE, p * M);
    return { index: i, id: e.id, stream: e.stream, kind: e.kind, M_cal: M, cells: lay.cells.length, df: lay.cells.length - 1, minE: +mE.toFixed(3), mean_outcomes_per_obs: +meanOutcomes(e).toFixed(6), outcomes_per_rep: M * meanOutcomes(e), c_core_s_per_outcome: C_PER_PICK }; });
  return L.costEstimate({ wave: WAVE, rows, R, cap_core_h, workers: Math.max(1, Math.min(availableParallelism(), 8)), basis: COST_BASIS });
}
export function rowOf(e, M, reps) { const lay = S.layoutAt(e, M); let mE = Infinity; for (const p of lay.cells) mE = Math.min(mE, p * M); return L.a6Row(W1, e, M, reps, { kind: e.kind, cells: lay.cells.length, df: lay.cells.length - 1, minE: +mE.toFixed(3), layout_M_cal: e.M_cal }); }
export const runTask = ({ ei, r0, r1, M }) => { const e = ENTRIES[ei]; const out = []; for (let rep = r0; rep < r1; rep++) out.push({ rep, ...replicate(e, rep, M) }); return out; };

const SELF = fileURLToPath(import.meta.url);
if (!isMainThread) {
  parentPort.on('message', (t) => { const c0 = process.threadCpuUsage(); const out = runTask(t); const c = process.threadCpuUsage(c0); parentPort.postMessage({ out, cpu_s: (c.user + c.system) / 1e6 }); });
} else if (process.argv[1] === SELF) {
  if (process.argv.includes('--dry-run')) {
    try { console.log(JSON.stringify(dryRun(process.argv), null, 1)); process.exit(0); } catch (e) { console.error(`wave4-calibrate: refused: ${e.message}`); process.exit(2); }
  }
  const why = guard(process.argv);
  if (why) { console.error(`wave4-calibrate: ${why}`); process.exit(2); }
  const arg = (k, d) => { const i = process.argv.indexOf(k); return i > 0 ? process.argv[i + 1] : d; };
  const { R, idx } = parseRun(process.argv);
  const outFile = arg('--out', fileURLToPath(new URL('./wave4-results.json', import.meta.url)));
  const runDir = arg('--run-dir', '/workspace/rng-backup/calibration-run-w4');
  const mc = loadMcal(process.argv); const { cap_core_h, budget_core_s } = L.parseCap(process.argv);
  for (const i of idx) S.layoutAt(ENTRIES[i], mCalFor(ENTRIES[i], mc)); // refuses before any work
  mkdirSync(runDir, { recursive: true });
  const log = (m) => appendFileSync(join(runDir, 'progress.log'), `${new Date().toISOString()} ${m}\n`);
  const digests = { ...currentDigests(), R };
  const meter = L.cpuMeter(runDir, budget_core_s);
  if (meter.over()) { log(`budget ${budget_core_s} core-s already used (${meter.total}): refusing to start`); console.error('wave4-calibrate: refused: core-hour budget already used'); process.exit(3); }
  const nW = Math.max(1, Math.min(availableParallelism(), 8)); const workers = Array.from({ length: nW }, () => new Worker(SELF)); const free = [...workers];
  const exec = (t) => new Promise((done, fail) => { const w = free.pop(); w.once('message', (m) => { free.push(w); w.off('error', fail); done(m); }); w.once('error', fail); w.postMessage(t); });
  const t0 = Date.now();
  const { rows, over } = await L.runEntries({ entries: ENTRIES, idx, R, mFor: (e) => mCalFor(e, mc), runDir, digests, exec, meter, log, rowOf, parallel: nW });
  for (const w of workers) await w.terminate();
  writeFileSync(outFile, JSON.stringify({
    what: 'A6 calibration of the 3 wave-4 weightedPick entries through THE wave-4 statistic module on the labkit reference stream (verification, NOT a counted evidence run; evidence gate stays CLOSED). No automatic re-run on a FAIL.',
    date: new Date().toISOString(), node: process.version, openssl: process.versions.openssl,
    statistic: { id: S.STATISTIC_ID, file: 'verification/statistic/wave4-statistic.mjs', sha256: digests['wave4-statistic.mjs'] },
    adapter: { id: ADAPTER_ID, key_hex: KEY_HEX, iv: 'BE32(stream) || BE32(rep) || 0^64; stream = entry index + 213, rep = 0..R-1', file_sha256: digests['labkit/aes-ctr-ref.mjs'] },
    harness_sha256: digests, rule: { R, M_cal: L.mCalRecord(mc, idx, ENTRIES, mCal, DEFAULT_TEXT), ks_alpha: W1.A6.KS_ALPHA, flag_level: W1.A6.FLAG, flag_interval: W1.A6.FLAGS, budget_core_s, cap_core_h },
    cpu_core_s_cumulative: Math.round(meter.total), budget_reached: over, seconds_this_invocation: Math.round((Date.now() - t0) / 1000), results: rows,
  }) + '\n');
  log(`assembled ${rows.length} entries -> ${outFile}`);
  console.log(`${rows.filter((r) => r.verdict === 'PASS').length}/${rows.length} PASS -> ${outFile}`);
}
