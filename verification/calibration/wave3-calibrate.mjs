#!/usr/bin/env node
// A6 calibration of the 12 wave-3 overlaps entries (df-design-v3-wave3 §4; CoS 05:52): THE wave-3 statistic fed the
// labkit AES-256-CTR reference stream by wave3-source.mjs. VERIFICATION, not a counted evidence run; evidence gate CLOSED.
// R = 1000 reps x 12 entries at n_cal = max(10^7, 100 k) outcomes. WRITTEN, NOT RUN: it runs only after control, with a
// release in the wave-2 shape (calib-lib.mjs: verdict line, commit = HEAD, the DIGEST_FILES digests, mcal-file,
// cap-core-h / reps / entries lines), at niceness 19, within the core-hour cap (default 10, max 60), resumable per entry
// (WAL + checkpoint, cpu-total.json). Before any work every selected entry must be dense with the evidence layout.
//   --dry-run  validates the argv (no release needed) and prints the cost estimate; it runs nothing and writes nothing.
// Usage: nice -n 19 ionice -c3 node verification/calibration/wave3-calibrate.mjs --after-control F [--entries i,j] [--reps R]
//        [--run-dir D] [--out F] [--mcal-file F] [--cap-core-h N] | --dry-run [same flags]
import { Worker, isMainThread, parentPort } from 'node:worker_threads';
import { appendFileSync, mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { availableParallelism, getPriority } from 'node:os';
import { fileURLToPath } from 'node:url';
import * as L from './calib-lib.mjs';
import { ENTRIES, STATISTIC as S, mCal, layoutCheck, replicate } from './wave3-source.mjs';
import * as W1 from '../statistic/wave1-statistic.mjs';
import { ADAPTER_ID, KEY_HEX } from '../labkit/aes-ctr-ref.mjs';

export const WAVE = 3;
export const DIGEST_FILES = Object.freeze({ 'wave3-statistic.mjs': '../statistic/wave3-statistic.mjs', 'wave3-source.mjs': './wave3-source.mjs', 'wave3-calibrate.mjs': './wave3-calibrate.mjs',
  'calib-lib.mjs': './calib-lib.mjs', 'wave1-statistic.mjs': '../statistic/wave1-statistic.mjs', 'labkit/aes-ctr-ref.mjs': '../labkit/aes-ctr-ref.mjs', 'wave1-source.mjs': './wave1-source.mjs' });
export const currentDigests = () => L.fileDigests(DIGEST_FILES, import.meta.url);
export const parseRun = (argv) => L.parseRun(argv, ENTRIES.length, W1.A6.R);
// an mcal-file value must keep the entry dense with the evidence layout (lambda >= 100) and give >= 10^6 outcomes (HoQ)
const validateM = (e, v) => { if (v < W1.A6.N) throw new Error(`--mcal-file: ${e.id}: ${v} < ${W1.A6.N} outcomes (HoQ minimum)`); try { layoutCheck(e, v); } catch (x) { throw new Error(`--mcal-file: ${x.message}`); } };
export const loadMcal = (argv, o = {}) => L.loadMcal(argv, ENTRIES, validateM, o);
export const mCalFor = (e, mc) => L.mCalFor(e, mc, mCal);
export const DEFAULT_TEXT = 'df-design-v3-wave3 §2: n_cal = max(10^7, 100 k) outcomes';
export const guard = (argv, o = {}) => L.guard(argv, { priority: getPriority(), ...o }, { digests: currentDigests, loadMcal, parseRun });
// Cost basis (design §4). L-R9-2 (CONTROL-RESULT-9 7ac58c41; DECISIONS 08:51): c measured on THIS code (wave3-source
// replicate: RefStream -> refSource -> S.Overlaps), single thread, nice 19, non-calibration streams 901..912, reps 0..2
// at n = 2e6 (a25-8-build-notes/lr92/bench-w3.out). c = the highest of the 3 reps, rounded up to 2 significant digits;
// Lehmer-52 uses the control round's higher independent measurement (5.5-6.1e-7 vs 5.23-5.41e-7 here). The 1.25 margin
// is applied on top (costEstimate). The WAVE2-CAL-RUN basis understated Lehmer about 5x (1.12e-7).
export const C_MEASURED = Object.freeze({
  'randomInt/overlaps/min-0-max-2': 5.0e-8, 'randomInt/overlaps/min-1-max-7': 3.6e-8, 'randomInt/overlaps/min-1-max-38': 3.6e-8,
  'randomInt/overlaps/min-1-max-53': 3.8e-8, 'randomInt/overlaps/min-0-max-100': 3.7e-8, 'randomInt/overlaps/min-0-max-2147483649': 5.7e-8,
  'randomInt/overlaps/min-0-max-4294967296': 2.7e-8, 'randomInt/overlaps/min-0-max-38': 4.2e-8, 'randomInt/overlaps/min-0-max-54': 3.9e-8,
  'randomInt/overlaps/min-0-max-4294967297': 7.3e-8, 'randomInt/overlaps/min-0-max-281474976710656': 3.8e-8, 'shuffle/overlaps/lehmer-52': 6.1e-7,
});
export function cPerOutcome(e) {
  const c = C_MEASURED[e.id];
  if (typeof c !== 'number') throw new Error(`cost basis: no measured c for ${e.id}`);
  return c;
}
export const COST_BASIS = 'df-design-v3-wave3 §4: R x n_cal x c x 1.25; c measured on the wave-3 code (L-R9-2): single thread, nice 19, streams 901..912, 3 reps x 2e6 outcomes, max rep rounded up (2.7e-8 .. 7.3e-8 randomInt, 6.1e-7 Lehmer-52 = control-round upper bound); see a25-8-build-notes/lr92/bench-w3.out';
export const LOADED_CORE_H = 5.0;
export const LOADED_BASIS = 'CONTROL-RESULT-10 97230484 (L-R9-2 item): measured under suite load (load average ~11): entry 9 9.15e-8, entry 10 6.06e-8, Lehmer 6.46e-7 -> about 5.0 core-h at R = 1000 with the 1.25 margin; CoS 10:15 release budget';
export function dryRun(argv) {
  const { R, idx } = parseRun(argv); const mc = loadMcal(argv); const { cap_core_h } = L.parseCap(argv);
  const rows = idx.map((i) => { const e = ENTRIES[i]; const n = mCalFor(e, mc); const lc = layoutCheck(e, n);
    return { index: i, id: e.id, stream: e.stream, M_cal: n, d: e.d, t: e.t, k: lc.at_n_cal.k, df: lc.at_n_cal.df, lambda_n_cal: +lc.lambda_n_cal.toFixed(2), outcomes_per_rep: n, c_core_s_per_outcome: cPerOutcome(e) }; });
  const est = L.costEstimate({ wave: WAVE, rows, R, cap_core_h, workers: Math.max(1, Math.min(availableParallelism(), 8)), basis: COST_BASIS });
  // O-R10-1 (CONTROL-RESULT-10 97230484; CoS 10:15): total_core_h is a quiet-box single-thread estimate; the release
  // budget is the loaded figure (control round 10 under suite load, load average ~11), still with the cap of 10.
  // O-R12-1 (CONTROL-RESULT-12 3ef65a3d; CoS 13:42): the loaded figure is for the default plan, decided by the effective
  // VALUES (R = 1000, all 12 entries in order, every M_cal at its default), not by whether --reps / --entries are present.
  const full = R === W1.A6.R && idx.length === ENTRIES.length && idx.every((v, i) => v === i) && rows.every((r) => r.M_cal === mCal(ENTRIES[r.index]));
  return { ...est, estimate_kind: 'quiet-box single-thread estimate (total_core_h)', loaded_core_h: full ? LOADED_CORE_H : null,
    loaded_basis: LOADED_BASIS, release_budget_core_h: full ? LOADED_CORE_H : null,
    text: `wave 3: ${est.total_core_h} core-h quiet-box single-thread estimate; ${full ? `${LOADED_CORE_H.toFixed(1)} core-h loaded (release budget)` : 'loaded figure: defaults only'}; cap ${cap_core_h}` };
}
export function rowOf(e, M, reps) { const lc = layoutCheck(e, M); return L.a6Row(W1, e, M, reps, { d: e.d, t: e.t, k: lc.at_n_cal.k, df: lc.at_n_cal.df, lambda: +lc.lambda_n_cal.toFixed(3), layout_at_n_cal: lc.at_n_cal, layout_at_evidence_n: lc.at_evidence_n }); }
export const runTask = ({ ei, r0, r1, M }) => { const e = ENTRIES[ei]; const out = []; for (let rep = r0; rep < r1; rep++) out.push({ rep, ...replicate(e, rep, M) }); return out; };

const SELF = fileURLToPath(import.meta.url);
if (!isMainThread) {
  parentPort.on('message', (t) => { const c0 = process.threadCpuUsage(); const out = runTask(t); const c = process.threadCpuUsage(c0); parentPort.postMessage({ out, cpu_s: (c.user + c.system) / 1e6 }); });
} else if (process.argv[1] === SELF) {
  if (process.argv.includes('--dry-run')) {
    try { console.log(JSON.stringify(dryRun(process.argv), null, 1)); process.exit(0); } catch (e) { console.error(`wave3-calibrate: refused: ${e.message}`); process.exit(2); }
  }
  const why = guard(process.argv);
  if (why) { console.error(`wave3-calibrate: ${why}`); process.exit(2); }
  const arg = (k, d) => { const i = process.argv.indexOf(k); return i > 0 ? process.argv[i + 1] : d; };
  const { R, idx } = parseRun(process.argv);
  const outFile = arg('--out', fileURLToPath(new URL('./wave3-results.json', import.meta.url)));
  const runDir = arg('--run-dir', '/workspace/rng-backup/calibration-run-w3');
  const mc = loadMcal(process.argv); const { cap_core_h, budget_core_s } = L.parseCap(process.argv);
  for (const i of idx) layoutCheck(ENTRIES[i], mCalFor(ENTRIES[i], mc)); // refuses before any work
  mkdirSync(runDir, { recursive: true });
  const log = (m) => appendFileSync(join(runDir, 'progress.log'), `${new Date().toISOString()} ${m}\n`);
  const digests = { ...currentDigests(), R };
  const meter = L.cpuMeter(runDir, budget_core_s);
  if (meter.over()) { log(`budget ${budget_core_s} core-s already used (${meter.total}): refusing to start`); console.error('wave3-calibrate: refused: core-hour budget already used'); process.exit(3); }
  const nW = Math.max(1, Math.min(availableParallelism(), 8)); const workers = Array.from({ length: nW }, () => new Worker(SELF)); const free = [...workers];
  const exec = (t) => new Promise((done, fail) => { const w = free.pop(); w.once('message', (m) => { free.push(w); w.off('error', fail); done(m); }); w.once('error', fail); w.postMessage(t); });
  const t0 = Date.now();
  const { rows, over } = await L.runEntries({ entries: ENTRIES, idx, R, mFor: (e) => mCalFor(e, mc), runDir, digests, exec, meter, log, rowOf, parallel: nW });
  for (const w of workers) await w.terminate();
  writeFileSync(outFile, JSON.stringify({
    what: 'A6 calibration of the 12 wave-3 overlaps entries through THE wave-3 statistic module on the labkit reference stream (verification, NOT a counted evidence run; evidence gate stays CLOSED). No automatic re-run on a FAIL.',
    date: new Date().toISOString(), node: process.version, openssl: process.versions.openssl,
    statistic: { id: S.STATISTIC_ID, file: 'verification/statistic/wave3-statistic.mjs', sha256: digests['wave3-statistic.mjs'] },
    adapter: { id: ADAPTER_ID, key_hex: KEY_HEX, iv: 'BE32(stream) || BE32(rep) || 0^64; stream = entry index + 201, rep = 0..R-1', file_sha256: digests['labkit/aes-ctr-ref.mjs'] },
    harness_sha256: digests, rule: { R, M_cal: L.mCalRecord(mc, idx, ENTRIES, mCal, DEFAULT_TEXT), ks_alpha: W1.A6.KS_ALPHA, flag_level: W1.A6.FLAG, flag_interval: W1.A6.FLAGS, budget_core_s, cap_core_h },
    cpu_core_s_cumulative: Math.round(meter.total), budget_reached: over, seconds_this_invocation: Math.round((Date.now() - t0) / 1000), results: rows,
  }) + '\n');
  log(`assembled ${rows.length} entries -> ${outFile}`);
  console.log(`${rows.filter((r) => r.verdict === 'PASS').length}/${rows.length} PASS -> ${outFile}`);
}
