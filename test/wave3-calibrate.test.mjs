// Wave-3 calibration tool (CoS 05:52): written, NOT run. Release in the wave-2 shape, n_cal = max(1e7, 100 k), streams
// 201..212, layout at n_cal = layout at 1e9 and dense, WAL/checkpoint resume (calib-lib), --dry-run cost only.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { ENTRIES, STREAM_BASE, mCal, layoutCheck, replicate, refSource } from '../verification/calibration/wave3-source.mjs';
import * as W from '../verification/calibration/wave3-calibrate.mjs';
import { repoHead } from '../verification/calibration/calib-lib.mjs';
import * as S from '../verification/statistic/wave3-statistic.mjs';

const SHAPE = ['cap-core-h: 10', 'reps: 1000', 'entries: all'];
const sha = (f) => createHash('sha256').update(readFileSync(f)).digest('hex');
const release = (extra = {}, shape = SHAPE) => { const D = { ...W.currentDigests(), ...extra.d }; return [extra.first ?? 'VERDICT: PASS', `commit: ${extra.commit ?? repoHead().slice(0, 7)}`, ...Object.entries(D).map(([k, v]) => `${k}: ${v}`), ...shape, ...(extra.lines ?? [])].join('\n') + '\n'; };
const g = (argv, text, o = {}) => W.guard(['node', 'x', '--after-control', 'F', ...argv], { exists: () => true, read: () => text, priority: 19, ...o });

test('plan: 12 entries on streams 201..212, n_cal = max(1e7, 100 k), each dense with the evidence layout', () => {
  assert.equal(ENTRIES.length, 12); assert.equal(STREAM_BASE, 201);
  assert.deepEqual(ENTRIES.map((e) => e.stream), Array.from({ length: 12 }, (_, i) => 201 + i));
  for (const e of ENTRIES) {
    const n = mCal(e); assert.equal(n, Math.max(1e7, 100 * e.d ** e.t), e.id);
    const lc = layoutCheck(e, n); assert.deepEqual(lc.at_n_cal, lc.at_evidence_n); assert.ok(lc.lambda_n_cal >= 100, e.id);
  }
  assert.equal(mCal(ENTRIES[9]), 41088100); // d = 641, t = 2
  assert.throws(() => layoutCheck(ENTRIES[0], 1e6), /not dense/);
});
test('release: the wave-2 shape with the seven wave-3 digests; every refusal is before any work', () => {
  const D = W.currentDigests();
  assert.deepEqual(Object.keys(D), ['wave3-statistic.mjs', 'wave3-source.mjs', 'wave3-calibrate.mjs', 'calib-lib.mjs', 'wave1-statistic.mjs', 'labkit/aes-ctr-ref.mjs', 'wave1-source.mjs']);
  assert.equal(D['calib-lib.mjs'], sha('verification/calibration/calib-lib.mjs')); assert.equal(D['wave1-source.mjs'], sha('verification/calibration/wave1-source.mjs'));
  assert.equal(g([], release()), null);
  assert.equal(g([], release({ first: 'VERDICT: PASS-WITH-FINDINGS (no Medium or higher)' })), null);
  for (const bad of ['VERDICT: PASS-WITH-FINDINGS', 'VERDICT: PASS ', '']) assert.match(g([], release({ first: bad })), /first line/);
  assert.match(g([], release({ commit: '0000000' })), /not the repo HEAD/);
  for (const k of Object.keys(D)) assert.match(g([], release({ d: { [k]: 'f'.repeat(64) } })), /digest/, k);
  assert.match(g([], release().split('\n').filter((l) => !l.startsWith('calib-lib.mjs')).join('\n')), /calib-lib\.mjs digest null/);
  assert.match(g([], release(), { priority: 0 }), /niceness 0/);
  assert.match(g(['--cap-core-h', '20'], release()), /release cap-core-h 10 != effective --cap-core-h 20/);
  assert.equal(g(['--cap-core-h', '20'], release({}, ['cap-core-h: 20', 'reps: 1000', 'entries: all'])), null);
  assert.match(g(['--cap-core-h', '61'], release({}, ['cap-core-h: 61', 'reps: 1000', 'entries: all'])), /<= 60/);
  assert.match(g(['--entries', '2,9'], release()), /release entries all != effective --entries 2,9/);
  assert.equal(g(['--entries', '2,9', '--reps', '50'], release({}, ['cap-core-h: 10', 'reps: 50', 'entries: 2,9'])), null);
  assert.match(g(['--entries', '12'], release()), /not an entry index/);
  // a wave-2 style release (no wave-3 digests) does not unlock wave 3
  assert.match(g([], ['VERDICT: PASS', `commit: ${repoHead().slice(0, 7)}`, ...SHAPE].join('\n')), /wave3-statistic\.mjs digest null/);
  assert.match(W.guard(['node', 'x']), /--after-control/);
});
// O-R9-1 (CONTROL-RESULT-9; CoS 08:51): a duplicate key is refused however it is spelled (\/ escape, \u escape), at any position
const escForms = (id) => [id.replace('/', '\\/'), id.replace(/[a-z]/, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`)];
test('O-R9-1: --mcal-file refuses duplicate keys, including escaped duplicates (\\/ and \\u), never last-wins', () => {
  const id = ENTRIES[3].id; assert.ok(id.includes('/'));
  for (const alt of escForms(id)) {
    assert.equal(JSON.parse(`{"${alt}": 1}`)[id], 1, 'the escaped spelling decodes to the same key');
    for (const bad of [`{"${id}": 2e7, "${alt}": 3e7}`, `{"${alt}": 3e7, "${id}": 2e7}`, `{"${alt}": 2e7, "${alt}": 2e7}`])
      assert.throws(() => W.loadMcal(['--mcal-file', 'm'], { readBytes: () => Buffer.from(bad) }), /named more than once/, bad);
  }
  assert.equal(W.loadMcal(['--mcal-file', 'm'], { readBytes: () => Buffer.from(`{"${escForms(id)[0]}": 2e7}`) }).values[id], 2e7, 'one escaped key alone is fine');
});
test('--mcal-file: by entry id, dense with the evidence layout and >= 1e6 outcomes, bound by the release', () => {
  const id = ENTRIES[3].id; const file = JSON.stringify({ [id]: 2e7 }); const rb = () => Buffer.from(file);
  const mc = W.loadMcal(['--mcal-file', 'm.json'], { readBytes: rb }); assert.equal(W.mCalFor(ENTRIES[3], mc), 2e7); assert.equal(W.mCalFor(ENTRIES[4], mc), 1e7);
  for (const [bad, re] of [[`{"${id}": 2000000}`, /not dense/], [`{"${ENTRIES[0].id}": 999999}`, /HoQ minimum/], ['{"nope": 5}', /unknown entry id/], ['{}', /empty/], [`{"${id}": 2e7, "${id}": 3e7}`, /more than once/]])
    assert.throws(() => W.loadMcal(['--mcal-file', 'm'], { readBytes: () => Buffer.from(bad) }), re, bad);
  assert.equal(g(['--mcal-file', 'm.json'], release({ lines: [`mcal-file: ${mc.sha256}`] }), { readBytes: rb }), null);
  assert.match(g(['--mcal-file', 'm.json'], release(), { readBytes: rb }), /mcal-file digest null/);
  assert.match(g([], release({ lines: [`mcal-file: ${mc.sha256}`] })), /--mcal-file was not given/);
});
test('--dry-run: cost estimate only (4.548 core-h at the defaults (L-R9-2 measured basis), inside the 10 core-h cap); runs and writes nothing', () => {
  const d = W.dryRun([]);
  assert.equal(d.dry_run, true); assert.equal(d.nothing_run, true); assert.equal(d.entries.length, 12); assert.equal(d.total_core_h, 4.548); assert.equal(d.estimate_kind, 'quiet-box single-thread estimate (total_core_h)'); assert.equal(d.loaded_core_h, 5.0); assert.equal(d.release_budget_core_h, 5.0); assert.equal(d.text, 'wave 3: 4.548 core-h quiet-box single-thread estimate; 5.0 core-h loaded (release budget); cap 10'); assert.ok(d.loaded_core_h < d.cap_core_h); assert.equal(d.fits_cap, true);
  assert.equal(d.entries[9].est_core_h, 1.041); assert.equal(d.entries[11].est_core_h, 2.118);
  for (const x of d.entries) assert.equal(x.c_core_s_per_outcome, W.C_MEASURED[x.id], x.id);
  assert.equal(Object.keys(W.C_MEASURED).length, 12); assert.match(d.basis ?? W.COST_BASIS, /measured on the wave-3 code/);
  assert.equal(W.dryRun(['--entries', '9', '--reps', '100']).total_core_h, 0.104);
  const r = spawnSync(process.execPath, ['verification/calibration/wave3-calibrate.mjs', '--dry-run', '--entries', '0,11'], { encoding: 'utf8', timeout: 900_000 });
  assert.equal(r.status, 0, r.stderr); const o = JSON.parse(r.stdout); assert.equal(o.total_core_h, 2.292);
  const n = spawnSync(process.execPath, ['verification/calibration/wave3-calibrate.mjs'], { encoding: 'utf8', timeout: 900_000 });
  assert.equal(n.status, 2); assert.match(n.stderr, /refused: --after-control/);
  const bad = spawnSync(process.execPath, ['verification/calibration/wave3-calibrate.mjs', '--dry-run', '--cap-core-h', '61'], { encoding: 'utf8', timeout: 900_000 });
  assert.equal(bad.status, 2); assert.match(bad.stderr, /<= 60/);
});
test('source + a tiny replicate (not a calibration): deterministic per (stream, rep), well formed; Lehmer reads lazily', () => {
  const fake = { below: (n) => n - 1 };
  assert.equal(refSource(ENTRIES[1], fake)(), 7 - 1 + 1 - 1 + 0); // min 1 + (r - 1) = 6
  const a = replicate(ENTRIES[1], 0, 2000), b = replicate(ENTRIES[1], 0, 2000), c = replicate(ENTRIES[1], 1, 2000);
  assert.deepEqual(a, b); assert.notDeepEqual(a, c); assert.equal(a.outcomes, 2000); assert.ok(a.p >= 0 && a.p <= 1);
  const l = replicate(ENTRIES[11], 0, 200); assert.equal(l.outcomes, 200); assert.ok(l.p >= 0 && l.p <= 1);
  const t = W.runTask({ ei: 1, r0: 0, r1: 2, M: 2000 }); assert.deepEqual(t.map((x) => x.rep), [0, 1]); assert.deepEqual(t[0], { rep: 0, ...a });
});
test('the tool: shared run loop (WAL + checkpoint), per-thread CPU, results record both layouts; wave-2 tool untouched', () => {
  const src = readFileSync('verification/calibration/wave3-calibrate.mjs', 'utf8');
  assert.match(src, /L\.runEntries\(/); assert.match(src, /process\.threadCpuUsage\(c0\)/); assert.doesNotMatch(src, /process\.cpuUsage\(/);
  assert.match(src, /layout_at_n_cal: lc\.at_n_cal, layout_at_evidence_n: lc\.at_evidence_n/);
  assert.match(src, /for \(const i of idx\) layoutCheck\(ENTRIES\[i\], mCalFor\(ENTRIES\[i\], mc\)\); \/\/ refuses before any work/);
  assert.match(src, /'\/workspace\/rng-backup\/calibration-run-w3'/);
  const row = W.rowOf(ENTRIES[9], 41088100, Array.from({ length: 1000 }, (_, rep) => ({ rep, p: (rep + 0.5) / 1000, outcomes: 41088100 })));
  assert.equal(row.k, 410881); assert.equal(row.df, 410240); assert.equal(row.lambda, 100); assert.equal(row.reps, 1000);
  assert.equal(S.STATISTIC_ID, 'open-rng-engine/wave3-statistic/v1');
});

// O-R12-1 (CONTROL-RESULT-12 3ef65a3d; CoS 13:42): the release command passes --reps 1000 (and may pass --entries / an
// M_cal file at the defaults); the loaded release budget follows the effective values, not the presence of the flags.
test('O-R12-1: dry-run loaded figure is decided by values: default R / entries / M_cal with flags -> 5.0; any other value -> null', () => {
  const D = (a) => W.dryRun(['node', 'x', '--dry-run', ...a]);
  const all = Array.from({ length: 12 }, (_, i) => i).join(',');
  const dir = mkdtempSync(join(tmpdir(), 'o-r121-'));
  try {
    const def = join(dir, 'mcal-default.json'); writeFileSync(def, JSON.stringify(Object.fromEntries(ENTRIES.map((e) => [e.id, mCal(e)]))));
    const up = join(dir, 'mcal-up.json'); writeFileSync(up, JSON.stringify({ [ENTRIES[0].id]: 2e7 }));
    for (const a of [[], ['--reps', '1000'], ['--entries', all], ['--reps', '1000', '--entries', all, '--mcal-file', def], ['--reps', '1000', '--cap-core-h', '10', '--mcal-file', def]]) {
      const d = D(a); assert.equal(d.loaded_core_h, W.LOADED_CORE_H, a.join(' ')); assert.equal(d.release_budget_core_h, W.LOADED_CORE_H, a.join(' ')); assert.match(d.text, /5\.0 core-h loaded \(release budget\)/, a.join(' '));
    }
    for (const a of [['--reps', '999'], ['--entries', '0'], ['--entries', [...all.split(',')].reverse().join(',')], ['--mcal-file', up]]) {
      const d = D(a); assert.equal(d.loaded_core_h, null, a.join(' ')); assert.equal(d.release_budget_core_h, null, a.join(' ')); assert.match(d.text, /loaded figure: defaults only/, a.join(' '));
    }
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
