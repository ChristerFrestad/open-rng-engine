// Wave-4 calibration tool (CoS 05:52): written, NOT run. Release in the wave-2 shape, the layout FIXED at M_cal (Q-W4-1),
// streams 213..215, duplicates as block collisions (u = 6, b = 60), WAL/checkpoint resume (calib-lib), --dry-run cost only.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { ENTRIES, STREAM_BASE, mCal, meanOutcomes, refSource, replicate } from '../verification/calibration/wave4-source.mjs';
import * as W from '../verification/calibration/wave4-calibrate.mjs';
import { repoHead } from '../verification/calibration/calib-lib.mjs';
import * as S from '../verification/statistic/wave4-statistic.mjs';
import { RefStream } from '../verification/labkit/aes-ctr-ref.mjs';

const SHAPE = ['cap-core-h: 10', 'reps: 1000', 'entries: all'];
const release = (extra = {}, shape = SHAPE) => { const D = { ...W.currentDigests(), ...extra.d }; return [extra.first ?? 'VERDICT: PASS', `commit: ${repoHead().slice(0, 7)}`, ...Object.entries(D).map(([k, v]) => `${k}: ${v}`), ...shape, ...(extra.lines ?? [])].join('\n') + '\n'; };
const g = (argv, text, o = {}) => W.guard(['node', 'x', '--after-control', 'F', ...argv], { exists: () => true, read: () => text, priority: 19, ...o });

test('plan: 3 entries on streams 213..215 at the entry M_cal (1e7, 1e6 blocks, 1e7); exact mean outcomes', () => {
  assert.equal(STREAM_BASE, 213); assert.deepEqual(ENTRIES.map((e) => e.stream), [213, 214, 215]);
  assert.deepEqual(ENTRIES.map(mCal), [1e7, 1e6, 1e7]);
  assert.ok(Math.abs(meanOutcomes(ENTRIES[0]) - (10 + 10 / 3 + 10 / 6 - 10 / 4 - 10 / 7 - 10 / 9 + 1)) < 1e-12);
  assert.equal(meanOutcomes(ENTRIES[1]), 360); assert.equal(meanOutcomes(ENTRIES[2]), 6);
  assert.deepEqual(ENTRIES.map((e) => S.layoutAt(e, mCal(e)).cells.length), [115, 25, 729]);
  assert.throws(() => replicate(ENTRIES[1], 0, 999999), /refused/);
});
test('release: the wave-2 shape with the six wave-4 digests; every refusal is before any work', () => {
  const D = W.currentDigests();
  assert.deepEqual(Object.keys(D), ['wave4-statistic.mjs', 'wave4-source.mjs', 'wave4-calibrate.mjs', 'calib-lib.mjs', 'wave1-statistic.mjs', 'labkit/aes-ctr-ref.mjs']);
  assert.equal(g([], release()), null);
  assert.match(g([], release({ first: 'VERDICT: FAIL' })), /first line/);
  for (const k of Object.keys(D)) assert.match(g([], release({ d: { [k]: '0'.repeat(64) } })), /digest/, k);
  assert.match(g([], release(), { priority: 10 }), /niceness 10/);
  assert.match(g(['--reps', '10'], release()), /release reps 1000 != effective --reps 10/);
  assert.match(g(['--entries', '3'], release()), /not an entry index \(0\.\.2\)/);
  assert.match(g([], release().replace(/^wave4-source\.mjs: .*$/m, `wave3-source.mjs: ${'a'.repeat(64)}`)), /wave4-source\.mjs digest null/);
});
// O-R9-1 (CONTROL-RESULT-9; CoS 08:51): a duplicate key is refused however it is spelled (\/ escape, \u escape), at any position
const escForms = (id) => [id.replace('/', '\\/'), id.replace(/[a-z]/, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`)];
test('O-R9-1: --mcal-file refuses duplicate keys, including escaped duplicates (\\/ and \\u), never last-wins', () => {
  const id = ENTRIES[1].id; assert.ok(id.includes('/'));
  for (const alt of escForms(id)) {
    assert.equal(JSON.parse(`{"${alt}": 1}`)[id], 1, 'the escaped spelling decodes to the same key');
    for (const bad of [`{"${id}": 2e6, "${alt}": 3e6}`, `{"${alt}": 3e6, "${id}": 2e6}`, `{"${alt}": 2e6, "${alt}": 2e6}`])
      assert.throws(() => W.loadMcal(['--mcal-file', 'm'], { readBytes: () => Buffer.from(bad) }), /named more than once/, bad);
  }
  assert.equal(W.loadMcal(['--mcal-file', 'm'], { readBytes: () => Buffer.from(`{"${escForms(id)[0]}": 2e6}`) }).values[id], 2e6, 'one escaped key alone is fine');
});
test('--mcal-file: may only raise M_cal (the layout is fixed at the entry M_cal); bound by the release', () => {
  const id = ENTRIES[1].id; const file = JSON.stringify({ [id]: 2000000 }); const rb = () => Buffer.from(file);
  const mc = W.loadMcal(['--mcal-file', 'm'], { readBytes: rb }); assert.equal(W.mCalFor(ENTRIES[1], mc), 2e6); assert.equal(W.mCalFor(ENTRIES[0], mc), 1e7);
  assert.throws(() => W.loadMcal(['--mcal-file', 'm'], { readBytes: () => Buffer.from(`{"${id}": 999999}`) }), /never re-lumped/);
  assert.equal(g(['--mcal-file', 'm'], release({ lines: [`mcal-file: ${mc.sha256}`] }), { readBytes: rb }), null);
  assert.match(g(['--mcal-file', 'm'], release({ lines: [`mcal-file: ${'1'.repeat(64)}`] }), { readBytes: rb }), /mcal-file digest/);
});
test('--dry-run: cost estimate only (7.907 core-h at the defaults; duplicates 5.375 at 360 picks per block); runs nothing', () => {
  const d = W.dryRun([]);
  assert.equal(d.nothing_run, true); assert.deepEqual(d.entries.map((e) => e.est_core_h), [1.636, 5.375, 0.896]); assert.equal(d.total_core_h, 7.907); assert.equal(d.fits_cap, true);
  assert.deepEqual(d.entries.map((e) => [e.cells, e.df, e.minE]), [[115, 114, 5.469], [25, 24, 15.756], [729, 728, 10]]);
  assert.equal(W.dryRun(['--cap-core-h', '5']).fits_cap, false);
  const r = spawnSync(process.execPath, ['verification/calibration/wave4-calibrate.mjs', '--dry-run', '--entries', '1'], { encoding: 'utf8', timeout: 900_000 });
  assert.equal(r.status, 0, r.stderr); assert.equal(JSON.parse(r.stdout).total_core_h, 5.375);
  const n = spawnSync(process.execPath, ['verification/calibration/wave4-calibrate.mjs', '--reps', '5'], { encoding: 'utf8', timeout: 900_000 });
  assert.equal(n.status, 2); assert.match(n.stderr, /refused: --after-control/);
});
test('source: weightedPick mapping by cumulative weights 1, 3, 6 of T = 10; observations from the stream are well formed', () => {
  const at = (u) => refSource({ below: (T) => { assert.equal(T, 10); return u; } })();
  assert.deepEqual([0, 1, 3, 4, 9].map(at), [0, 1, 1, 2, 2]);
  const s = new RefStream(214, 0); const next = refSource(s);
  const h = S.histogram(ENTRIES[1], 50, next); assert.equal(h.outcomes, 50 * 360); assert.equal(h.h.reduce((a, b) => a + b, 0), 50);
  const s2 = new RefStream(214, 0); const h2 = S.histogram(ENTRIES[1], 50, refSource(s2)); assert.deepEqual(h2, h, 'deterministic per (stream, rep)');
});
test('the tool: shared run loop (WAL + checkpoint), per-thread CPU, layoutAt before any work; wave-2 tool untouched', () => {
  const src = readFileSync('verification/calibration/wave4-calibrate.mjs', 'utf8');
  assert.match(src, /L\.runEntries\(/); assert.match(src, /process\.threadCpuUsage\(c0\)/); assert.doesNotMatch(src, /process\.cpuUsage\(|wave3/);
  assert.match(src, /for \(const i of idx\) S\.layoutAt\(ENTRIES\[i\], mCalFor\(ENTRIES\[i\], mc\)\); \/\/ refuses before any work/);
  assert.match(src, /'\/workspace\/rng-backup\/calibration-run-w4'/);
  const row = W.rowOf(ENTRIES[1], 1e6, Array.from({ length: 1000 }, (_, rep) => ({ rep, p: (rep + 0.5) / 1000, outcomes: 3.6e8 })));
  assert.equal(row.cells, 25); assert.equal(row.df, 24); assert.equal(row.minE, 15.756); assert.equal(row.layout_M_cal, 1e6);
});
