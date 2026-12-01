// Wave 2 calibration plan (CoS 22:32, W2-C1): the script is written but NOT run; it refuses without a PASS control
// result and outside nice 19, and stops at 10 core-hours. These tests import it (its main body is not executed).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { ENTRIES, mCal, M_CAL, M_CAL_641, STREAM_BASE, replicate, refSource } from '../verification/calibration/wave2-source.mjs';
import { guard, BUDGET_CORE_S, currentDigests, repoHead } from '../verification/calibration/wave2-calibrate.mjs';
import * as S from '../verification/statistic/wave2-statistic.mjs';

test('W2-C1: M_cal 4.2e6 pairs for serial d = 641, 500,000 for the other 25; E >= 5 per cell at M_cal', () => {
  assert.equal(M_CAL_641, 4200000); assert.equal(M_CAL, 500000);
  for (const e of ENTRIES) {
    assert.equal(mCal(e), e.kind === 'serial' && e.d === 641 ? 4200000 : 500000, e.id);
    const l = S.lumpExact(S.lawExact(e), mCal(e)); let m = Infinity; for (const p of l.cells) m = Math.min(m, p * mCal(e));
    assert.ok(m >= 5, `${e.id} min E ${m}`);
  }
  const e641 = ENTRIES.find((e) => e.d === 641); assert.ok(mCal(e641) >= 5 * 410881);
});
test('calibration plan: 26 entries on streams 101..126 (disjoint from wave 1), 1000 reps, budget 10 core-h', () => {
  assert.equal(ENTRIES.length, 26); assert.deepEqual(ENTRIES.map((e) => e.stream), Array.from({ length: 26 }, (_, i) => i + STREAM_BASE));
  assert.equal(STREAM_BASE, 101); assert.equal(BUDGET_CORE_S, 36000);
});
test('L-R3-1 + L-R4-3 calibration guard: exact verdict line, commit = HEAD, all six pinned digests, nice 19', () => {
  const D = currentDigests(); const H = repoHead(); assert.match(H, /^[0-9a-f]{40}$/);
  const body = (first, extra = {}) => [first, `commit: ${extra.commit ?? H.slice(0, 7)}`, ...Object.entries({ ...D, ...extra.d }).map(([k, v]) => `${k}: ${v}`)].join('\n') + '\n';
  const g = (text, o = {}) => guard(['node', 'x', '--after-control', 'F'], { exists: () => true, read: () => text, priority: 19, ...o });
  assert.match(guard(['node', 'x']), /--after-control/);
  assert.match(guard(['node', 'x', '--after-control', 'F'], { exists: () => false }), /missing/);
  assert.equal(g(body('VERDICT: PASS')), null);
  assert.equal(g(body('VERDICT: PASS-WITH-FINDINGS (no Medium or higher)')), null);
  for (const bad of ['VERDICT: PASS-WITH-FINDINGS', '## Verdict: PASS-WITH-FINDINGS, with 1 Medium (M-C)', 'VERDICT: NOT PASS', 'VERDICT: PASS ', '26/26 PASS', '']) assert.match(g(body(bad)), /first line/, JSON.stringify(bad));
  assert.match(g('foo\nVERDICT: PASS\n'), /first line/, 'the verdict must be the first line');
  assert.match(g(body('VERDICT: PASS', { commit: '0000000' })), /not the repo HEAD/);
  assert.match(g(body('VERDICT: PASS', { commit: 'zz' })), /exactly one commit/);
  assert.match(g(body('VERDICT: PASS') + `commit: ${H.slice(0, 8)}\n`), /exactly one commit/, 'two commit lines');
  for (const k of Object.keys(D)) assert.match(g(body('VERDICT: PASS', { d: { [k]: 'f'.repeat(64) } })), new RegExp(`${k.replace('.', '\\.')} digest`));
  assert.match(g(body('VERDICT: PASS').split('\n').filter((l) => !l.startsWith('wave2-source.mjs')).join('\n')), /wave2-source\.mjs digest null/);
  assert.match(g(body('VERDICT: PASS'), { priority: 0 }), /niceness 0/);
  // L-R4-3: the release must also pin wave1-statistic, the labkit stream and wave1-source (each equal to the file)
  assert.deepEqual(Object.keys(D), ['wave2-statistic.mjs', 'wave2-source.mjs', 'wave2-calibrate.mjs', 'wave1-statistic.mjs', 'labkit/aes-ctr-ref.mjs', 'wave1-source.mjs']);
  const sha = (f) => createHash('sha256').update(readFileSync(f)).digest('hex');
  assert.equal(D['wave1-statistic.mjs'], sha('verification/statistic/wave1-statistic.mjs'));
  assert.equal(D['labkit/aes-ctr-ref.mjs'], sha('verification/labkit/aes-ctr-ref.mjs'));
  assert.equal(D['wave1-source.mjs'], sha('verification/calibration/wave1-source.mjs'));
  for (const k of ['wave1-statistic.mjs', 'labkit/aes-ctr-ref.mjs', 'wave1-source.mjs']) {
    assert.match(g(body('VERDICT: PASS').split('\n').filter((l) => !l.startsWith(`${k}: `)).join('\n')), new RegExp(`${k.replace(/[./]/g, '\\$&')} digest null`), `${k} line missing`);
    assert.match(g(body('VERDICT: PASS'), { digests: () => ({ ...D, [k]: '0'.repeat(64) }) }), /digest/, `${k} edited on disk`);
  }
  // the round-4 release form (three wave-2 digests only) is refused now
  const old = [`VERDICT: PASS`, `commit: ${H.slice(0, 7)}`, ...['wave2-statistic.mjs', 'wave2-source.mjs', 'wave2-calibrate.mjs'].map((k) => `${k}: ${D[k]}`)].join('\n') + '\n';
  assert.match(g(old), /wave1-statistic\.mjs digest null/);
  assert.match(g(body('VERDICT: PASS'), { head: () => null }), /not the repo HEAD/);
  // the round-3 control result (PASS-WITH-FINDINGS with a Medium) must not unlock it
  assert.match(g('# CONTROL-RESULT-3\n\n## Verdict: PASS-WITH-FINDINGS, with 1 Medium (M-C), so NO PASS file\n'), /first line/);
  const r = spawnSync(process.execPath, ['verification/calibration/wave2-calibrate.mjs'], { encoding: 'utf8', timeout: 30000 });
  assert.equal(r.status, 2); assert.match(r.stderr, /refused: --after-control/);
});
test('calibration source: values in range, weightedPick index by cumulative weights; a tiny replicate is well formed', () => {
  const fake = { below: (n) => n - 1, words: 0 };
  const wp = ENTRIES.find((e) => e.id === 'weightedPick/serial-correlation/weights-1-3-6');
  assert.equal(refSource(wp, { below: () => 0 })(), 0); assert.equal(refSource(wp, { below: () => 3 })(), 1); assert.equal(refSource(wp, { below: () => 4 })(), 2); assert.equal(refSource(wp, fake)(), 2);
  const e = ENTRIES.find((x) => x.id === 'randomInt/serial-correlation/min-1-max-7'); assert.equal(refSource(e, fake)(), 6);
  const s2 = ENTRIES.find((x) => x.id === 'randomInt/serial-correlation/min-0-max-2'); const M = 1000;
  const r = replicate(s2, 0, M, S.lumpExact(S.lawExact(s2), M));
  assert.equal(r.outcomes, 2 * M); assert.ok(r.p >= 0 && r.p <= 1);
});

test('L-R3-2: per-thread CPU (threadCpuUsage), running total persisted in the run dir across invocations, fail closed', async () => {
  const { cpuMeter, CPU_FILE } = await import('../verification/calibration/wave2-calibrate.mjs');
  const fs = await import('node:fs'); const { join } = await import('node:path');
  const src = fs.readFileSync('verification/calibration/wave2-calibrate.mjs', 'utf8');
  assert.match(src, /process\.threadCpuUsage\(c0\)/); assert.doesNotMatch(src, /process\.cpuUsage\(/);
  const root = join(process.cwd(), 'test-scratch-w2cal'); fs.mkdirSync(root, { recursive: true });
  try {
    const d = fs.mkdtempSync(join(root, 'm-'));
    const a = cpuMeter(d, 100); assert.equal(a.total, 0); assert.equal(a.add(60), false);
    const b = cpuMeter(d, 100); assert.equal(b.total, 60, 'persisted'); assert.equal(b.over(), false); assert.equal(b.add(40), true); assert.equal(cpuMeter(d, 100).over(), true);
    fs.writeFileSync(join(d, CPU_FILE), 'garbage'); assert.throws(() => cpuMeter(d, 100), /malformed/);
    fs.writeFileSync(join(d, CPU_FILE), '{"core_s":-1}'); assert.throws(() => cpuMeter(d, 100), /malformed/);
    assert.throws(() => cpuMeter(fs.mkdtempSync(join(root, 'n-')), 100).add(NaN));
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});
