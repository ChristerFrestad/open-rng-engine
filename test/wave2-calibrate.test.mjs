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

const SHAPE = ['cap-core-h: 10', 'reps: 1000', 'entries: all']; // L-R5-6 default run shape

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
  const body = (first, extra = {}) => [first, `commit: ${extra.commit ?? H.slice(0, 7)}`, ...Object.entries({ ...D, ...extra.d }).map(([k, v]) => `${k}: ${v}`), ...SHAPE].join('\n') + '\n';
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
  const r = spawnSync(process.execPath, ['verification/calibration/wave2-calibrate.mjs'], { encoding: 'utf8', timeout: 900_000 });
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
  const root = fs.mkdtempSync(join((await import('node:os')).tmpdir(), 'rng-w2cal-')); // CoS 04:39: scratch outside the repo root
  try {
    const d = fs.mkdtempSync(join(root, 'm-'));
    const a = cpuMeter(d, 100); assert.equal(a.total, 0); assert.equal(a.add(60), false);
    const b = cpuMeter(d, 100); assert.equal(b.total, 60, 'persisted'); assert.equal(b.over(), false); assert.equal(b.add(40), true); assert.equal(cpuMeter(d, 100).over(), true);
    fs.writeFileSync(join(d, CPU_FILE), 'garbage'); assert.throws(() => cpuMeter(d, 100), /malformed/);
    fs.writeFileSync(join(d, CPU_FILE), '{"core_s":-1}'); assert.throws(() => cpuMeter(d, 100), /malformed/);
    assert.throws(() => cpuMeter(fs.mkdtempSync(join(root, 'n-')), 100).add(NaN));
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

// ---------------- CoS 00:33 (L-R5-1 prereq): per-entry M_cal input and the --cap-core-h flag ----------------
test('CoS 00:33 (5): --mcal-file: per-entry M_cal by entry id, validated, recorded, covered by the release digest', async () => {
  const W = await import('../verification/calibration/wave2-calibrate.mjs');
  const id2 = ENTRIES[2].id, id11 = ENTRIES[11].id;
  const file = JSON.stringify({ [id2]: 69023376, [id11]: 199584001 });
  const rb = (t) => () => Buffer.from(t);
  const mc = W.loadMcal(['--mcal-file', 'm.json'], { readBytes: rb(file) });
  assert.equal(mc.sha256, createHash('sha256').update(file).digest('hex'));
  assert.equal(W.mCalFor(ENTRIES[2], mc), 69023376); assert.equal(W.mCalFor(ENTRIES[11], mc), 199584001);
  assert.equal(W.mCalFor(ENTRIES[3], mc), mCal(ENTRIES[3]), 'entries not named keep the W2-C1 default');
  assert.equal(W.loadMcal(['x']), null); assert.equal(W.mCalFor(ENTRIES[2], null), mCal(ENTRIES[2]));
  for (const [bad, re] of [['{"nope/x": 5}', /unknown entry id/], [`{"${id2}": 0}`, /positive integer/], [`{"${id2}": 1.5}`, /positive integer/], [`{"${id2}": "5"}`, /positive integer/],
    [`{"${id2}": 1e300}`, /positive integer/], ['[]', /JSON object/], ['{}', /empty/], ['nope', /not JSON/], [`{"${id2}": 5, "${id2}": 6}`, /more than once/]]) assert.throws(() => W.loadMcal(['--mcal-file', 'm'], { readBytes: rb(bad) }), re, bad);
  assert.throws(() => W.loadMcal(['--mcal-file', 'a', '--mcal-file', 'b'], { readBytes: rb(file) }), /more than once/);
  assert.throws(() => W.loadMcal(['--mcal-file']), /needs a path/);
  // recorded: source, file digest and the value used per entry run
  const rec = W.mCalRecord(mc, [2, 3, 11]);
  assert.deepEqual(rec.mcal_file, { path: 'm.json', sha256: mc.sha256 });
  assert.deepEqual(rec.values, { [id2]: { M_cal: 69023376, source: 'mcal-file' }, [ENTRIES[3].id]: { M_cal: mCal(ENTRIES[3]), source: 'default' }, [id11]: { M_cal: 199584001, source: 'mcal-file' } });
  assert.equal(W.mCalRecord(null, [0]).mcal_file, null);
  const src = readFileSync('verification/calibration/wave2-calibrate.mjs', 'utf8');
  assert.match(src, /const M = mCalFor\(e, mc\);/); assert.match(src, /M_cal: mCalRecord\(mc, idx\)/); assert.match(src, /prev\.row\.M_cal === mCalFor\(e, mc\)/);
  // release coverage: the mcal-file line must equal the file; a release naming one refuses a run without it
  const D = currentDigests(); const H = repoHead();
  const body = (extra = []) => ['VERDICT: PASS', `commit: ${H.slice(0, 7)}`, ...Object.entries(D).map(([k, v]) => `${k}: ${v}`), ...SHAPE, ...extra].join('\n') + '\n';
  const g = (argv, text) => guard(['node', 'x', '--after-control', 'F', ...argv], { exists: () => true, read: () => text, priority: 19, readBytes: rb(file) });
  assert.equal(g(['--mcal-file', 'm.json'], body([`mcal-file: ${mc.sha256}`])), null);
  assert.match(g(['--mcal-file', 'm.json'], body()), /mcal-file digest null/);
  assert.match(g(['--mcal-file', 'm.json'], body([`mcal-file: ${'0'.repeat(64)}`])), /mcal-file digest 0+ != file/);
  assert.match(g(['--mcal-file', 'm.json'], body([`mcal-file: ${mc.sha256}`, `mcal-file: ${mc.sha256}`])), /more than once/);
  assert.match(g([], body([`mcal-file: ${mc.sha256}`])), /--mcal-file was not given/);
  assert.equal(g([], body()), null);
  assert.match(guard(['node', 'x', '--after-control', 'F', '--mcal-file', 'm'], { exists: () => true, read: () => body([`mcal-file: ${mc.sha256}`]), priority: 19, readBytes: rb('{"bad/id": 1}') }), /refused: --mcal-file: unknown entry id/);
});
test('CoS 00:33 (6): --cap-core-h is enforced by the meter; default 10, hard maximum 60', async () => {
  const W = await import('../verification/calibration/wave2-calibrate.mjs');
  assert.deepEqual(W.parseCap([]), { cap_core_h: 10, budget_core_s: 36000 }); assert.equal(W.CAP_CORE_H_MAX, 60); assert.equal(BUDGET_CORE_S, 36000);
  assert.deepEqual(W.parseCap(['--cap-core-h', '60']), { cap_core_h: 60, budget_core_s: 216000 });
  assert.deepEqual(W.parseCap(['--cap-core-h', '2.5']), { cap_core_h: 2.5, budget_core_s: 9000 });
  for (const bad of ['60.01', '61', '0', '0.0', '-1', 'abc', '1e2', '', 'Infinity']) assert.throws(() => W.parseCap(['--cap-core-h', bad]), /cap-core-h/, bad);
  assert.throws(() => W.parseCap(['--cap-core-h']), /not a number/);
  assert.throws(() => W.parseCap(['--cap-core-h', '5', '--cap-core-h', '6']), /more than once/);
  // the guard refuses a bad cap before any work
  const D = currentDigests(); const H = repoHead();
  const rel = ['VERDICT: PASS', `commit: ${H.slice(0, 7)}`, ...Object.entries(D).map(([k, v]) => `${k}: ${v}`), 'cap-core-h: 60', 'reps: 1000', 'entries: all'].join('\n') + '\n';
  assert.match(guard(['node', 'x', '--after-control', 'F', '--cap-core-h', '61'], { exists: () => true, read: () => rel, priority: 19 }), /refused: --cap-core-h 61/);
  assert.equal(guard(['node', 'x', '--after-control', 'F', '--cap-core-h', '60'], { exists: () => true, read: () => rel, priority: 19 }), null);
  // the meter enforces the cap given: a 2 core-h cap is over at 7200 core-s, persisted with its budget
  const src = readFileSync('verification/calibration/wave2-calibrate.mjs', 'utf8');
  assert.match(src, /cpuMeter\(runDir, budget_core_s\)/); assert.match(src, /budget_core_s, cap_core_h \}/);
  const fs = await import('node:fs'); const { join } = await import('node:path');
  const root = fs.mkdtempSync(join((await import('node:os')).tmpdir(), 'rng-w2cap-')); // CoS 04:39: scratch outside the repo root
  try {
    const d = fs.mkdtempSync(join(root, 'c-')); const { budget_core_s } = W.parseCap(['--cap-core-h', '2']);
    const m = W.cpuMeter(d, budget_core_s); assert.equal(m.add(7199), false); assert.equal(m.add(1), true);
    assert.equal(JSON.parse(fs.readFileSync(join(d, W.CPU_FILE), 'utf8')).budget_core_s, 7200);
    assert.equal(W.cpuMeter(d, W.parseCap([]).budget_core_s).over(), false, 'the same total under the default cap is not over');
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
  // end to end: the CLI with a valid release but a cap above 60 exits 2 without work
  const tmp = fs.mkdtempSync(join((await import('node:os')).tmpdir(), 'rng-w2cli-')); try {
    const f = join(tmp, 'rel.txt'); fs.writeFileSync(f, rel);
    const r = spawnSync(process.execPath, ['verification/calibration/wave2-calibrate.mjs', '--after-control', f, '--cap-core-h', '61', '--run-dir', join(tmp, 'rd')], { encoding: 'utf8', timeout: 900_000 });
    assert.equal(r.status, 2, r.stderr); assert.match(r.stderr, /cap-core-h 61/); assert.equal(fs.existsSync(join(tmp, 'rd')), false, 'no run dir: refused before any work');
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

// ---------------- L-R5-6 (CONTROL-RESULT-5): the release binds cap, reps and entries ----------------
test('L-R5-6: release lines cap-core-h / reps / entries are required once and must equal the effective argv', async () => {
  const W = await import('../verification/calibration/wave2-calibrate.mjs');
  const D = currentDigests(); const H = repoHead();
  const rel = (shape) => ['VERDICT: PASS', `commit: ${H.slice(0, 7)}`, ...Object.entries(D).map(([k, v]) => `${k}: ${v}`), ...shape].join('\n') + '\n';
  const g = (argv, shape) => guard(['node', 'x', '--after-control', 'F', ...argv], { exists: () => true, read: () => rel(shape), priority: 19 });
  // the L-R5-1 rerun shape (CoS 01:22): cap 60, entries #2..#11, reps 1000
  const lr51 = ['cap-core-h: 60', 'reps: 1000', 'entries: 2,3,4,5,6,7,8,9,10,11'];
  const argv = ['--cap-core-h', '60', '--entries', '2,3,4,5,6,7,8,9,10,11'];
  assert.equal(g(argv, lr51), null);
  assert.equal(g([...argv, '--reps', '1000'], lr51), null, 'an explicit --reps equal to the release');
  // the controller's cases: a stopped run continued with a higher cap; --reps 10 judged with the R = 1000 interval; other entries
  assert.match(g(['--cap-core-h', '61', '--entries', '2,3,4,5,6,7,8,9,10,11'], lr51), /--cap-core-h 61/);
  assert.match(g(['--cap-core-h', '30', '--entries', '2,3,4,5,6,7,8,9,10,11'], lr51), /release cap-core-h 60 != effective --cap-core-h 30/);
  assert.match(g(['--entries', '2,3,4,5,6,7,8,9,10,11'], lr51), /release cap-core-h 60 != effective --cap-core-h 10/, 'the default cap is bound too');
  assert.match(g([...argv, '--reps', '10'], lr51), /release reps 1000 != effective --reps 10/);
  assert.match(g(['--cap-core-h', '60', '--entries', '2,3'], lr51), /release entries 2,3,4,5,6,7,8,9,10,11 != effective --entries 2,3/);
  assert.match(g(['--cap-core-h', '60'], lr51), /!= effective --entries all/, 'no --entries = all, not the released list');
  assert.match(g(['--cap-core-h', '60', '--entries', '11,10,9,8,7,6,5,4,3,2'], lr51), /release entries/, 'order is bound');
  // each line is required, exactly once
  for (const k of ['cap-core-h', 'reps', 'entries']) {
    assert.match(g(argv, lr51.filter((l) => !l.startsWith(`${k}: `))), new RegExp(`release ${k} null`), `${k} missing`);
    assert.match(g(argv, [...lr51, lr51.find((l) => l.startsWith(`${k}: `))]), new RegExp(`release ${k} null`), `${k} twice`);
  }
  assert.equal(g(['--cap-core-h', '60.0', '--entries', '2,3,4,5,6,7,8,9,10,11'], lr51), null, 'the cap compares as a number');
  assert.match(g(argv, ['cap-core-h: 6e1', 'reps: 1000', 'entries: 2,3,4,5,6,7,8,9,10,11']), /release cap-core-h 6e1/);
  assert.match(g(argv, ['cap-core-h: 60', 'reps: 01000', 'entries: 2,3,4,5,6,7,8,9,10,11']), /release reps 01000/);
  assert.match(g(argv, ['cap-core-h: 60', 'reps: 1000', 'entries: all']), /release entries all/);
  // strict --reps / --entries, each at most once
  assert.deepEqual(W.parseRun([]), { R: 1000, idx: ENTRIES.map((_, i) => i), entries: 'all' });
  for (const bad of [['--reps', '0'], ['--reps', '-1'], ['--reps', '1e3'], ['--reps', '10.5'], ['--reps'], ['--reps', '5', '--reps', '5'],
    ['--entries', '26'], ['--entries', '1,1'], ['--entries', '1,'], ['--entries', 'a'], ['--entries', ''], ['--entries'], ['--entries', '1', '--entries', '2']])
    assert.ok(g(bad, ['cap-core-h: 10', 'reps: 1000', 'entries: all'])?.startsWith('refused: --'), JSON.stringify(bad));
  const src = readFileSync('verification/calibration/wave2-calibrate.mjs', 'utf8');
  assert.match(src, /const \{ R, idx \} = parseRun\(process\.argv\)/); assert.doesNotMatch(src, /arg\('--reps'|arg\('--entries'/);
});

test('obs-2 (CONTROL-RESULT-6): --entries 02 is refused (canonical decimal only); the guard refuses before any work', async () => {
  const W = await import('../verification/calibration/wave2-calibrate.mjs');
  for (const bad of ['02', '2,03', '00']) assert.throws(() => W.parseRun(['--entries', bad]), /no leading zero/, bad);
  const D = currentDigests(); const H = repoHead();
  const rel = ['VERDICT: PASS', `commit: ${H.slice(0, 7)}`, ...Object.entries(D).map(([k, v]) => `${k}: ${v}`), 'cap-core-h: 10', 'reps: 1000', 'entries: 2'].join('\n') + '\n';
  assert.equal(guard(['node', 'x', '--after-control', 'F', '--entries', '2'], { exists: () => true, read: () => rel, priority: 19 }), null);
  assert.match(guard(['node', 'x', '--after-control', 'F', '--entries', '02'], { exists: () => true, read: () => rel, priority: 19 }), /refused: --entries 02/);
});
