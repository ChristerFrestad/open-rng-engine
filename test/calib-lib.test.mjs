// The shared wave-3/4 calibration run shape (CoS 05:52): WAL + checkpoint resume, cpu-total.json, the cap, strict argv.
// No calibration runs here: the run loop is driven with a fake in-process exec (deterministic outcomes per rep).
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, readFileSync, writeFileSync, appendFileSync, existsSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import * as L from '../verification/calibration/calib-lib.mjs';

const SCR = mkdtempSync(join(tmpdir(), 'rng-calib-lib-'));
after(() => rmSync(SCR, { recursive: true, force: true }));
const dir = (t) => mkdtempSync(join(SCR, `${t}-`));
const ENT = [{ id: 'x/a', stream: 1 }, { id: 'x/b', stream: 2 }];
const fakeOut = (ei, rep) => ({ rep, p: ((ei * 7919 + rep * 104729) % 1000 + 0.5) / 1000, outcomes: 2e6 });
const W1fake = { a6Verdict: (ps, m) => ({ ks: { D: 0.01, p: 0.5 }, flags: ps.filter((p) => p < 0.01).length, pass: m >= 1e6 }) };
function harness(runDir, { budget = 1e9, failAt = null } = {}) {
  const calls = []; const log = []; let n = 0;
  const exec = async (t) => { if (failAt !== null && n === failAt) throw new Error('simulated kill'); n += 1; calls.push(`${t.ei}:${t.r0}`); const out = []; for (let r = t.r0; r < t.r1; r++) out.push(fakeOut(t.ei, r)); return { out, cpu_s: 10 }; };
  const go = (R = 10, CH = 3, mFor = () => 5) => L.runEntries({ entries: ENT, idx: [0, 1], R, mFor, runDir, digests: { a: '1', R }, exec, meter: L.cpuMeter(runDir, budget), log: (m) => log.push(m), rowOf: (e, M, reps) => L.a6Row(W1fake, e, M, reps, {}), CH });
  return { go, calls, log };
}

test('WAL: a killed run resumes with only the missing chunks; the result equals an uninterrupted run', async () => {
  const a = dir('ref'); const ref = await harness(a).go();
  assert.equal(ref.rows.length, 2); assert.equal(ref.rows[0].reps, 10);
  const b = dir('kill'); await assert.rejects(harness(b, { failAt: 2 }).go(), /simulated kill/);
  const w = L.walRead(join(b, 'entry-00.wal')); assert.equal(w.chunks.length, 2); assert.equal(existsSync(join(b, 'entry-00.json')), false);
  const h = harness(b); const res = await h.go();
  assert.deepEqual(h.calls, ['0:6', '0:9', '1:0', '1:3', '1:6', '1:9'], 'only the chunks not in the WAL run');
  assert.deepEqual(res.rows, ref.rows);
  const h3 = harness(b); const again = await h3.go(); assert.deepEqual(h3.calls, [], 'checkpoints reused'); assert.deepEqual(again.rows, ref.rows);
  assert.ok(h3.log.some((m) => /reused/.test(m)));
});
test('WAL: a torn last line is cut back; a complete line that does not verify refuses; a duplicated rep refuses', async () => {
  const d = dir('torn'); await assert.rejects(harness(d, { failAt: 1 }).go(), /simulated kill/);
  const f = join(d, 'entry-00.wal'); const before = readFileSync(f, 'utf8');
  appendFileSync(f, '{"kind":"chunk","r0":3'); // a crash during the append
  const h = harness(d); const res = await h.go(); assert.ok(h.log.some((m) => /torn WAL tail of 22 bytes cut back/.test(m)), h.log.join('\n'));
  assert.equal(res.rows.length, 2); assert.ok(readFileSync(f, 'utf8').startsWith(before));
  const d2 = dir('bad'); await assert.rejects(harness(d2, { failAt: 2 }).go(), /simulated kill/);
  const f2 = join(d2, 'entry-00.wal'); const ls = readFileSync(f2, 'utf8').split('\n'); ls[1] = ls[1].replace('"r0":0', '"r0":1'); writeFileSync(f2, ls.join('\n'));
  await assert.rejects(harness(d2).go(), /line 2 does not verify/);
  assert.throws(() => L.walRead(join(dir('none'), 'x.wal')) ?? (() => { throw new Error('null'); })(), /null/);
  const d3 = dir('dup'); const w = L.walOpen(join(d3, 'e.wal'), { entry: 'x', R: 2, CH: 1 }); w.append({ r0: 0, r1: 1, out: [{ rep: 0, p: 0.5, outcomes: 1 }] }); w.append({ r0: 0, r1: 1, out: [{ rep: 0, p: 0.5, outcomes: 1 }] });
  assert.throws(() => L.walRead(join(d3, 'e.wal')), /duplicated/);
});
// L-R9-3 (CONTROL-RESULT-9 7ac58c41): sha-valid lines outside the run shape, the exact-reps assert, the checkpoint sha.
const shaLine = (o) => { const j = JSON.stringify(o); return `${j}\t${L.sha256(j)}\n`; };
test('L-R9-3: a sha-valid WAL chunk with r1 > R, or not aligned to CH, or short, refuses (never counted)', async () => {
  const forged = [[{ r0: 10, r1: 11 }, 'past R'], [{ r0: 9, r1: 11 }, 'r1 > R'], [{ r0: 1, r1: 4 }, 'misaligned'], [{ r0: 3, r1: 5 }, 'short']];
  for (const [c, why] of forged) {
    const d = dir('shape'); await assert.rejects(harness(d, { failAt: 2 }).go(), /simulated kill/);
    const f = join(d, 'entry-00.wal');
    const out = []; for (let r = c.r0; r < c.r1; r++) out.push(fakeOut(0, r));
    appendFileSync(f, shaLine({ kind: 'chunk', ...c, out }));
    assert.throws(() => L.walRead(f), /is not a chunk of R = 10, CH = 3 \(refusing\)/, why);
    await assert.rejects(harness(d).go(), /is not a chunk of R = 10, CH = 3/, why);
  }
  const d = dir('shape-ok'); await assert.rejects(harness(d, { failAt: 2 }).go(), /simulated kill/);
  const f = join(d, 'entry-00.wal'); const out = []; for (let r = 9; r < 10; r++) out.push(fakeOut(0, r));
  appendFileSync(f, shaLine({ kind: 'chunk', r0: 9, r1: 10, out })); assert.equal(L.walRead(f).chunks.length, 3, 'the last (short) chunk 9..10 is in the shape');
  const w = L.walOpen(join(dir('app'), 'e.wal'), { entry: 'x', R: 10, CH: 3 });
  assert.throws(() => w.append({ r0: 1, r1: 4, out: [0, 1, 2].map((i) => fakeOut(0, i + 1)) }), /not a chunk/);
  const h = join(dir('hdr'), 'e.wal'); writeFileSync(h, shaLine({ kind: 'header', entry: 'x', R: 0, CH: 3 })); assert.throws(() => L.walRead(h), /header R\/CH/);
});
test('L-R9-3: the row is built only from exactly reps 0..R-1', () => {
  const r = (xs) => xs.map((rep) => ({ rep }));
  assert.doesNotThrow(() => L.assertReps(r([0, 1, 2]), 3));
  for (const [xs, why] of [[[0, 1], 'missing'], [[0, 1, 2, 3], 'extra rep R'], [[0, 2, 1], 'unsorted'], [[0, 1, 1], 'duplicate'], [[1, 2, 3], 'shifted']]) assert.throws(() => L.assertReps(r(xs), 3), /not exactly 0\.\.2/, why);
});
test('L-R9-3: entry-NN.json is sha-checked: a changed or unsigned checkpoint refuses (not reused, not recomputed over)', async () => {
  const d = dir('cp'); await harness(d).go();
  const cp = join(d, 'entry-00.json'); const good = readFileSync(cp, 'utf8'); const o = JSON.parse(good);
  assert.equal(o.sha256, L.sha256(JSON.stringify({ digests: o.digests, row: o.row })));
  const h0 = harness(d); await h0.go(); assert.deepEqual(h0.calls, [], 'a verifying checkpoint is reused');
  for (const [bad, why] of [[JSON.stringify({ ...o, row: { ...o.row, verdict: 'PASS', ks_p: 0.9 } }), 'row changed'], [JSON.stringify({ digests: o.digests, row: o.row }), 'no sha'],
    [JSON.stringify({ ...o, extra: 1 }), 'extra field'], ['{"digests"', 'not JSON']]) {
    writeFileSync(cp, bad + '\n'); const h = harness(d);
    await assert.rejects(h.go(), /checkpoint (sha256 does not verify|is not JSON) \(refusing; operator review\)/, why); assert.deepEqual(h.calls, [], why);
  }
  writeFileSync(cp, good); const h2 = harness(d); await h2.go(); assert.deepEqual(h2.calls, []);
});
test('WAL: another run shape (digests, M_cal, reps or chunk size) is set aside as .stale-<n>, never mixed in', async () => {
  const d = dir('stale'); await assert.rejects(harness(d, { failAt: 2 }).go(), /simulated kill/);
  const h = harness(d); await h.go(10, 3, () => 6); // M_cal changed
  assert.ok(existsSync(join(d, 'entry-00.wal.stale-1'))); assert.ok(h.log.some((m) => /set aside/.test(m)));
  assert.deepEqual(h.calls.filter((c) => c.startsWith('0:')), ['0:0', '0:3', '0:6', '0:9'], 'all chunks recomputed');
  assert.equal(L.walRead(join(d, 'entry-00.wal')).header.M, 6);
});
test('cap: at the core-second budget no new chunk starts; finished chunks stay in the WAL; a higher cap continues', async () => {
  const d = dir('cap'); const h = harness(d, { budget: 25 }); const r = await h.go(); // 10 core-s per chunk
  assert.equal(r.over, true); assert.equal(r.rows.length, 0); assert.equal(h.calls.length, 3);
  assert.ok(h.log.some((m) => /INCOMPLETE \(9\/10 reps, budget\) - kept in the WAL/.test(m)));
  assert.equal(JSON.parse(readFileSync(join(d, L.CPU_FILE), 'utf8')).core_s, 30);
  const h2 = harness(d, { budget: 1e9 }); const r2 = await h2.go(); assert.deepEqual(h2.calls[0], '0:9'); assert.equal(r2.rows.length, 2);
  assert.equal(JSON.parse(readFileSync(join(d, L.CPU_FILE), 'utf8')).core_s, 30 + 10 * h2.calls.length);
  writeFileSync(join(d, L.CPU_FILE), 'garbage'); assert.throws(() => L.cpuMeter(d, 1), /malformed/);
});
test('strict argv: --cap-core-h (default 10, max 60), --reps, --entries, pendingChunks boundaries', () => {
  assert.deepEqual(L.parseCap([]), { cap_core_h: 10, budget_core_s: 36000 }); assert.deepEqual(L.parseCap(['--cap-core-h', '60']), { cap_core_h: 60, budget_core_s: 216000 });
  for (const v of ['61', '0', '-1', 'x', '1e1']) assert.throws(() => L.parseCap(['--cap-core-h', v]), /--cap-core-h/, v);
  assert.throws(() => L.parseCap(['--cap-core-h', '5', '--cap-core-h', '5']), /more than once/);
  assert.deepEqual(L.parseRun([], 3, 1000), { R: 1000, idx: [0, 1, 2], entries: 'all' });
  for (const bad of [['--entries', '3'], ['--entries', '02'], ['--entries', '1,1'], ['--reps', '0'], ['--reps', '1e3']]) assert.throws(() => L.parseRun(bad, 3, 1000), undefined, JSON.stringify(bad));
  assert.deepEqual(L.pendingChunks(10, new Map([[0, 1], [1, 1], [2, 1], [4, 1]]), 3), [{ r0: 3, r1: 6 }, { r0: 6, r1: 9 }, { r0: 9, r1: 10 }]);
  assert.equal(L.CHUNK, 25); assert.deepEqual(L.RELEASE_VERDICTS, ['VERDICT: PASS', 'VERDICT: PASS-WITH-FINDINGS (no Medium or higher)']);
  assert.deepEqual(readdirSync(SCR).filter((x) => x.endsWith('.tmp')), []);
});
test('O-R9-1: duplicateJsonKey decodes keys as JSON does, any depth; strings with quotes and braces do not confuse it', () => {
  const D = L.duplicateJsonKey;
  assert.equal(D('{"a/b":1,"a\\/b":2}'), 'a/b'); assert.equal(D('{"q":1,"\\u0071":2}'), 'q'); assert.equal(D('{"a":1,"a":1}'), 'a');
  assert.equal(D('{"x":{"k":1,"k":2}}'), 'k'); assert.equal(D('[{"k":1},{"k":2}]'), null, 'same key in two objects is not a duplicate');
  assert.equal(D('{"a":"}\\"","b":"\\\\","c":[1,{"d":null}]}'), null); assert.equal(D('{}'), null); assert.equal(D(' { "a" : 1 , "b" : 2 } '), null);
});
test('O-R10-2: walRead refuses a non-integer rep at read time (fractional, string, null, missing); append checks out reps', async () => {
  for (const [bad, why] of [[0.5, 'fractional'], ['1', 'string'], [null, 'null'], [undefined, 'missing'], [2 ** 53, 'unsafe']]) {
    const d = dir('rep'); await assert.rejects(harness(d, { failAt: 2 }).go(), /simulated kill/);
    const f = join(d, 'entry-00.wal'); const out = [fakeOut(0, 6), fakeOut(0, 7), { ...fakeOut(0, 8), rep: bad }];
    if (bad === undefined) delete out[2].rep;
    appendFileSync(f, shaLine({ kind: 'chunk', r0: 6, r1: 9, out }));
    assert.throws(() => L.walRead(f), /is not an integer \(refusing\)/, why);
    await assert.rejects(harness(d).go(), /is not an integer/, why);
  }
  const w = L.walOpen(join(dir('app2'), 'e.wal'), { entry: 'x', R: 10, CH: 3 });
  for (const out of [[fakeOut(0, 0), fakeOut(0, 1), { ...fakeOut(0, 2), rep: 2.5 }], [fakeOut(0, 0), fakeOut(0, 1), fakeOut(0, 5)], [fakeOut(0, 0), fakeOut(0, 0), fakeOut(0, 1)], [fakeOut(0, 0), fakeOut(0, 1)]])
    assert.throws(() => w.append({ r0: 0, r1: 3, out }), /not exactly one integer rep per slot/, JSON.stringify(out.map((x) => x.rep)));
  w.append({ r0: 0, r1: 3, out: [0, 1, 2].map((r) => fakeOut(0, r)) }); assert.equal(w.done.size, 3);
});
