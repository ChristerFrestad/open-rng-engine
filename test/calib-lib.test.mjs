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
  const d3 = dir('dup'); const w = L.walOpen(join(d3, 'e.wal'), { entry: 'x' }); w.append({ r0: 0, r1: 1, out: [{ rep: 0, p: 0.5, outcomes: 1 }] }); w.append({ r0: 0, r1: 1, out: [{ rep: 0, p: 0.5, outcomes: 1 }] });
  assert.throws(() => L.walRead(join(d3, 'e.wal')), /duplicated/);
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
