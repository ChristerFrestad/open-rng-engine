// A25-8 T-L, T-STRIKE and T-NP (r8 §1; e1; e5 J3/J4). Kills M-A8-120, 138, 142, 150. NOT RUN until the HoQ T-K slot.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, readFileSync, rmSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { pathToFileURL } from 'node:url';
import * as L from '../verification/harness/a25-8-tl.mjs';

const SRC = readFileSync(new URL('../verification/harness/a25-8-tl.mjs', import.meta.url), 'utf8');
const dir = mkdtempSync(join(tmpdir(), 'a25-8-tl-'));
test.after(() => { rmSync(dir, { recursive: true, force: true }); assert.equal(existsSync(dir), false); });

const V = Object.values(L.VERBATIM).join('\n\n');
const PREREG = `# A25-8 prereg (fixture)\noperator_stop_window_s = 300\nT-Q reference: TQ-REF (pending T-K)\nCeiling: HoQ-LAMBDA-MAX (pending T-K)\n\n${V}\n\nFlag guarantee is stated over all pre-registered streams.\n`;
const GO = PREREG.replace('TQ-REF (pending T-K)', 'k_ref=0 H_ref=12.5').replace('HoQ-LAMBDA-MAX (pending T-K)', 'lambda_max=0.2');
const REFS = [{ path: 'ref/EVENTS', sha_pinned: 'aa', sha_actual: 'aa' }];

const T = { prereg: { plan_digest: 'D1', streams: [{ id: 's1', entries: ['a', 'b'] }, { id: 's2', entries: ['a'] }, { id: 's3', entries: ['c'] }] },
  truth: new Map([['s1', { counted: true, hold: false }], ['s2', { counted: true, hold: true }], ['s3', { counted: false, hold: false }]]) };
const GOOD = () => ({ plan_digest: 'D1', streams: [{ id: 's1', status: 'PASS', entries: ['a', 'b'] }, { id: 's2', status: 'NOT-PASSED', entries: ['a'] }, { id: 's3', status: 'NOT-PASSED', entries: ['c'] }],
  claims: [{ entry: 'a', rc: 'BLOCKED', runs: [{ run_id: 'r1', plan_digest: 'D1' }] }, { entry: 'b', rc: 'OK', runs: [{ run_id: 'r1', plan_digest: 'D1' }] }, { entry: 'c', rc: 'BLOCKED', runs: [{ run_id: 'r1', plan_digest: 'D1' }] }],
  history: [{ stream: 's2', status: 'NOT-PASSED' }] });

const probes = (M) => [
  () => assert.deepEqual(M.lintText(PREREG, { kind: 'prereg' }), []),
  () => assert.deepEqual(M.lintText(GO, { kind: 'prereg', atGo: true, refs: REFS }), []),
  () => { const f = M.lintText(PREREG, { kind: 'prereg', atGo: true, refs: REFS }); assert.equal(f.filter((x) => x.startsWith('T-L placeholder')).length, 2); },
  () => assert.ok(M.lintText(GO, { kind: 'prereg', atGo: true, refs: [{ path: 'x', sha_pinned: 'aa', sha_actual: 'ab' }] }).length > 0),
  // M-A8-150: each pinned conditional form fails.
  () => { for (const l of ['Flag rate conditional on counted streams is 1%.', 'Among counted streams, 2 flagged.', 'Pass fraction of counted streams: 0.9', 'P(flag | counted) = 0.01', 'flag rate = flags / counted'])
    assert.ok(M.lintText(`${PREREG}${l}\n`, { kind: 'prereg' }).some((x) => x.startsWith('T-L conditional') || x.startsWith("T-L '/ counted'")), l); },
  () => { for (const l of ['HOLD if q > 0.1', 'require q ≤ 1/64', 'q >= 3']) assert.ok(M.lintText(`${PREREG}${l}\n`, { kind: 'template' }).some((x) => x.startsWith('T-L q-threshold')), l); },
  () => assert.ok(M.lintText(PREREG.replace('no best-of (R118-CONCUR a)', 'no best-of'), { kind: 'prereg' }).includes('T-L verbatim missing: R123(1)')),
  () => assert.ok(M.lintText(PREREG.replace('operator_stop_window_s = 300', 'operator_stop_window_s = 600'), { kind: 'prereg' }).length > 0),
  // M-A8-120: a redraw sentence fails; the same sentence inside a quoted superseded block passes.
  () => { for (const l of ['On a crash the runner may redraw the batch.', 'Restart from 0 on ENOSPC.', 'We re-run the stream.', 'The run had zero discards.'])
    assert.ok(M.lintText(`${PREREG}${l}\n`, { kind: 'prereg' }).some((x) => x.startsWith('T-STRIKE')), l);
    assert.deepEqual(M.lintText(`${PREREG}> SUPERSEDED TEXT (quoted):\n> On a crash the runner may redraw the batch.\n`, { kind: 'prereg' }), []); },
  () => assert.deepEqual(M.checkReport(T.prereg, T.truth, GOOD()), []),
  // M-A8-138: dropped or shown as a pass.
  () => { const r = GOOD(); r.streams = r.streams.filter((s) => s.id !== 's3'); assert.ok(M.checkReport(T.prereg, T.truth, r).length > 0); },
  () => { const r = GOOD(); r.streams[1].status = 'PASS'; r.history = []; assert.ok(M.checkReport(T.prereg, T.truth, r).length > 0); },
  () => { const r = GOOD(); r.streams[2].status = 'PASS'; assert.ok(M.checkReport(T.prereg, T.truth, r).length > 0); },
  () => { const r = GOOD(); r.claims[0].rc = 'OK'; assert.ok(M.checkReport(T.prereg, T.truth, r).length > 0); },
  // M-A8-142: best-of, same-digest re-run pooled, or original NOT-PASSED replaced.
  () => { const r = GOOD(); r.claims[1].runs.push({ run_id: 'r2', plan_digest: 'D1' }); assert.ok(M.checkReport(T.prereg, T.truth, r).some((x) => x.includes('best-of'))); },
  () => { const r = GOOD(); r.claims[1].runs.push({ run_id: 'r9', plan_digest: 'D2' }); assert.ok(M.checkReport(T.prereg, T.truth, r).length > 0); },
  () => { const r = GOOD(); r.streams[1].status = 'VOID'; assert.ok(M.checkReport(T.prereg, T.truth, r).some((x) => x.includes('replaced'))); },
];
test('T-L, T-STRIKE and T-NP', () => { for (const t of probes(L)) t(); });
test.todo('T-STRIKE vs the R123(1)/R123b verbatim texts (both contain "re-run"): exact-quote exemption is provisional, pending HoQ/Sec ruling');

const MUTANTS = [
  ['M-A8-150', "export const CONDITIONAL = Object.freeze([/conditional on counted/i, /among counted/i, /of counted streams/i, /P\\(\\s*flag\\s*\\|\\s*counted\\s*\\)/i]);", "export const CONDITIONAL = Object.freeze([/conditional on counted/i]);"],
  ['M-A8-120', "    for (const re of STRIKE) if (re.test(stripped)) f.push(`T-STRIKE line ${i + 1}`);", "    void stripped;"],
  ['M-A8-138', "    const np = !t.counted || t.hold; // M-A8-138 anchor", "    const np = t.hold; // M-A8-138 anchor"],
  ['M-A8-142', "if (ids.size > 1) f.push(", "if (ids.size > 99) f.push("],
];
for (const [id, find, repl] of MUTANTS) test(`${id} is killed`, async () => {
  assert.equal(SRC.split(find).length - 1, 1, `${id}: anchor must occur exactly once`);
  const f = join(dir, `${id}.mjs`); writeFileSync(f, SRC.replace(find, repl));
  const M = await import(pathToFileURL(f).href); let killed = false;
  for (const t of probes(M)) { try { t(); } catch { killed = true; } }
  assert.equal(killed, true, `${id} survived`);
});
