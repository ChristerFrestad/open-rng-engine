// Rule 8 wave 1 (CoS 21:55 ACCEPTED on J3 8c77f42): the 26 DF_TABLE values come from the UNCHANGED calibrated
// statistic (d4021fb7) at the evidence M of df-design-v2. Coupon d <= 100 and adjacency are recomputed here; the
// full 26-entry recomputation is rng-work/a25-8-build-notes/wave1-df/wave1-df.mjs (about 4 min, outside the suite).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import * as S from '../verification/statistic/wave1-statistic.mjs';
import { WAVE1_DF, DF_TABLE } from '../verification/harness/df-table.mjs';

const J3 = JSON.parse(readFileSync('verification/calibration/wave1-results-j.json', 'utf8'));
const evidenceM = (e) => (e.kind === 'coupon' ? Math.ceil(1e9 / e.d) : e.kind === 'dup' ? Math.ceil(1e9 / (e.b * e.u)) : 1e9);

test('wave 1: the calibrated statistic is untouched (prefix before R-DT-SCREEN = J3 statistic d4021fb7)', () => {
  const s = readFileSync('verification/statistic/wave1-statistic.mjs', 'utf8');
  const i = s.indexOf('\n// ---------------- R-DT-SCREEN');
  assert.ok(i > 0);
  assert.equal(createHash('sha256').update(s.slice(0, i)).digest('hex'), J3.statistic.sha256);
  assert.equal(J3.statistic.sha256, 'd4021fb7391766bdc86332267e1085f1107c77ed93690f1067909ee4e3bb097a');
});
test('wave 1: 26 ids = the J3 entries (all PASS), each in DF_TABLE with M = the df-design-v2 evidence M', () => {
  const ids = J3.results.map((r) => r.id).sort();
  assert.equal(ids.length, 26); assert.ok(J3.results.every((r) => r.verdict === 'PASS'));
  assert.deepEqual(Object.keys(WAVE1_DF).sort(), ids);
  assert.deepEqual(S.ENTRIES.map((e) => e.id).sort(), ids);
  for (const e of S.ENTRIES) { assert.equal(WAVE1_DF[e.id].M, evidenceM(e), e.id); assert.equal(DF_TABLE[e.id], WAVE1_DF[e.id].df, e.id); }
  assert.equal(WAVE1_DF['randomInt/duplicates/min-1-max-7'].M, 30518); // df-design-v2 §6.2 F row (16 cells, min E 6.545)
});
test('wave 1: df recomputed from the exact lumping for adjacency and coupon d <= 100', () => {
  for (const e of S.ENTRIES.filter((x) => x.kind === 'adj' || (x.kind === 'coupon' && x.d <= 100))) {
    const l = S.lumpExact(S.lawExact(e), evidenceM(e));
    assert.equal(l.cells.length - 1, WAVE1_DF[e.id].df, e.id);
    assert.ok(Math.min(...Array.from(l.cells, (p) => p * evidenceM(e))) >= 5, e.id);
  }
});
test('wave 1: df-design-v2 §6.2 F row states min E 6.545 (exact), matching the lumping', () => {
  const row = readFileSync('verification/df-design-v2.md', 'utf8').split('\n').find((l) => l.includes('**F** = w1') && l.includes('| 30518 |'));
  assert.match(row, /\| 30518 \| 1,000,013,824 \| 16 \| 6\.545 \|/);
  const e = S.ENTRIES.find((x) => x.id === 'randomInt/duplicates/min-1-max-7');
  const l = S.lumpExact(S.lawExact(e), 30518);
  assert.equal(l.cells.length, 16);
  assert.equal(Math.min(...Array.from(l.cells, (p) => p * 30518)).toFixed(3), '6.545');
});
