// Wave 4 DF_TABLE (round 14, CoS 16:27 after CONTROL-RESULT-13): the 3 weightedPick df values of WAVE4-R12-RESULTS.json
// (sha256 f3002d22…, 3/3 PASS), each = cells of the pinned layout lumpExact(lawExact(e), M_cal) − 1 of THE wave-4 statistic.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import * as S from '../verification/statistic/wave4-statistic.mjs';
import { WAVE4_DF, DF_TABLE } from '../verification/harness/df-table.mjs';

test('wave 4 DF_TABLE: 3 ids = the statistic entries, M = the evidence block count, df = pinned layout cells − 1, cited source', () => {
  assert.deepEqual(Object.keys(WAVE4_DF), S.ENTRIES.map((e) => e.id));
  assert.equal(S.ENTRIES.length, 3);
  for (const e of S.ENTRIES) {
    assert.equal(WAVE4_DF[e.id].M, e.M, e.id);
    assert.equal(WAVE4_DF[e.id].M_cal, e.M_cal, e.id);
    assert.equal(WAVE4_DF[e.id].df, S.layoutAt(e, e.M).cells.length - 1, e.id); // the layout is the one at M_cal, reused at the evidence M
    assert.equal(WAVE4_DF[e.id].df, S.df(e), e.id);
    assert.equal(DF_TABLE[e.id], WAVE4_DF[e.id].df, e.id);
  }
  assert.deepEqual(Object.values(WAVE4_DF).map((v) => v.df), [114, 24, 728]);
  assert.deepEqual(Object.values(WAVE4_DF).map((v) => v.M), [333333334, 2777778, 166666667]);
  const src = readFileSync('verification/harness/df-table.mjs', 'utf8');
  assert.match(src, /WAVE4-R12-RESULTS\.json \(sha256 f3002d22…, 3\/3 PASS, 18631 core-s = 5\.18 core-h of cap 10,\n\/\/ run-dir \/workspace\/rng-backup\/calibration-run-w4-r12/);
  assert.equal(createHash('sha256').update(readFileSync('verification/statistic/wave4-statistic.mjs')).digest('hex'), '6882de0d8fafa509f6be9dec9f93d4ee06d8c607093f579d2d237e2e566fddcb');
});
