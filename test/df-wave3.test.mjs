// Wave 3 DF_TABLE (round 14, CoS 16:27 after CONTROL-RESULT-13): the 12 overlaps df values of WAVE3-R12-RESULTS.json
// (sha256 1dc1cbb0…, 12/12 PASS), each = k − k1 = d^t − d^(t−1) of THE wave-3 statistic's layout (it depends on the entry only).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import * as S from '../verification/statistic/wave3-statistic.mjs';
import { WAVE3_DF, DF_TABLE } from '../verification/harness/df-table.mjs';

test('wave 3 DF_TABLE: 12 ids = the statistic entries, M = EVIDENCE_N, df = k − k1 of the layout, cited source', () => {
  assert.deepEqual(Object.keys(WAVE3_DF), S.ENTRIES.map((e) => e.id));
  assert.equal(S.ENTRIES.length, 12); assert.equal(S.EVIDENCE_N, 1e9);
  for (const e of S.ENTRIES) {
    const L = S.layout(e);
    assert.equal(WAVE3_DF[e.id].M, S.EVIDENCE_N, e.id);
    assert.equal(WAVE3_DF[e.id].M_cal, S.nCal(e), e.id);
    assert.equal(WAVE3_DF[e.id].df, L.k - L.k1, e.id);
    assert.equal(WAVE3_DF[e.id].df, e.d ** e.t - e.d ** (e.t - 1), e.id);
    assert.equal(DF_TABLE[e.id], WAVE3_DF[e.id].df, e.id);
  }
  assert.deepEqual(Object.values(WAVE3_DF).map((v) => v.df), [32768, 39366, 49284, 26364, 62500, 39366, 65280, 6498, 39366, 410240, 65280, 2162]);
  const src = readFileSync('verification/harness/df-table.mjs', 'utf8');
  assert.match(src, /WAVE3-R12-RESULTS\.json \(sha256\n\/\/ 1dc1cbb0…, 12\/12 PASS, 12278 core-s = 3\.41 core-h of cap 10, run-dir \/workspace\/rng-backup\/calibration-run-w3-r12/);
  assert.match(src, /CONTROL-RESULT-13\n\/\/ \(33f64156…/);
  // the calibrated statistic (61d02ab, pinned in WAVE3-R12-RESULTS.json) is the one in the tree
  assert.equal(createHash('sha256').update(readFileSync('verification/statistic/wave3-statistic.mjs')).digest('hex'), 'a27690a73a19bc2a23761381f696c333854f3c36d10d4255e0d913a39d97dd2c');
});
