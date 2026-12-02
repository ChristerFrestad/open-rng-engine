// Wave 2 DF_TABLE (CoS 01:09): the 26 df values of WAVE2-CAL-RUN.md (sha 3cd57783), each = lumped cells − 1 at the
// evidence M of THE wave-2 statistic module; the statistic code is unchanged since the calibrated e1d802e.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import * as S from '../verification/statistic/wave2-statistic.mjs';
import { WAVE2_DF, DF_TABLE } from '../verification/harness/df-table.mjs';

test('wave 2 DF_TABLE: 26 ids = the statistic entries, M = EVIDENCE_M, df = lumped cells − 1, cited source', () => {
  assert.deepEqual(Object.keys(WAVE2_DF), S.ENTRIES.map((e) => e.id));
  for (const e of S.ENTRIES) {
    assert.equal(WAVE2_DF[e.id].M, S.EVIDENCE_M, e.id); assert.equal(S.EVIDENCE_M, 5e8);
    assert.equal(WAVE2_DF[e.id].df, S.lumpExact(S.lawExact(e), S.EVIDENCE_M).cells.length - 1, e.id);
    assert.equal(DF_TABLE[e.id], WAVE2_DF[e.id].df, e.id);
  }
  const src = readFileSync('verification/harness/df-table.mjs', 'utf8');
  assert.match(src, /WAVE2-CAL-RUN\.md \(sha256 3cd57783/);
  // rows #2..#11: L-R5-1 recalibration provenance (WAVE2-LR51-VERIFY.md; DECISIONS 12:37), values unchanged
  assert.match(src, /WAVE2-LR51-VERIFY\.md \(sha256\s*\n?\/\/ 4d4de2c1…, 10\/10 PASS, results WAVE2-LR51-RESULTS\.json sha256 77d773e8…/);
  assert.deepEqual(S.ENTRIES.slice(2, 12).map((e) => WAVE2_DF[e.id].df), [9, 9, 10, 10, 10, 9, 9, 10, 10, 10]);
  // the calibrated statistic (e1d802e, pinned in WAVE2-CAL-RUN.md) is the one in the tree
  assert.equal(createHash('sha256').update(readFileSync('verification/statistic/wave2-statistic.mjs')).digest('hex'), '6153e6907314c0bf7ac657f052d509c5eccb5def1c427b8ffc935440e2f63038');
});
