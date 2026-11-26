// L2 watchdog (verification/ops/a25-8-l2-watch.mjs): silent when healthy, one line otherwise. Edit-only, not run yet.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { l2Check, TAIL } from '../verification/ops/a25-8-l2-watch.mjs';

const L = (o) => `${JSON.stringify({ run_id: 'r', boot_id: 'b', ...o })}\t${'0'.repeat(64)}\n`;
const NOW = 1_800_000_000_000;

test('healthy: fresh hb tail is silent', () => {
  assert.equal(l2Check(L({ seq: 0, kind: 'hb' }) + L({ seq: 1, kind: 'commit' }), NOW, NOW - 60_000), null);
});
test('stale with no covering clock-gap alarms', () => {
  assert.match(l2Check(L({ seq: 4, kind: 'hb' }), NOW, NOW - 601_000), /^L2 ALARM EVENTS wall-stale 601 s .*last hb seq 4$/);
});
test('stale but covered by a clock-gap after the last hb reports box pause', () => {
  assert.match(l2Check(L({ seq: 4, kind: 'hb' }) + L({ seq: 5, kind: 'clock-gap' }), NOW, NOW - 3_600_000), /^L2 box pause: .*clock-gap seq 5 after hb seq 4$/);
});
test('a clock-gap before the last hb does not cover a later staleness', () => {
  assert.match(l2Check(L({ seq: 4, kind: 'clock-gap' }) + L({ seq: 5, kind: 'hb' }), NOW, NOW - 3_600_000), /^L2 ALARM/);
});
test('a stop kind as the last line is reported even when fresh', () => {
  assert.match(l2Check(L({ seq: 9, kind: 'hold', cause: 'wal-trunc' }), NOW, NOW), /^L2 STOPPED last line seq 9 kind hold cause wal-trunc$/);
});
test('torn tail line and a cut first line are ignored', () => {
  const t = 'xx"cut-line\n' + L({ seq: 7, kind: 'hb' }) + '{"seq":8,"ki';
  assert.equal(l2Check(t.padStart(TAIL, ' ').slice(-TAIL), NOW, NOW - 1000), null);
});
test('empty or unparsable tail alarms rather than staying silent', () => {
  assert.match(l2Check('', NOW, NOW), /no complete EVENTS line/);
  assert.match(l2Check('not json\n', NOW, NOW), /unparsable/);
});
