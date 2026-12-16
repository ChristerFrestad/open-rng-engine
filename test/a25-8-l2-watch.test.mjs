// L2 watchdog (verification/ops/a25-8-l2-watch.mjs): silent when healthy, one line otherwise. Edit-only, not run yet.
// Sec static read of f2ca334: L2-1..L2-7 each have a test below.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { l2Check, parseArgs, TAIL, PAUSE_CAP_S, resolveEvents } from '../verification/ops/a25-8-l2-watch.mjs';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const L = (o) => `${JSON.stringify({ run_id: 'r', boot_id: 'b', ...o })}\t${'0'.repeat(64)}\n`;
const NOW = 1_800_000_000_000;

test('healthy: fresh hb tail is silent', () => {
  assert.equal(l2Check(L({ seq: 0, kind: 'hb' }) + L({ seq: 1, kind: 'commit' }), NOW, NOW - 60_000), null);
});
test('stale with no covering clock-gap alarms', () => {
  assert.match(l2Check(L({ seq: 4, kind: 'hb' }), NOW, NOW - 601_000), /^L2 ALARM EVENTS wall-stale 601 s .*last hb seq 4$/);
});
test('stale with a clock-gap as the last line reports box pause', () => {
  assert.match(l2Check(L({ seq: 4, kind: 'hb' }) + L({ seq: 5, kind: 'clock-gap' }), NOW, NOW - 3_600_000), /^L2 box pause: .*last line clock-gap seq 5, last hb seq 4$/);
});
test('a clock-gap before the last hb does not cover a later staleness', () => {
  assert.match(l2Check(L({ seq: 4, kind: 'clock-gap' }) + L({ seq: 5, kind: 'hb' }), NOW, NOW - 3_600_000), /^L2 ALARM/);
});
test('L2-1: gap, then resume and commit, then a crash reads ALARM, not box pause', () => {
  const t = L({ seq: 4, kind: 'hb' }) + L({ seq: 5, kind: 'clock-gap' }) + L({ seq: 6, kind: 'resume' }) + L({ seq: 7, kind: 'commit' });
  assert.match(l2Check(t, NOW, NOW - 3_600_000), /^L2 ALARM EVENTS wall-stale .*last seq 7 kind commit/);
});
test('L2-1: a box pause older than staleS + PAUSE_CAP_S turns into ALARM', () => {
  const t = L({ seq: 4, kind: 'hb' }) + L({ seq: 5, kind: 'clock-gap' });
  assert.match(l2Check(t, NOW, NOW - (600 + PAUSE_CAP_S) * 1000), /^L2 box pause/);
  assert.match(l2Check(t, NOW, NOW - (600 + PAUSE_CAP_S + 1) * 1000), /^L2 ALARM/);
});
test('a stop kind as the last line is reported even when fresh', () => {
  assert.match(l2Check(L({ seq: 9, kind: 'hold', cause: 'wal-trunc' }), NOW, NOW), /^L2 STOPPED seq 9 kind hold cause wal-trunc$/);
});
test('L2-2: a stop that is not the last line is still reported while the file stays fresh', () => {
  assert.match(l2Check(L({ seq: 9, kind: 'finding', cause: 'dm-neg' }) + L({ seq: 10, kind: 'hb' }), NOW, NOW), /^L2 STOPPED seq 9 kind finding/);
  assert.match(l2Check(L({ seq: 3, kind: 'sup-exit' }) + L({ seq: 4, kind: 'commit' }), NOW, NOW), /^L2 STOPPED seq 3 kind sup-exit$/);
});
test('L2-2: a lifted hold is healthy; a lift of the wrong kind is not', () => {
  assert.equal(l2Check(L({ seq: 1, kind: 'hold' }) + L({ seq: 2, kind: 'hold-continue' }) + L({ seq: 3, kind: 'hb' }), NOW, NOW), null);
  assert.equal(l2Check(L({ seq: 1, kind: 'hold-for-review' }) + L({ seq: 2, kind: 'hold-for-review-lift' }), NOW, NOW), null);
  assert.match(l2Check(L({ seq: 1, kind: 'hold-for-review' }) + L({ seq: 2, kind: 'hold-continue' }), NOW, NOW), /^L2 STOPPED seq 1 kind hold-for-review$/);
});
test('L2-2: consumed and lapsed are not terminal', () => {
  assert.equal(l2Check(L({ seq: 1, kind: 'consumed' }) + L({ seq: 2, kind: 'lapsed' }), NOW, NOW), null);
});
test('L2-3: control characters from the tail cannot forge a second output line', () => {
  const out = l2Check(L({ seq: 9, kind: 'hold', cause: 'x\nL2 healthy\u001b[2K' }), NOW, NOW);
  assert.ok(!/[\n\r\u001b]/.test(out));
  assert.match(out, /^L2 STOPPED seq 9 kind hold cause x\?L2 healthy\?\[2K$/);
  assert.ok(l2Check(L({ seq: 9, kind: 'hold', cause: 'y'.repeat(500) }), NOW, NOW).length < 120);
});
test('L2-4: the cut first line is dropped by file size, not by tail string length', () => {
  const t = '\u00e9\u00e9"cut-line\n' + L({ seq: 7, kind: 'hb' }) + '{"seq":8,"ki';
  assert.equal(l2Check(t, NOW, NOW - 1000, { truncated: true }), null);
  assert.match(l2Check(t, NOW, NOW - 1000, { truncated: false }), /unparsable/);
  const full = 'xx"cut-line\n' + L({ seq: 7, kind: 'hb' });
  assert.equal(l2Check(full.padStart(TAIL, ' ').slice(-TAIL), NOW, NOW - 1000, { truncated: true }), null);
});
test('L2-5: a line that parses to null, a number or an array alarms instead of throwing', () => {
  for (const l of ['null\n', '42\n', '[1]\n']) assert.match(l2Check(l, NOW, NOW), /^L2 ALARM non-object/);
});
test('L2-7: an mtime in the future alarms', () => {
  assert.equal(l2Check(L({ seq: 1, kind: 'hb' }), NOW, NOW + 5_000), null);
  assert.match(l2Check(L({ seq: 1, kind: 'hb' }), NOW, NOW + 6_000), /^L2 ALARM EVENTS mtime 6 s in the future/);
});
test('empty or unparsable tail alarms rather than staying silent', () => {
  assert.match(l2Check('', NOW, NOW), /no complete EVENTS line/);
  assert.match(l2Check('not json\n', NOW, NOW), /unparsable/);
});
test('L2-8: nested stops — an inner lift does not mask an outer unlifted stop', () => {
  const t = L({ seq: 1, kind: 'hold-for-review' }) + L({ seq: 2, kind: 'hold' }) + L({ seq: 3, kind: 'hold-continue' });
  assert.match(l2Check(t, NOW, NOW), /^L2 STOPPED seq 1 kind hold-for-review$/);
  assert.equal(l2Check(t + L({ seq: 4, kind: 'hold-for-review-lift' }), NOW, NOW), null);
});
test('L2-9: --stale-s bounds and usage', () => {
  const A = (...x) => parseArgs(['node', 'l2', ...x]);
  assert.deepEqual(A('E'), { path: 'E', staleS: 600 });
  assert.deepEqual(A('E', '--stale-s', '300'), { path: 'E', staleS: 300 });
  for (const v of ['0', '-1', '601', '1e9', 'x']) assert.equal(A('E', '--stale-s', v), null);
  assert.equal(A(), null);
  assert.equal(A('--stale-s', '300'), null);
});

test('O-8: a run dir resolves to the newest EVENTS.s<n> (numeric order); the CLI watches it; no file is CANNOT', () => {
  const root = join(dirname(fileURLToPath(import.meta.url)), '..'); const scr = mkdtempSync(join(tmpdir(), 'rng-a25-8-l2-')); // CoS 04:39: scratch outside the repo root
  try {
    const d = mkdtempSync(join(scr, 'r-'));
    writeFileSync(join(d, 'EVENTS.s2'), L({ seq: 1, kind: 'hold', t_mono_ns: '1' }));
    writeFileSync(join(d, 'EVENTS.s10'), L({ seq: 9, kind: 'hb', t_mono_ns: '2' }));
    writeFileSync(join(d, 'EVENTS.s9'), L({ seq: 5, kind: 'hold', t_mono_ns: '1' }));
    assert.equal(resolveEvents(d), join(d, 'EVENTS.s10'));
    assert.equal(resolveEvents(join(d, 'EVENTS.s2')), join(d, 'EVENTS.s2'), 'a file path is used as is');
    const cli = join(root, 'verification/ops/a25-8-l2-watch.mjs');
    const ok = spawnSync(process.execPath, [cli, d], { encoding: 'utf8' }); assert.equal(ok.status, 0, ok.stdout);
    const one = spawnSync(process.execPath, [cli, join(d, 'EVENTS.s9')], { encoding: 'utf8' }); assert.equal(one.status, 1);
    const e = mkdtempSync(join(scr, 'e-')); const no = spawnSync(process.execPath, [cli, e], { encoding: 'utf8' });
    assert.equal(no.status, 2); assert.match(no.stdout, /CANNOT read EVENTS: NO_EVENTS/);
  } finally { rmSync(scr, { recursive: true, force: true }); }
});
