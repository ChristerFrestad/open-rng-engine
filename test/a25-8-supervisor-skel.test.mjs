// A25-8 I3 skeleton tests (edit-only, not run until the HoQ T-K slot).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import * as S from '../verification/harness/a25-8-supervisor.mjs';
import * as E from '../verification/harness/a25-8-events.mjs';

const mac = (b) => createHmac('sha256', Buffer.alloc(32, 7)).update(b).digest();
const plan = { run_id: 'tk-skel', v8_old_space_mb_helper: 256, v8_old_space_mb_parent: 512, heap_gate_frac: 0.8, rss_bound_bytes: 1 << 28, operator_stop_window_s: 120, wal_batch_outcomes: { e: 64 } };
const seams = () => Object.fromEntries(S.SEAM_FNS.map((k) => [k, k === 'readBootId' ? () => 'b-1' : () => 0]));
const sink = () => { const local = [], mirror = []; let sl = 0, sm = 0; return { local, mirror, io: { appendLocal: (b) => local.push(b), appendMirror: (b) => mirror.push(b), syncLocal: () => { sl++; }, syncMirror: () => { sm++; } }, syncs: () => [sl, sm] }; };

test('I3: seams are closed and complete', () => {
  assert.throws(() => S.checkSeams(null), /seams object required/);
  for (const k of S.SEAM_FNS) { const s = seams(); delete s[k]; assert.throws(() => S.checkSeams(s), new RegExp(`seam ${k} missing`)); }
  assert.throws(() => S.checkSeams({ ...seams(), clockOverride: () => 0 }), /unknown seams clockOverride/);
  assert.throws(() => S.checkSeams({ ...seams(), hook: 1 }), /hook must be a function/);
  assert.ok(S.checkSeams({ ...seams(), hook: () => {} }));
});
test('I3: the supervisor imports no production seams and reads no env, argv or global clock (T-PM)', () => {
  const src = readFileSync(fileURLToPath(new URL('../verification/harness/a25-8-supervisor.mjs', import.meta.url)), 'utf8');
  const code = src.split('\n').filter((l) => !l.trimStart().startsWith('//')).join('\n');
  for (const bad of [/seams-prod/, /process\.env/, /process\.argv/, /Date\.now/, /hrtime/, /performance\.now/, /\/proc\//, /globalThis/]) assert.doesNotMatch(code, bad, String(bad));
});
test('I4: EVENTS lines are MACed, chained, synced local and mirror before return, and verify from genesis', () => {
  const k = sink();
  const sup = S.createSupervisor(plan, '/tmp/x', seams(), { io: { events: k.io }, mac, plan_digest: 'pd' });
  sup.emit({ kind: 'hb', part: 0, seg: 0 });
  sup.emit({ kind: 'finding', cause: 'enospc', stream: 's', part: 0, seg: 0, wal_head: 3 });
  assert.deepEqual(k.syncs(), [2, 2]);
  assert.deepEqual(Buffer.concat(k.local), Buffer.concat(k.mirror));
  const got = E.verifyEvents(mac, Buffer.concat(k.local), { run_id: 'tk-skel', plan_digest: 'pd' });
  assert.deepEqual(got.map((o) => [o.seq, o.kind, o.boot_id]), [[0, 'hb', 'b-1'], [1, 'finding', 'b-1']]);
  const buf = Buffer.concat(k.local); buf[5] ^= 1;
  assert.throws(() => E.verifyEvents(mac, buf, { run_id: 'tk-skel', plan_digest: 'pd' }), /EVENTS/);
  assert.throws(() => E.verifyEvents(mac, Buffer.concat(k.local).subarray(0, -1), { run_id: 'tk-skel', plan_digest: 'pd' }), /torn-tail/);
  assert.throws(() => sup.emit({ kind: 'redraw' }), /EVENTS kind redraw/);
  assert.throws(() => sup.hook('anywhere'), /unknown hook point/);
});
test('I4: an EVENTS io error throws before the chain advances (FINDING + HOLD, no retry)', () => {
  const k = sink(); let n = 0;
  k.io.syncMirror = () => { n++; throw Object.assign(new Error('eio'), { code: 'EIO' }); };
  const sup = S.createSupervisor(plan, '/tmp/x', seams(), { io: { events: k.io }, mac, plan_digest: 'pd' });
  assert.throws(() => sup.emit({ kind: 'hb' }), /EVENTS io EIO/);
  assert.equal(sup.eventsState.seq, 0); assert.equal(n, 1);
});
test('I3: an invalid plan is refused before any seam is read', () => {
  let read = 0; const s = { ...seams(), readBootId: () => { read++; return 'b'; } };
  assert.throws(() => S.createSupervisor({ ...plan, heap_gate_frac: 1 }, '/tmp/x', s, { io: { events: sink().io }, mac, plan_digest: 'pd' }), /plan invalid/);
  assert.equal(read, 0);
});
