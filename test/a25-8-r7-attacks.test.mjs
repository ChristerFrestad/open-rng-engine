// L-R7-1 and O-R7-1 (CoS 03:07 on CONTROL-RESULT-7 bf8dace8): the controller's round-7 cases.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync, readFileSync, readdirSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { createHash } from 'node:crypto';
import * as E from './fixtures/a25-8-sup-env.mjs';
import { keyPath } from '../verification/harness/a25-8-key.mjs';
import { keylessView, keyFileState, MARKER, KEYLESS_HOLD } from '../verification/ops/a25-8-closeout.mjs';

// CoS 04:39: test scratch lives in a per-file mkdtemp under os.tmpdir(), never under the repo root (B8 walk race, r8-npmtest-1)
const SCR = mkdtempSync(join(tmpdir(), 'rng-a25-8-r7att-'));
process.on('exit', () => { try { rmSync(SCR, { recursive: true, force: true }); } catch { /* best effort */ } });
const DRIVER = join(E.ROOT, 'test/fixtures/a25-8-cli-driver.mjs');
const sha = (b) => createHash('sha256').update(b).digest('hex');
const evFiles = (dir) => readdirSync(dir).filter((f) => /^EVENTS\.s\d+$/.test(f)).sort((a, b) => Number(a.slice(8)) - Number(b.slice(8)));
const lastFile = (dir) => join(dir, evFiles(dir).at(-1));
const linesOf = (f) => { const L = readFileSync(f, 'utf8').split('\n'); L.pop(); return L; };
const put = (f, L) => writeFileSync(f, L.length ? `${L.join('\n')}\n` : '');
function newRun(tag) {
  const d = mkdtempSync(join(SCR, `${tag}-`)); const runDir = join(d, 'rd'); const mirrorDir = join(d, 'mirror');
  const plan = E.a8Plan({ M: 3000, N: 2, S: 2, B: 32 }); const planPath = join(d, 'plan.json'); writeFileSync(planPath, JSON.stringify(plan));
  const cli = (cmd, extra = {}) => {
    const p = spawnSync(process.execPath, [DRIVER, JSON.stringify({ cmd, runDir, mirrorDir, planPath, tag, ...extra })], { encoding: 'utf8', timeout: 900_000 });
    let out = null; try { out = JSON.parse(p.stdout); } catch { /* none */ }
    return { signal: p.signal, status: p.status, out, err: p.stderr };
  };
  const run = join(runDir, 'run');
  const r = { runDir, mirrorDir, plan, cli, run, kp: keyPath(runDir, plan.run_id), marker: join(run, MARKER), hold: join(run, KEYLESS_HOLD), view: () => keylessView(run, mirrorDir, plan.run_id) };
  const a = cli('start', { noFinalize: true }); assert.equal(a.out?.status, 'complete', a.err);
  return r;
}
// L-R6-1 (b) shape: finalize, then cut so that key-destroyed is in the local copy only (crash between the two appends).
// edit(line) changes that local-only line; extra(r) adds files.
function bShape(tag, edit = (l) => l, extra = () => {}) {
  const r = newRun(tag); assert.equal(r.cli('resume').out?.finalized, true);
  const lf = lastFile(r.run), mf = lastFile(r.mirrorDir); const L = linesOf(lf); const ki = L.findIndex((l) => l.includes('"key-destroyed"'));
  put(lf, [...L.slice(0, ki), edit(L[ki])]); put(mf, L.slice(0, ki));
  assert.equal(keyFileState(r.kp).state, 'absent'); extra(r);
  return { r, res: r.cli('resume') };
}
const editJson = (f) => (l) => { const i = l.lastIndexOf('\t'); return `${JSON.stringify(f(JSON.parse(l.slice(0, i))))}${l.slice(i)}`; };
const isHold = (res, why = 'close-out-unverified') => { assert.equal(res.out?.status, 'hold', `${JSON.stringify(res.out)} ${res.err}`); assert.equal(res.out.why, why); };

test('L-R7-1 control: the genuine (b) stray still falls back to the unsigned-marker form', () => {
  const { res } = bShape('c0'); assert.equal(res.out?.finalized, true, `${JSON.stringify(res.out)} ${res.err}`);
  assert.equal(res.out.close_out, 'unsigned-marker'); assert.equal(res.out.signoff, 'pending-control-signoff');
});
test('L-R7-1: a stray with another run_id is a HOLD (otherRunId)', () => { const { r, res } = bShape('c1', editJson((o) => ({ ...o, run_id: 'other' }))); isHold(res); assert.equal(existsSync(r.marker), false); });
test('L-R7-1: a stray with a malformed tag is a HOLD (badTag)', () => { const { res } = bShape('c2', (l) => `${l.slice(0, l.lastIndexOf('\t'))}\tZZ`); isHold(res); });
test('L-R7-1: a stray that does not parse as JSON is a HOLD', () => { const { res } = bShape('c3', (l) => `{not json${l.slice(l.lastIndexOf('\t'))}`); isHold(res); });
test('L-R7-1: a mirror-only later session file is a HOLD (laterMirrorOnlySession)', () => {
  const { res } = bShape('c4', (l) => l, (r) => { const n = Number(evFiles(r.mirrorDir).at(-1).slice(8)); writeFileSync(join(r.mirrorDir, `EVENTS.s${n + 1}`), ''); });
  isHold(res);
});
test('L-R7-1: a stray whose intent_ref or key_commit does not match the head intent is a HOLD', () => {
  isHold(bShape('c5', editJson((o) => ({ ...o, intent_ref: { ...o.intent_ref, seq: o.intent_ref.seq - 1 } }))).res);
  isHold(bShape('c6', editJson((o) => ({ ...o, intent_ref: { ...o.intent_ref, tag: 'a'.repeat(64) } }))).res);
  isHold(bShape('c7', editJson((o) => ({ ...o, key_commit: 'b'.repeat(64) }))).res);
});
test('L-R7-1: the TKL-5 row and the closeout comment name the tightened (b) conditions', () => {
  const row = readFileSync(join(E.ROOT, 'verification/a25-8-tk-limitations.md'), 'utf8').split('\n').find((l) => l.startsWith('| TKL-5'));
  for (const w of ['this run_id', '64-hex tag', 'intent_ref', 'either copy']) assert.ok(row.includes(w), w);
  const src = readFileSync(join(E.ROOT, 'verification/ops/a25-8-closeout.mjs'), 'utf8');
  assert.match(src, /L-R7-1 \(CoS 03:07\)/);
});
// L-R6-1 (a) shape: a genuine local-only intent (crash between the appends), recorded by the next session.
function aShape(tag) {
  const r = newRun(tag);
  assert.equal(r.cli('resume', { killAt: 'intent' }).signal, 'SIGKILL');
  const lfOld = lastFile(r.run); const mf = lastFile(r.mirrorDir); const L = linesOf(mf); const i = L.findIndex((l) => l.includes('"key-destroy-intent"'));
  put(mf, L.slice(0, i));
  const a = r.cli('resume'); assert.equal(a.out?.finalized, true, `${JSON.stringify(a.out)} ${a.err}`);
  return { r, lfOld };
}
test('O-R7-1: events-tail-dropped records the sha256 and length of every dropped tail, equal to the bytes on disk', () => {
  const { r, lfOld } = aShape('o1');
  const v = r.view(); const rec = v.events.find((x) => x.o.kind === 'events-tail-dropped');
  assert.ok(rec, 'the drop is recorded'); assert.equal(rec.o.count, 1);
  const L = linesOf(lfOld); const n = linesOf(join(r.mirrorDir, lfOld.split('/').at(-1))).length;
  const tail = Buffer.from(`${L.slice(n).join('\n')}\n`, 'utf8');
  const s = Number(lfOld.split('.s').at(-1));
  assert.deepEqual(rec.o.tails, [{ s, side: 'local', bytes: tail.length, sha256: sha(tail) }]);
  assert.equal(v.recorded.length, 1); assert.equal(v.unverified.length, 0);
  assert.equal(r.cli('resume').out?.signoff, 'in-session');
  const row = readFileSync(join(E.ROOT, 'verification/a25-8-tk-limitations.md'), 'utf8').split('\n').find((l) => l.startsWith('| TKL-5'));
  assert.ok(row.includes('sha256 of each dropped tail'), 'TKL-5 names the O-R7-1 digest');
});
test('O-R7-1: a substituted dropped tail (same count, other bytes) is no longer recorded -> HOLD (laundering)', () => {
  const { r, lfOld } = aShape('o2');
  const L = linesOf(lfOld); const n = linesOf(join(r.mirrorDir, lfOld.split('/').at(-1))).length;
  const forged = `${JSON.stringify({ seq: n, run_id: r.plan.run_id, boot_id: 'boot-1', kind: 'key-destroyed', composition_sha256: 'x' })}\t${'c'.repeat(64)}`;
  put(lfOld, [...L.slice(0, n), forged]);
  const v = r.view(); assert.equal(v.recorded.length, 0); assert.equal(v.unverified.length, 1);
  isHold(r.cli('resume'), 'tail-substituted'); // L-R8-1 (CoS 05:52): named before the close-out-unverified check
});
// L-R8-1 (CoS 05:52, CONTROL-RESULT-8): the controller's otherTorn, completeHb and removedTail cases; each was
// complete / signed-not-reverified before. Each recorded tail must match the disk, else HOLD tail-substituted.
const tailCase = (tag, mutate) => { const { r, lfOld } = aShape(tag); const L = linesOf(lfOld); const n = linesOf(join(r.mirrorDir, lfOld.split('/').at(-1))).length; mutate({ r, lfOld, L, n }); return r; };
test('L-R8-1: a recorded tail replaced by another torn fragment is a HOLD tail-substituted', () => {
  const r = tailCase('t1', ({ lfOld, L, n }) => writeFileSync(lfOld, `${L.slice(0, n).join('\n')}\n{"seq":${n},"kind":"hb"`));
  const v = r.view(); assert.equal(v.substituted.length, 1); assert.equal(v.substituted[0].side, 'local');
  isHold(r.cli('resume'), 'tail-substituted'); assert.equal(existsSync(r.hold), true);
});
test('L-R8-1: a recorded tail replaced by a complete hb line is a HOLD tail-substituted', () => {
  const r = tailCase('t2', ({ r, lfOld, L, n }) => put(lfOld, [...L.slice(0, n), `${JSON.stringify({ seq: n, run_id: r.plan.run_id, boot_id: 'boot-1', kind: 'hb', t_mono_ns: '1' })}\t${'d'.repeat(64)}`]));
  assert.equal(r.view().substituted.length, 1);
  isHold(r.cli('resume'), 'tail-substituted');
});
test('L-R8-1: a deleted recorded tail is a HOLD tail-substituted (disk missing)', () => {
  const r = tailCase('t3', ({ lfOld, L, n }) => put(lfOld, L.slice(0, n)));
  const v = r.view(); assert.equal(v.substituted.length, 1); assert.equal(v.substituted[0].disk, null);
  const res = r.cli('resume'); isHold(res, 'tail-substituted'); assert.match(res.out.detail ?? '', /missing/);
});
test('L-R8-1 control: an untouched recorded tail is not substituted and finalizes in-session', () => {
  const { r } = aShape('t0'); assert.deepEqual(r.view().substituted, []); assert.equal(r.cli('resume').out?.signoff, 'in-session');
});
