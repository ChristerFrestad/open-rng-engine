// TKL-5 (CoS 00:22, CONTROL-RESULT-4 64b94b77): the intent ordering of the key close-out, its resume branches, the unsigned
// marker and the verifier that accepts either form; a SIGKILL at each finalize step.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync, readFileSync, readdirSync, existsSync, statSync, unlinkSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { createHash } from 'node:crypto';
import * as E from './fixtures/a25-8-sup-env.mjs';
import { keyPath } from '../verification/harness/a25-8-key.mjs';
import { FINALIZE_STEPS } from '../verification/harness/a25-8-supervisor.mjs';
import { keyPathOf } from '../verification/ops/a25-8-run.mjs';
import { closeOutState, verifyCloseOut, keylessView, keyFileState, MARKER, PENDING_SIGNOFF } from '../verification/ops/a25-8-closeout.mjs';

// CoS 04:39: test scratch lives in a per-file mkdtemp under os.tmpdir(), never under the repo root (B8 walk race, r8-npmtest-1)
const SCR = mkdtempSync(join(tmpdir(), 'rng-a25-8-tkl5-'));
process.on('exit', () => { try { rmSync(SCR, { recursive: true, force: true }); } catch { /* best effort */ } });
const DRIVER = join(E.ROOT, 'test/fixtures/a25-8-cli-driver.mjs');
const sha = (b) => createHash('sha256').update(b).digest('hex');

function newRun(tag) {
  const d = mkdtempSync(join(SCR, `${tag}-`)); const runDir = join(d, 'rd'); const mirrorDir = join(d, 'mirror');
  const plan = E.a8Plan({ M: 3000, N: 2, S: 2, B: 32 }); const planPath = join(d, 'plan.json'); writeFileSync(planPath, JSON.stringify(plan));
  const cli = (cmd, extra = {}) => {
    const p = spawnSync(process.execPath, [DRIVER, JSON.stringify({ cmd, runDir, mirrorDir, planPath, tag, ...extra })], { encoding: 'utf8', timeout: 900_000 });
    return { signal: p.signal, status: p.status, out: p.stdout ? (() => { try { return JSON.parse(p.stdout); } catch { return null; } })() : null, err: p.stderr };
  };
  const ev = () => keylessView(join(runDir, 'run'), mirrorDir, plan.run_id).events;
  return { d, runDir, mirrorDir, plan, cli, ev, kp: keyPath(runDir, plan.run_id), comp: join(runDir, 'run', 'composition.json'), marker: join(runDir, 'run', MARKER) };
}
const startComplete = (r) => { const a = r.cli('start', { noFinalize: true }); assert.equal(a.out?.status, 'complete', a.err); assert.ok(existsSync(r.kp)); };
const verify = (r) => verifyCloseOut({ events: r.ev(), compositionSha256: existsSync(r.comp) ? sha(readFileSync(r.comp)) : null, keyState: keyFileState(r.kp).state, marker: existsSync(r.marker) ? JSON.parse(readFileSync(r.marker, 'utf8')) : null });

test('TKL-5: keyPathOf equals the key module keyPath; finalize steps are ordered', () => {
  assert.equal(keyPathOf('/x/rd', 'a8t'), keyPath('/x/rd', 'a8t'));
  assert.deepEqual([...FINALIZE_STEPS], ['composed', 'intent', 'zeroed', 'unlinked', 'signed']);
});

test('TKL-5: a clean finalize writes intent then key-destroyed with intent_ref; the verifier accepts the signed form', () => {
  const r = newRun('clean'); startComplete(r);
  const b = r.cli('resume'); assert.equal(b.out?.finalized, true, b.err);
  const e = r.ev(); const kinds = e.map((x) => x.o.kind);
  const i = kinds.indexOf('key-destroy-intent'), k = kinds.indexOf('key-destroyed');
  assert.ok(i >= 0 && k === i + 1, `intent directly before key-destroyed: ${kinds.slice(-5)}`);
  assert.deepEqual(e[k].o.intent_ref, { seq: e[i].o.seq, tag: e[i].tag });
  assert.equal(e[i].o.composition_sha256, sha(readFileSync(r.comp))); assert.equal(typeof e[i].o.key_ino, 'number');
  // the intent line is fsynced local + mirror (same bytes in the mirror EVENTS file)
  const mirrorText = readdirSync(r.mirrorDir).filter((f) => f.startsWith('EVENTS.s')).map((f) => readFileSync(join(r.mirrorDir, f), 'utf8')).join('');
  assert.ok(mirrorText.includes(e[i].tag), 'intent line in the mirror');
  assert.deepEqual(verify(r), { ok: true, form: 'signed-not-reverified' });
  assert.equal(existsSync(r.marker), false);
});

// Kill at each step; the next resume (no kill) must close out, in the expected form, exactly once.
const EXPECT = { composed: { form: 'signed-not-reverified', intents: 1 }, intent: { form: 'signed-not-reverified', intents: 1 }, zeroed: { form: 'unsigned-marker', observed: 'zeroed' }, unlinked: { form: 'unsigned-marker', observed: 'absent' }, signed: { form: 'signed-not-reverified' } };
for (const step of FINALIZE_STEPS) {
  test(`TKL-5 kill at '${step}': the next resume closes out (${EXPECT[step].form})`, () => {
    const r = newRun(`k-${step}`); startComplete(r);
    const a = r.cli('resume', { killAt: step }); assert.equal(a.signal, 'SIGKILL', `killed at ${step}: ${a.err}`);
    const pre = r.ev(); const kinds = pre.map((x) => x.o.kind);
    assert.equal(kinds.includes('key-destroy-intent'), step !== 'composed', 'intent is written at step 2');
    assert.equal(kinds.includes('key-destroyed'), step === 'signed');
    const ks = keyFileState(r.kp).state;
    assert.equal(ks, { composed: 'intact', intent: 'intact', zeroed: 'zeroed', unlinked: 'absent', signed: 'absent' }[step]);
    const b = r.cli('resume'); assert.equal(b.out?.finalized, true, `${step}: ${JSON.stringify(b.out)} ${b.err}`);
    assert.equal(b.out.composition_sha256, sha(readFileSync(r.comp)));
    const post = r.ev();
    assert.equal(post.filter((x) => x.o.kind === 'key-destroy-intent').length, 1, 'exactly one intent');
    assert.equal(post.filter((x) => x.o.kind === 'key-destroyed').length, EXPECT[step].form === 'signed-not-reverified' ? 1 : 0);
    assert.ok(!post.some((x) => x.o.kind === 'sup-exit' || x.o.kind === 'finding'));
    assert.equal(existsSync(r.kp), false, 'key file gone');
    const v = verify(r); assert.deepEqual(v, { ok: true, form: EXPECT[step].form });
    if (EXPECT[step].form === 'unsigned-marker') {
      assert.equal(post.length, pre.length, 'keyless branch writes no signed line');
      const m = JSON.parse(readFileSync(r.marker, 'utf8')); assert.equal(m.observed, EXPECT[step].observed);
      const it = post.find((x) => x.o.kind === 'key-destroy-intent'); assert.equal(m.intent_tag, it.tag); assert.equal(m.intent_seq, it.o.seq);
      assert.equal(statSync(r.marker).mode & 0o777, 0o600);
      assert.equal(b.out.close_out, 'unsigned-marker');
    }
    // a further resume: finalized, nothing written
    const n = r.ev().length; const c = r.cli('resume'); assert.equal(c.out?.finalized, true); assert.equal(r.ev().length, n);
  });
}

test('TKL-5 verifier: refuses a marker that does not match, an intent that is not the chain head, and a present key file', () => {
  const r = newRun('vfy'); startComplete(r);
  assert.equal(r.cli('resume', { killAt: 'unlinked' }).signal, 'SIGKILL');
  const events = r.ev(); const it = events.find((x) => x.o.kind === 'key-destroy-intent'); const cs = sha(readFileSync(r.comp));
  const m = { intent_seq: it.o.seq, intent_tag: it.tag, composition_sha256: it.o.composition_sha256 };
  assert.deepEqual(verifyCloseOut({ events, compositionSha256: cs, keyState: 'absent', marker: m }), { ok: true, form: 'unsigned-marker' });
  assert.equal(verifyCloseOut({ events, compositionSha256: cs, keyState: 'absent', marker: { ...m, intent_tag: '0'.repeat(64) } }).ok, false);
  assert.equal(verifyCloseOut({ events, compositionSha256: cs, keyState: 'absent', marker: { ...m, composition_sha256: 'f'.repeat(64) } }).ok, false);
  assert.equal(verifyCloseOut({ events, compositionSha256: 'e'.repeat(64), keyState: 'absent', marker: m }).ok, false);
  assert.equal(verifyCloseOut({ events, compositionSha256: cs, keyState: 'intact', marker: m }).ok, false);
  assert.equal(verifyCloseOut({ events, compositionSha256: cs, keyState: 'absent', marker: null }).ok, false);
  assert.match(verifyCloseOut({ events: [...events, { o: { kind: 'hb', seq: 999 }, tag: 'x' }], compositionSha256: cs, keyState: 'absent', marker: m }).why, /head of the chain/);
  // signed form: intent_ref must match the intent line
  const kd = { o: { kind: 'key-destroyed', key_commit: it.o.key_commit, composition_sha256: cs, intent_ref: { seq: it.o.seq, tag: it.tag } }, tag: 'y' };
  assert.deepEqual(verifyCloseOut({ events: [...events, kd], compositionSha256: cs, keyState: 'absent', marker: null }), { ok: true, form: 'signed-not-reverified' });
  assert.equal(verifyCloseOut({ events: [...events, { ...kd, o: { ...kd.o, intent_ref: { seq: it.o.seq, tag: '1'.repeat(64) } } }], compositionSha256: cs, keyState: 'absent', marker: null }).ok, false);
  // the keyless pre-check refuses (named HOLD) when the intent is not the head
  const r2 = newRun('vfy2'); startComplete(r2);
  assert.equal(r2.cli('resume', { killAt: 'zeroed' }).signal, 'SIGKILL');
  writeFileSync(r2.comp, '{"other":1}');
  const s = closeOutState(r2.runDir, r2.kp, { mirrorDir: r2.mirrorDir, run_id: r2.plan.run_id });
  assert.equal(s.state, 'hold'); assert.equal(s.why, 'intent-composition-mismatch');
  assert.ok(existsSync(r2.kp), 'zeroed key file kept on a refusal'); assert.equal(existsSync(r2.marker), false);
  assert.ok(existsSync(join(r2.runDir, 'run', 'keyless-hold.json')));
});

test('TKL-5: intent with the key intact but a different composition -> HOLD finalize-failed, key kept', () => {
  const r = newRun('ic'); startComplete(r);
  assert.equal(r.cli('resume', { killAt: 'intent' }).signal, 'SIGKILL');
  unlinkSync(r.comp); writeFileSync(r.comp, '{"forged":1}');
  const b = r.cli('resume'); assert.equal(b.out?.status, 'hold', b.err); assert.equal(b.out.why, 'finalize-failed');
  assert.ok(existsSync(r.kp)); assert.ok(!r.ev().some((x) => x.o.kind === 'key-destroyed'));
});

// ---------------- L-R4-2 (CoS 00:22): random temp suffix + safe stale-temp cleanup ----------------
test('L-R4-2: temp names are random per call; stale composition temps are removed, nothing else is touched', async () => {
  const fs = await import('node:fs');
  const { tmpName, cleanStaleTmp } = await import('../verification/ops/a25-8-closeout.mjs');
  const { writeCompositionOnce } = await import('../verification/ops/a25-8-run.mjs');
  const d = mkdtempSync(join(SCR, 'tmp-')); const p = join(d, 'composition.json');
  const names = new Set(Array.from({ length: 50 }, () => tmpName(p)));
  assert.equal(names.size, 50); for (const n of names) assert.match(n, /composition\.json\.tmp\.\d+\.\d+\.[0-9a-f]{8}$/);
  // stale temps from a crashed finalize (incl. the old pid-only form and a symlink), plus neighbours that must survive
  fs.writeFileSync(`${p}.tmp.${process.pid}`, 'stale'); fs.writeFileSync(`${p}.tmp.1.2.deadbeef`, 'stale');
  fs.writeFileSync(join(d, 'target'), 'keep'); fs.symlinkSync(join(d, 'target'), `${p}.tmp.link`);
  fs.mkdirSync(`${p}.tmp.dir`); fs.writeFileSync(join(d, 'other.json.tmp.1'), 'keep'); fs.writeFileSync(join(d, 'composition.jsonX.tmp.1'), 'keep');
  assert.equal(writeCompositionOnce(p, Buffer.from('{"c":1}')), 'written');
  assert.equal(fs.readFileSync(p, 'utf8'), '{"c":1}');
  const left = fs.readdirSync(d).sort();
  assert.deepEqual(left, ['composition.json', 'composition.json.tmp.dir', 'composition.jsonX.tmp.1', 'other.json.tmp.1', 'target']);
  assert.equal(fs.readFileSync(join(d, 'target'), 'utf8'), 'keep', 'symlink target untouched');
  assert.deepEqual(cleanStaleTmp(p), []);
});
test('L-R4-2: a stale composition temp from a crashed finalize (old pid suffix) no longer blocks the next finalize', () => {
  const r = newRun('stale'); startComplete(r);
  // a temp with the pid the next process will likely get cannot be predicted; plant several plausible names
  for (const n of [1, 2, 7, 42, 100, 4096]) writeFileSync(`${r.comp}.tmp.${n}`, '{"torn');
  const b = r.cli('resume'); assert.equal(b.out?.finalized, true, `${JSON.stringify(b.out)} ${b.err}`);
  assert.ok(!readdirSync(join(r.runDir, 'run')).some((f) => f.includes('composition.json.tmp')), 'stale temps removed');
  assert.deepEqual(verify(r), { ok: true, form: 'signed-not-reverified' });
});
