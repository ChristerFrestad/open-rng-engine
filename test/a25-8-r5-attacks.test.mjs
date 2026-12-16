// M-R5-1 + L-R5-2..5 (CoS 01:22, CONTROL-RESULT-5 5db18b24): the controller's attacks on the keyless close-out path.
// The keyless path acts only on the byte-identical local+mirror chain, never reports "signed", marks a keyless
// close-out pending control sign-off, takes the run lock, validates before any delete, and its verifier is strict.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync, readFileSync, readdirSync, existsSync, unlinkSync, appendFileSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { createHash } from 'node:crypto';
import * as E from './fixtures/a25-8-sup-env.mjs';
import { keyPath } from '../verification/harness/a25-8-key.mjs';
import { verifyCloseOut, keylessView, keyFileState, MARKER, PENDING_SIGNOFF, KEYLESS_HOLD } from '../verification/ops/a25-8-closeout.mjs';

// CoS 04:39: test scratch lives in a per-file mkdtemp under os.tmpdir(), never under the repo root (B8 walk race, r8-npmtest-1)
const SCR = mkdtempSync(join(tmpdir(), 'rng-a25-8-r5att-'));
process.on('exit', () => { try { rmSync(SCR, { recursive: true, force: true }); } catch { /* best effort */ } });
const DRIVER = join(E.ROOT, 'test/fixtures/a25-8-cli-driver.mjs');
const sha = (b) => createHash('sha256').update(b).digest('hex');
const hex64 = (s) => sha(`forged-${s}`);

function newRun(tag) {
  const d = mkdtempSync(join(SCR, `${tag}-`)); const runDir = join(d, 'rd'); const mirrorDir = join(d, 'mirror');
  const plan = E.a8Plan({ M: 3000, N: 2, S: 2, B: 32 }); const planPath = join(d, 'plan.json'); writeFileSync(planPath, JSON.stringify(plan));
  const cli = (cmd, extra = {}) => {
    const p = spawnSync(process.execPath, [DRIVER, JSON.stringify({ cmd, runDir, mirrorDir, planPath, tag, ...extra })], { encoding: 'utf8', timeout: 900_000 });
    let out = null; try { out = JSON.parse(p.stdout); } catch { /* none */ }
    return { signal: p.signal, status: p.status, out, err: p.stderr };
  };
  const run = join(runDir, 'run');
  const r = { d, runDir, mirrorDir, plan, cli, run, kp: keyPath(runDir, plan.run_id), comp: join(run, 'composition.json'), marker: join(run, MARKER), pending: join(run, PENDING_SIGNOFF), hold: join(run, KEYLESS_HOLD),
    view: () => keylessView(run, mirrorDir, plan.run_id) };
  // append a forged line (random tag) to the newest EVENTS session file, local only or both copies
  r.forge = (ev, { both = false } = {}) => {
    const n = Math.max(...readdirSync(run).filter((f) => /^EVENTS\.s\d+$/.test(f)).map((f) => Number(f.slice(8))));
    const seq = r.view().events.length;
    const line = `${JSON.stringify({ seq, run_id: plan.run_id, boot_id: 'boot-1', ...ev })}\t${hex64(`${seq}-${ev.kind}`)}\n`;
    appendFileSync(join(run, `EVENTS.s${n}`), line); if (both) appendFileSync(join(mirrorDir, `EVENTS.s${n}`), line);
    return { seq, tag: hex64(`${seq}-${ev.kind}`) };
  };
  const a = cli('start', { noFinalize: true }); assert.equal(a.out?.status, 'complete', a.err);
  return r;
}
const assertNamedHold = (r, b, why) => {
  assert.equal(b.status, 0, b.err); assert.equal(b.out.status, 'hold', JSON.stringify(b.out)); assert.equal(b.out.why, why); assert.equal(b.out.keyless, true);
  assert.notEqual(b.out.finalized, true); assert.equal(existsSync(r.marker), false, 'no marker'); assert.equal(existsSync(r.pending), false);
  assert.equal(JSON.parse(readFileSync(r.hold, 'utf8')).cause, why);
};

test('M-R5-1 (ctl-r5c): forged composition + local-only key-destroyed line + key deleted -> HOLD close-out-unverified', () => {
  const r = newRun('a1');
  writeFileSync(r.comp, '{"forged":1}');
  r.forge({ kind: 'key-destroyed', composition_sha256: sha('{"forged":1}') });
  unlinkSync(r.kp);
  assertNamedHold(r, r.cli('resume'), 'close-out-unverified');
  assertNamedHold(r, r.cli('resume'), 'close-out-unverified');
});
test('M-R5-1 (ctl-r5c): local-only forged intent + key deleted -> HOLD close-out-unverified (no marker)', () => {
  const r = newRun('a2');
  writeFileSync(r.comp, '{"forged":2}');
  r.forge({ kind: 'key-destroy-intent', key_commit: 'x', composition_sha256: sha('{"forged":2}') });
  unlinkSync(r.kp);
  assertNamedHold(r, r.cli('resume'), 'close-out-unverified');
});
test('M-R5-1 (ctl-r5): kill at composed, key deleted, one local-only forged intent -> HOLD close-out-unverified, not finalized', () => {
  const r = newRun('a3');
  assert.equal(r.cli('resume', { killAt: 'composed' }).signal, 'SIGKILL');
  unlinkSync(r.kp);
  r.forge({ kind: 'key-destroy-intent', key_commit: 'x', composition_sha256: sha(readFileSync(r.comp)) });
  assertNamedHold(r, r.cli('resume'), 'close-out-unverified');
});
test('M-R5-1 residual (TKL-5 row): forged in BOTH copies is not detectable keylessly; it is never "signed" and stays pending control sign-off', () => {
  const r = newRun('a4');
  assert.equal(r.cli('resume', { killAt: 'composed' }).signal, 'SIGKILL');
  unlinkSync(r.kp);
  r.forge({ kind: 'key-destroy-intent', key_commit: 'x', composition_sha256: sha(readFileSync(r.comp)) }, { both: true });
  const b = r.cli('resume');
  assert.equal(b.out.finalized, true, b.err); assert.equal(b.out.close_out, 'unsigned-marker'); assert.equal(b.out.signoff, 'pending-control-signoff');
  assert.equal(JSON.parse(readFileSync(r.pending, 'utf8')).form, 'unsigned-marker');
});
test('M-R5-1 (b)(c): a crash after the key-destroyed line (no session-end) -> signed-not-reverified, pending control sign-off; a clean finalize -> in-session', () => {
  const r = newRun('a5');
  assert.equal(r.cli('resume', { killAt: 'signed' }).signal, 'SIGKILL');
  const b = r.cli('resume'); assert.equal(b.out.close_out, 'signed-not-reverified'); assert.equal(b.out.signoff, 'pending-control-signoff'); assert.ok(existsSync(r.pending));
  const c = newRun('a5b'); assert.equal(c.cli('resume').out.finalized, true);
  const d = c.cli('resume'); assert.equal(d.out.close_out, 'signed-not-reverified'); assert.equal(d.out.signoff, 'in-session'); assert.equal(existsSync(c.pending), false);
  for (const o of [b.out, d.out]) assert.notEqual(o.close_out, 'signed');
});
for (const second of ['zeroed', 'unlinked']) {
  test(`L-R5-2: double kill intent -> ${second}: the redo session line after the intent is allowed; finalized (unsigned-marker)`, () => {
    const r = newRun(`a6-${second}`);
    assert.equal(r.cli('resume', { killAt: 'intent' }).signal, 'SIGKILL');
    assert.equal(r.cli('resume', { killAt: second }).signal, 'SIGKILL');
    const b = r.cli('resume'); assert.equal(b.out?.finalized, true, `${JSON.stringify(b.out)} ${b.err}`); assert.equal(b.out.close_out, 'unsigned-marker');
    assert.equal(existsSync(r.kp), false);
    const ev = r.view().events; assert.equal(ev.filter((x) => x.o.kind === 'key-destroy-intent').length, 1);
    assert.equal(ev.at(-1).o.kind, 'session'); assert.equal(ev.at(-1).o.cause, 'finalize');
  });
}
test('L-R5-3: the keyless check takes the run lock first: a live lock -> refused alive, nothing touched', () => {
  const r = newRun('a7');
  assert.equal(r.cli('resume', { killAt: 'zeroed' }).signal, 'SIGKILL');
  writeFileSync(join(r.run, 'LOCK'), JSON.stringify({ pid: process.pid, boot_id: 'boot-1' })); // this test process: alive
  const b = r.cli('resume'); assert.equal(b.out.status, 'refused'); assert.equal(b.out.why, 'alive');
  assert.equal(keyFileState(r.kp).state, 'zeroed', 'zeroed key not unlinked'); assert.equal(existsSync(r.marker), false); assert.equal(existsSync(r.hold), false);
  unlinkSync(join(r.run, 'LOCK'));
  assert.equal(r.cli('resume').out.close_out, 'unsigned-marker');
});
test('L-R5-4: strict signed form (intent_ref, order, head, marker, key_commit)', () => {
  const r = newRun('a8'); assert.equal(r.cli('resume').out.finalized, true);
  const ev = r.view().events; const cs = sha(readFileSync(r.comp));
  const ki = ev.findIndex((x) => x.o.kind === 'key-destroyed'); const ii = ev.findIndex((x) => x.o.kind === 'key-destroy-intent');
  const V = (events, marker = null) => verifyCloseOut({ events, compositionSha256: cs, keyState: 'absent', marker });
  assert.deepEqual(V(ev), { ok: true, form: 'signed-not-reverified' });
  const kd = ev[ki]; const mod = (o) => ev.map((x, i) => (i === ki ? { ...x, o: { ...x.o, ...o } } : x));
  assert.match(V(mod({ intent_ref: undefined })).why, /intent_ref/);
  assert.match(V(ev.map((x, i) => (i === ii ? { ...x, o: { ...x.o, key_commit: 'other' } } : x))).why, /differ/);
  const before = [...ev.slice(0, ii), kd, ...ev.slice(ii, ki), ...ev.slice(ki + 1)]; assert.match(V(before).why, /before the intent/);
  assert.match(V([...ev, { o: { kind: 'hb', seq: ev.length }, tag: 'x' }]).why, /not the head/);
  assert.match(V([...ev.slice(0, ki), { o: { kind: 'hb' }, tag: 'x' }, ...ev.slice(ki)]).why, /between intent and key-destroyed/);
  assert.match(V(ev, { intent_seq: ev[ii].o.seq, intent_tag: ev[ii].tag, composition_sha256: cs }).why, /marker next to a key-destroyed/);
  assert.match(V(ev.filter((x) => x.o.kind !== 'key-destroy-intent')).why, /without a key-destroy-intent/);
  // and the CLI: a marker planted next to the signed close-out -> HOLD close-out-invalid
  writeFileSync(r.marker, JSON.stringify({ intent_seq: ev[ii].o.seq, intent_tag: ev[ii].tag, composition_sha256: cs }));
  const b = r.cli('resume'); assert.equal(b.out.status, 'hold'); assert.equal(b.out.why, 'close-out-invalid');
});
test('L-R5-5: a duplicated intent (both copies) with a zeroed key -> named HOLD, the key is NOT unlinked and no marker is written', () => {
  const r = newRun('a9');
  assert.equal(r.cli('resume', { killAt: 'zeroed' }).signal, 'SIGKILL');
  const ev = r.view().events; const it = ev.find((x) => x.o.kind === 'key-destroy-intent');
  const n = Math.max(...readdirSync(r.run).filter((f) => /^EVENTS\.s\d+$/.test(f)).map((f) => Number(f.slice(8))));
  for (const dir of [r.run, r.mirrorDir]) appendFileSync(join(dir, `EVENTS.s${n}`), `${it.raw}\n`);
  const b = r.cli('resume'); assert.equal(b.out.status, 'hold'); assert.equal(b.out.why, 'close-out-unverified');
  assert.equal(keyFileState(r.kp).state, 'zeroed'); assert.equal(existsSync(r.marker), false);
});
test('L-R5-5: validation before mutation: intent not the head (an hb after it) with a zeroed key -> HOLD intent-not-head, key kept', () => {
  const r = newRun('a10');
  assert.equal(r.cli('resume', { killAt: 'zeroed' }).signal, 'SIGKILL');
  r.forge({ kind: 'hb' }, { both: true });
  const b = r.cli('resume'); assert.equal(b.out.why, 'intent-not-head');
  assert.equal(keyFileState(r.kp).state, 'zeroed'); assert.equal(existsSync(r.marker), false);
});
test('Obs: a torn marker is a named HOLD (marker-invalid), not a raw JSON error', () => {
  const r = newRun('a11');
  assert.equal(r.cli('resume', { killAt: 'unlinked' }).signal, 'SIGKILL');
  writeFileSync(r.marker, '{"intent_seq": 1');
  const b = r.cli('resume'); assert.equal(b.status, 0, b.err); assert.equal(b.out.why, 'marker-invalid');
});
test('keyless view: a mirror that differs before the tail -> HOLD events-diverged', () => {
  const r = newRun('a12'); unlinkSync(r.kp);
  const f = readdirSync(r.mirrorDir).filter((x) => /^EVENTS\.s\d+$/.test(x)).sort()[0];
  const t = readFileSync(join(r.mirrorDir, f), 'utf8').split('\n'); t[1] = t[1].replace(/"seq":1/, '"seq":1,"x":1'); writeFileSync(join(r.mirrorDir, f), t.join('\n'));
  assert.equal(r.cli('resume').out.why, 'events-diverged');
});
