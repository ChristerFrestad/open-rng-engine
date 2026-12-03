// L-R6-1, L-R6-2, obs-1, obs-2 (CoS 02:05 on CONTROL-RESULT-6 8753f4e1): the controller's round-6 cases.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync, readFileSync, readdirSync, existsSync, appendFileSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { createHash } from 'node:crypto';
import * as E from './fixtures/a25-8-sup-env.mjs';
import { keyPath } from '../verification/harness/a25-8-key.mjs';
import { keylessView, keyFileState, MARKER, PENDING_SIGNOFF, KEYLESS_HOLD } from '../verification/ops/a25-8-closeout.mjs';
import { parseRun } from '../verification/calibration/wave2-calibrate.mjs';

// CoS 04:39: test scratch lives in a per-file mkdtemp under os.tmpdir(), never under the repo root (B8 walk race, r8-npmtest-1)
const SCR = mkdtempSync(join(tmpdir(), 'rng-a25-8-r6att-'));
process.on('exit', () => { try { rmSync(SCR, { recursive: true, force: true }); } catch { /* best effort */ } });
const DRIVER = join(E.ROOT, 'test/fixtures/a25-8-cli-driver.mjs');
const hex64 = (s) => createHash('sha256').update(`forged-${s}`).digest('hex');
const lastFile = (dir) => join(dir, readdirSync(dir).filter((f) => /^EVENTS\.s\d+$/.test(f)).sort((a, b) => Number(a.slice(8)) - Number(b.slice(8))).at(-1));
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
  const r = { runDir, mirrorDir, plan, cli, run, kp: keyPath(runDir, plan.run_id), marker: join(run, MARKER), pending: join(run, PENDING_SIGNOFF), hold: join(run, KEYLESS_HOLD),
    view: () => keylessView(run, mirrorDir, plan.run_id) };
  r.forge = (ev, { both = false } = {}) => {
    const seq = r.view().events.length;
    const line = `${JSON.stringify({ seq, run_id: plan.run_id, boot_id: 'boot-1', ...ev })}\t${hex64(`${seq}-${ev.kind}`)}\n`;
    appendFileSync(lastFile(run), line); if (both) appendFileSync(lastFile(mirrorDir), line);
  };
  const a = cli('start', { noFinalize: true }); assert.equal(a.out?.status, 'complete', a.err);
  return r;
}
const kinds = (r) => r.view().events.map((x) => x.o.kind);

test('L-R6-1 (a): a genuine local-only intent (crash between the local and the mirror append) is dropped, redone, and does not poison later keyless resumes', () => {
  const r = newRun('b1');
  assert.equal(r.cli('resume', { killAt: 'intent' }).signal, 'SIGKILL');
  const mf = lastFile(r.mirrorDir); const L = linesOf(mf); const i = L.findIndex((l) => l.includes('"key-destroy-intent"')); assert.ok(i >= 0);
  put(mf, L.slice(0, i));
  const a = r.cli('resume'); assert.equal(a.out?.finalized, true, `${JSON.stringify(a.out)} ${a.err}`);
  assert.equal(keyFileState(r.kp).state, 'absent');
  const v = r.view(); assert.equal(v.recorded.filter((x) => x.o.kind === 'key-destroy-intent').length, 1, 'the dropped intent is recorded');
  assert.equal(v.unverified.length, 0); assert.equal(kinds(r).filter((k) => k === 'key-destroy-intent').length, 1);
  for (let n = 0; n < 2; n++) {
    const b = r.cli('resume'); assert.equal(b.out?.status, 'complete', JSON.stringify(b.out)); assert.equal(b.out.close_out, 'signed-not-reverified'); assert.equal(b.out.signoff, 'in-session');
  }
  assert.equal(existsSync(r.hold), false);
  // a forged local-only close-out line after that is still stray (the recorded tail does not whitelist new lines)
  r.forge({ kind: 'key-destroyed', composition_sha256: 'x' });
  const c = r.cli('resume'); assert.equal(c.out.status, 'hold'); assert.equal(c.out.why, 'close-out-unverified');
});
test('L-R6-1 (a): a session tail longer than the recorded count is not recorded -> stray -> HOLD', () => {
  const r = newRun('b2');
  assert.equal(r.cli('resume', { killAt: 'intent' }).signal, 'SIGKILL');
  const lfOld = lastFile(r.run); const mf = lastFile(r.mirrorDir); const L = linesOf(mf); const i = L.findIndex((l) => l.includes('"key-destroy-intent"'));
  put(mf, L.slice(0, i));
  assert.equal(r.cli('resume').out?.finalized, true);
  assert.equal(r.cli('resume').out?.signoff, 'in-session');
  // a torn segment added to the OLD session file: its tail is now 2 (line + torn), the recorded count is 1
  // (a second whole line in either copy would be a divergence: HOLD events-diverged, also named)
  appendFileSync(lfOld, '{"seq":');
  const v = r.view(); assert.equal(v.diverged, false); assert.equal(v.recorded.length, 0); assert.equal(v.unverified.length, 1);
  // L-R8-1 (CoS 05:52): the recorded tail's bytes changed, so the HOLD is now named tail-substituted (checked first)
  const c = r.cli('resume'); assert.equal(c.out.status, 'hold'); assert.equal(c.out.why, 'tail-substituted');
});
test('L-R6-1 (b): crash between the local and the mirror append of key-destroyed (key unlinked) -> unsigned-marker, pending sign-off, stable', () => {
  const r = newRun('b3'); assert.equal(r.cli('resume').out?.finalized, true);
  const lf = lastFile(r.run), mf = lastFile(r.mirrorDir); const L = linesOf(lf); const ki = L.findIndex((l) => l.includes('"key-destroyed"'));
  put(lf, L.slice(0, ki + 1)); put(mf, L.slice(0, ki));
  for (let n = 0; n < 2; n++) {
    const b = r.cli('resume'); assert.equal(b.out?.finalized, true, `${JSON.stringify(b.out)} ${b.err}`);
    assert.equal(b.out.close_out, 'unsigned-marker'); assert.equal(b.out.signoff, 'pending-control-signoff');
  }
  assert.ok(existsSync(r.marker)); assert.ok(existsSync(r.pending)); assert.equal(existsSync(r.hold), false);
});
test('L-R6-1 (b) is narrow: a MIRROR-only key-destroyed, or a local-only one with a zeroed key, still HOLDs', () => {
  const r = newRun('b4'); assert.equal(r.cli('resume').out?.finalized, true);
  const lf = lastFile(r.run), mf = lastFile(r.mirrorDir); const L = linesOf(lf); const ki = L.findIndex((l) => l.includes('"key-destroyed"'));
  put(lf, L.slice(0, ki)); put(mf, L.slice(0, ki + 1));
  const b = r.cli('resume'); assert.equal(b.out.status, 'hold'); assert.equal(b.out.why, 'close-out-unverified'); assert.equal(existsSync(r.marker), false);
  const z = newRun('b5'); assert.equal(z.cli('resume', { killAt: 'zeroed' }).signal, 'SIGKILL');
  z.forge({ kind: 'key-destroyed', composition_sha256: 'x' });
  const c = z.cli('resume'); assert.equal(c.out.why, 'close-out-unverified'); assert.equal(keyFileState(z.kp).state, 'zeroed');
});
for (const [name, txt] of [['null', 'null'], ['array', '[]'], ['number', '5'], ['string', '"x"']]) {
  test(`L-R6-2: a marker that is ${name} JSON -> HOLD marker-invalid before any change (zeroed key kept)`, () => {
    const r = newRun(`c-${name}`); assert.equal(r.cli('resume', { killAt: 'zeroed' }).signal, 'SIGKILL');
    writeFileSync(r.marker, txt);
    for (let n = 0; n < 2; n++) {
      const b = r.cli('resume'); assert.equal(b.status, 0, b.err); assert.equal(b.out.status, 'hold'); assert.equal(b.out.why, 'marker-invalid');
      assert.equal(keyFileState(r.kp).state, 'zeroed'); assert.equal(readFileSync(r.marker, 'utf8'), txt);
    }
  });
}
for (const both of [false, true]) {
  test(`obs-1: key intact, a MAC-invalid ${both ? 'both-copies' : 'local-only'} line -> named HOLD events-mac-invalid, key kept, nothing appended`, () => {
    const r = newRun(`d-${both}`);
    r.forge({ kind: 'key-destroy-intent', key_commit: '00'.repeat(32), composition_sha256: '0'.repeat(64) }, { both });
    const before = readdirSync(r.run).filter((f) => /^EVENTS/.test(f)).length;
    for (let n = 0; n < 2; n++) {
      const b = r.cli('resume'); assert.equal(b.status, 0, b.err); assert.equal(b.out?.status, 'hold', `${JSON.stringify(b.out)} ${b.err}`);
      assert.equal(b.out.why, 'events-mac-invalid'); assert.match(b.out.detail, /^mac at seq \d+$/);
    }
    assert.equal(keyFileState(r.kp).state, 'intact'); assert.equal(JSON.parse(readFileSync(r.hold, 'utf8')).cause, 'events-mac-invalid');
    assert.equal(readdirSync(r.run).filter((f) => /^EVENTS/.test(f)).length, before, 'no new session file');
  });
}
test('obs-2: --entries must be canonical decimal (02 refused, not read as 2)', () => {
  for (const bad of ['02', '2,03', '00', '1,010']) assert.throws(() => parseRun(['--entries', bad]), /canonical decimal/, bad);
  assert.deepEqual(parseRun(['--entries', '0,2,10,25']).idx, [0, 2, 10, 25]);
});
