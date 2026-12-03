// L-R4-1 (CoS 00:22, CONTROL-RESULT-4 64b94b77): the keyless state check before the key read names the state (finalized,
// TKL-5 unsigned close-out, key missing, unexpected key file) and writes a keyless HOLD, never a raw ENOENT.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync, readFileSync, existsSync, unlinkSync, chmodSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import * as E from './fixtures/a25-8-sup-env.mjs';
import { keyPath } from '../verification/harness/a25-8-key.mjs';
import { keylessView, KEYLESS_HOLD } from '../verification/ops/a25-8-closeout.mjs';
import { eventsView, decide } from '../verification/ops/a25-8-resume-watchdog.mjs';

// CoS 04:39: test scratch lives in a per-file mkdtemp under os.tmpdir(), never under the repo root (B8 walk race, r8-npmtest-1)
const SCR = mkdtempSync(join(tmpdir(), 'rng-a25-8-prekey-'));
process.on('exit', () => { try { rmSync(SCR, { recursive: true, force: true }); } catch { /* best effort */ } });
const DRIVER = join(E.ROOT, 'test/fixtures/a25-8-cli-driver.mjs');

function newRun(tag) {
  const d = mkdtempSync(join(SCR, `${tag}-`)); const runDir = join(d, 'rd'); const mirrorDir = join(d, 'mirror');
  const plan = E.a8Plan({ M: 3000, N: 2, S: 2, B: 32 }); const planPath = join(d, 'plan.json'); writeFileSync(planPath, JSON.stringify(plan));
  const cli = (cmd, extra = {}) => {
    const p = spawnSync(process.execPath, [DRIVER, JSON.stringify({ cmd, runDir, mirrorDir, planPath, tag, ...extra })], { encoding: 'utf8', timeout: 900_000 });
    let out = null; try { out = JSON.parse(p.stdout); } catch { /* none */ }
    return { signal: p.signal, status: p.status, out, err: p.stderr };
  };
  const r = { d, runDir, mirrorDir, plan, cli, ev: () => keylessView(join(runDir, 'run'), mirrorDir, plan.run_id).events, kp: keyPath(runDir, plan.run_id), comp: join(runDir, 'run', 'composition.json'), hold: join(runDir, 'run', KEYLESS_HOLD) };
  const a = cli('start', { noFinalize: true }); assert.equal(a.out?.status, 'complete', a.err);
  return r;
}
function assertKeylessHold(r, why) {
  const n = r.ev().length;
  const b = r.cli('resume');
  assert.equal(b.status, 0, `no throw: ${b.err}`); assert.doesNotMatch(b.err, /ENOENT/);
  assert.equal(b.out.status, 'hold'); assert.equal(b.out.why, why); assert.equal(b.out.keyless, true); assert.equal(typeof b.out.detail, 'string');
  assert.equal(r.ev().length, n, 'keyless: no EVENTS line written');
  const h = JSON.parse(readFileSync(r.hold, 'utf8')); assert.equal(h.kind, 'keyless-hold'); assert.equal(h.cause, why);
  assert.equal(eventsView(join(r.runDir, 'run')).terminal, 'keyless-hold');
  const again = r.cli('resume'); assert.equal(again.out.why, why, 'stable on a second resume');
  return b.out;
}

test('L-R4-1 (a): a finalized run: resume says finalized, writes nothing, no ENOENT', () => {
  const r = newRun('fin');
  assert.equal(r.cli('resume').out.finalized, true); assert.equal(existsSync(r.kp), false);
  const n = r.ev().length; const b = r.cli('resume');
  assert.equal(b.status, 0, b.err); assert.equal(b.out.finalized, true); assert.equal(b.out.close_out, 'signed-not-reverified'); assert.equal(b.out.signoff, 'in-session');
  assert.equal(r.ev().length, n); assert.equal(existsSync(r.hold), false);
});
test('L-R4-1 (b): pre-intent TKL-5 state (key gone, composition present, last session finalize, no close-out line) -> HOLD tkl5-unsigned-close-out', () => {
  const r = newRun('tkl5');
  assert.equal(r.cli('resume', { killAt: 'composed' }).signal, 'SIGKILL');
  assert.ok(existsSync(r.comp)); unlinkSync(r.kp);
  const o = assertKeylessHold(r, 'tkl5-unsigned-close-out'); assert.match(o.detail, /operator review/);
});
test('L-R4-1 (c): key missing without a close-out -> HOLD key-missing naming what is missing', () => {
  const r = newRun('miss'); unlinkSync(r.kp);
  const o = assertKeylessHold(r, 'key-missing'); assert.match(o.detail, /no key file; complete true, composition absent/);
});
test('L-R4-1: a key file of the wrong mode -> HOLD key-file-unexpected (never read)', () => {
  const r = newRun('mode'); chmodSync(r.kp, 0o644);
  assertKeylessHold(r, 'key-file-unexpected');
});
test('L-R4-1: intent written, key file 0600 and not zero (crash between chmod and overwrite) -> HOLD intent-key-not-zeroed', () => {
  const r = newRun('chm');
  assert.equal(r.cli('resume', { killAt: 'intent' }).signal, 'SIGKILL'); chmodSync(r.kp, 0o600);
  assertKeylessHold(r, 'intent-key-not-zeroed');
});
test('L-R4-1: the watchdog never auto-resumes a keyless HOLD', () => {
  const view = { sessions: 2, complete: false, terminal: 'keyless-hold', operatorStopped: false };
  assert.deepEqual(decide({ bootNow: 'b2', view, lock: null, pidAlive: () => false, marker: { boots: [] } }), { act: false, why: 'terminal-keyless-hold' });
});
