// L-R3-3 (CoS 23:35): the shared-cgroup OOM false-HOLD cause is named in the T-K limitations, next to the B-26 residual;
// the "no own cgroup without root" statement is re-checked on the box the suite runs on (read-only probe).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, statSync, accessSync, constants } from 'node:fs';
import { cgroupMemoryEventsPath } from '../verification/harness/a25-8-seams-prod.mjs';

const doc = readFileSync('verification/a25-8-tk-limitations.md', 'utf8');
test('T-K limitations name B-26, L-R3-3 (shared cgroup), M-B, B-20, M-C and OBS-1/2', () => {
  for (const id of ['TKL-1 (B-26)', 'TKL-2 (L-R3-3)', 'TKL-3 (M-B)', 'TKL-4 (B-20)', 'TKL-5 (M-C, M-R5-1)', 'TKL-6 (OBS-1/2)']) assert.ok(doc.includes(`| ${id} |`), id);
  assert.match(doc, /shared cgroup `\/agent`/); assert.match(doc, /NOT possible without root/);
});
test('O-R11-3 (CoS 12:37): TKL-7 names the unresolved runSession after an uncaught close-handler throw as pre-existing', () => {
  const row = doc.split('\n').find((l) => l.startsWith('| TKL-7 (O-R11-3) |'));
  assert.ok(row, 'TKL-7 row');
  for (const w of ['PRE-EXISTING', 'onClose', "runSession`'s promise never settles", 'still released', 'never a pass']) assert.ok(row.includes(w), w);
});
test('L-R3-3: the own cgroup node is not writable by this uid here, so no per-run leaf can be made without root', () => {
  const p = cgroupMemoryEventsPath(readFileSync('/proc/self/cgroup', 'utf8'));
  if (!p) return; // no cgroup v2 node: the counter is null and every resume HOLDs (fail closed)
  const dir = p.replace(/\/memory\.events$/, '');
  let writable = true; try { accessSync(dir, constants.W_OK); } catch { writable = false; }
  if (process.getuid() !== 0 && statSync(dir).uid !== process.getuid()) assert.equal(writable, false, `${dir} writable: an own leaf would be possible; update TKL-2`);
});
test('TKL-5 row names the intent ordering and the unsigned marker', () => {
  const row = doc.split('\n').find((l) => l.startsWith('| TKL-5 (M-C, M-R5-1) |'));
  for (const w of ['key-destroy-intent', 'intent_ref', 'key-destroyed.unsigned.json', 'chain head', 'UNSIGNED', 'byte-identical in local and mirror', 'signed-not-reverified', 'pending control sign-off', 'BOTH the local and the mirror copy']) assert.ok(row.includes(w), w);
});

test('L-R13-1 (CoS 16:27): TKL-8 names the three undetected routes as a named limit of the keep-list scan, and the scan header names them too', () => {
  const row = doc.split('\n').find((l) => l.startsWith('| TKL-8 (L-R13-1) |'));
  assert.ok(row, 'TKL-8 row');
  for (const w of ['NAMED LIMIT', 'globalThis.globalThis', 'Object.getOwnPropertyDescriptor(globalThis', "Function('return this')()", 'removeAtExit', 'post-suite-clean']) assert.ok(row.includes(w), w);
  const head = readFileSync('test/r11-proof-dirs.test.mjs', 'utf8');
  for (const w of ['NAMED LIMIT (L-R13-1', 'globalThis.globalThis', 'Object.getOwnPropertyDescriptor(globalThis', "Function('return this')()", 'TKL-8']) assert.ok(head.includes(w), `scan header: ${w}`);
});
