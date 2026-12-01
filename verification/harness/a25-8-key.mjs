// A25-8 O-2 (CoS ruling rng/DECISIONS.md 2026-12-01 20:53): the run key K_run (32 bytes, Sec K3) is drawn from the OS
// CSPRNG ONLY through the existing approved entropy module (src/entropy/index.ts fillBuffer). The backstop is not
// changed: checkCaller admits the draw because its innermost src/ frame is src/entropy/; a direct randomBytes or
// randomFillSync from this file or any harness file stays refused. This replaces r2 D1's proposed backstop export
// evidenceRunKey(g) (deviation by ruling; Sec to re-read). D1's properties are kept here:
//   1. refused unless g is an open evidence grant (backstop token(g) is non-null);
//   2. refused in helper mode (ENTROPY_BACKSTOP_HELPER set; code 87);
//   3. single-shot per grant; 4. a fresh Buffer; 5. never called on resume (resume reads the K-b file).
// K-b file: <runParent>/keys/<run_id>.key, 0400, in a 0700 dir, outside the run tree and the mirror; never printed,
// never in env, argv or a helper fd. Destroyed (unlinked) after composition and the final verify (K1/K2).
import { mkdirSync, lstatSync, openSync, writeSync, fsyncSync, closeSync, readFileSync, unlinkSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { fillBuffer } from '../../src/entropy/index.ts';
import { KEY_BYTES } from './a25-8-ckpt.mjs';

const MARK = Symbol.for('open-rng-engine/entropy-backstop/v1');
export const EXIT_KEY_HELPER = 87;
export class KeyError extends Error { constructor(code, why) { super(`a25-8 key: ${why} (O-2)`); this.code = code; } }
const DRAWN = new Set();

function evidenceApi() {
  const desc = Object.getOwnPropertyDescriptor(globalThis, MARK);
  const ev = desc && !desc.writable && !desc.configurable && desc.value && desc.value.evidence;
  if (!ev || typeof ev.token !== 'function') throw new KeyError(1, 'refused: the backstop preload is not loaded');
  return ev;
}

export function evidenceRunKey(g, { env = process.env, ev = evidenceApi() } = {}) {
  if (env.ENTROPY_BACKSTOP_HELPER) throw new KeyError(EXIT_KEY_HELPER, 'refused in helper mode');
  const t = ev.token(g);
  if (typeof t !== 'string' || t === '') throw new KeyError(1, 'refused: no open evidence grant');
  if (DRAWN.has(t)) throw new KeyError(1, 'refused: already drawn for this grant (single-shot)');
  DRAWN.add(t);
  return fillBuffer(Buffer.alloc(KEY_BYTES));
}

const RUN_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
export function keyPath(runParent, run_id) {
  if (!RUN_ID.test(String(run_id))) throw new KeyError(1, 'bad run_id');
  return join(runParent, 'keys', `${run_id}.key`);
}
function checkDir(dir) {
  const st = lstatSync(dir);
  if (!st.isDirectory() || st.isSymbolicLink() || (st.mode & 0o777) !== 0o700 || st.uid !== process.getuid()) throw new KeyError(1, 'keys/ must be a 0700 directory of this uid');
}
function fsyncDir(dir) { const fd = openSync(dir, 'r'); try { fsyncSync(fd); } finally { closeSync(fd); } }

export function writeKeyFile(runParent, run_id, key) {
  if (!Buffer.isBuffer(key) || key.length !== KEY_BYTES) throw new KeyError(1, 'key length');
  const p = keyPath(runParent, run_id); const dir = join(runParent, 'keys');
  mkdirSync(dir, { recursive: true, mode: 0o700 }); checkDir(dir);
  const fd = openSync(p, 'wx', 0o400);
  try { writeSync(fd, key); fsyncSync(fd); } finally { closeSync(fd); }
  fsyncDir(dir);
  return p;
}
export function readKeyFile(runParent, run_id) {
  const p = keyPath(runParent, run_id); checkDir(join(runParent, 'keys'));
  const st = lstatSync(p);
  if (!st.isFile() || (st.mode & 0o777) !== 0o400 || st.uid !== process.getuid() || st.size !== KEY_BYTES) throw new KeyError(1, 'key file must be a 0400 regular file of this uid, 32 bytes');
  return readFileSync(p);
}
export function destroyKeyFile(runParent, run_id) {
  const p = keyPath(runParent, run_id);
  if (existsSync(p)) { unlinkSync(p); fsyncDir(join(runParent, 'keys')); }
  return !existsSync(p);
}
