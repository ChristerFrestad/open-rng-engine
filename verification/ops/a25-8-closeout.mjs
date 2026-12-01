// A25-8 close-out (TKL-5, CoS 00:22, CONTROL-RESULT-4 64b94b77): keyless state of a run's key close-out, the unsigned
// completion marker, and the verifier that accepts either close-out form. KEYLESS: nothing here reads the key or a MAC;
// the signed lines were MAC-verified by the finalize session that wrote them (the key holder). Order of a finalize:
//   1. compose + final verify + composition.json (once);  2. MACed key-destroy-intent {key_commit, composition_sha256,
//   key_dev, key_ino}, fsynced local + mirror;  3. zero-overwrite + fsync, unlink + dir fsync;  4. MACed key-destroyed
//   {intent_ref: {seq, tag}}. A crash between 2 and 4 is recovered on resume: key intact -> redo 3-4 (signed);
//   key zeroed or absent -> unsigned marker run/key-destroyed.unsigned.json (outside the MAC chain).
import { existsSync, readdirSync, readFileSync, lstatSync, openSync, writeSync, fsyncSync, closeSync, linkSync, unlinkSync } from 'node:fs';
import { join, dirname, basename } from 'node:path';
import { createHash } from 'node:crypto';

export const MARKER = 'key-destroyed.unsigned.json';
export const KEYLESS_HOLD = 'keyless-hold.json';
const KEY_BYTES = 32;
const sha = (b) => createHash('sha256').update(b).digest('hex');

// EVENTS lines of the local run dir as { o, tag } (complete lines only; a torn tail is ignored, as readLog does).
export function rawEvents(runRun) {
  const files = existsSync(runRun) ? readdirSync(runRun).filter((f) => /^EVENTS\.s\d+$/.test(f)).sort((a, b) => Number(a.slice(8)) - Number(b.slice(8))) : [];
  const out = [];
  for (const f of files) {
    const t = readFileSync(join(runRun, f), 'utf8'); const lines = t.split('\n'); lines.pop();
    for (const l of lines) { const i = l.lastIndexOf('\t'); if (i < 0) continue; let o; try { o = JSON.parse(l.slice(0, i)); } catch { continue; } out.push({ o, tag: l.slice(i + 1) }); }
  }
  return out;
}
// Key file state, keyless: intact = 0400 regular 32 B, not all zero; zeroed = 32 B all zero (step 3 overwrite done);
// absent; unexpected = anything else (symlink, other size, nlink > 1).
export function keyFileState(p) {
  let st; try { st = lstatSync(p); } catch (e) { if (e.code === 'ENOENT') return { state: 'absent' }; throw e; }
  const base = { dev: st.dev, ino: st.ino, mode: st.mode & 0o777, size: st.size, nlink: st.nlink };
  if (!st.isFile() || st.size !== KEY_BYTES || st.nlink !== 1) return { state: 'unexpected', ...base };
  let zero = false;
  if ((st.mode & 0o400) !== 0) { try { zero = readFileSync(p).every((b) => b === 0); } catch { return { state: 'unexpected', ...base }; } }
  if (zero) return { state: 'zeroed', ...base };
  return { state: (st.mode & 0o777) === 0o400 ? 'intact' : 'unexpected', ...base };
}
// L-R4-2 (CoS 00:22): temp names carry a random suffix (pid reuse after a reboot under tini cannot collide); uniqueness,
// not secrecy, so Math.random (no entropy draw) is enough.
export const tmpName = (path) => `${path}.tmp.${process.pid}.${process.hrtime.bigint()}.${Math.floor(Math.random() * 2 ** 32).toString(16).padStart(8, '0')}`;
// Safe stale-temp cleanup: only names `<base>.tmp.*` in the same directory, never followed (unlink removes a symlink
// itself), only regular files or symlinks. Callers hold the run lock, so no live writer owns such a file; a temp file is
// never the only copy (link-then-unlink), so removing it loses nothing.
export function cleanStaleTmp(path) {
  const dir = dirname(path); const pre = `${basename(path)}.tmp.`; const gone = [];
  for (const f of readdirSync(dir)) {
    if (!f.startsWith(pre)) continue;
    const p = join(dir, f); const st = lstatSync(p);
    if (!st.isFile() && !st.isSymbolicLink()) continue;
    unlinkSync(p); gone.push(f);
  }
  return gone;
}
function writeOnce(path, bytes) {
  if (existsSync(path)) { if (!readFileSync(path).equals(bytes)) throw new Error(`${path} exists with other content`); return 'existing'; }
  const tmp = tmpName(path);
  const fd = openSync(tmp, 'wx', 0o600);
  try { writeSync(fd, bytes); fsyncSync(fd); } finally { closeSync(fd); }
  try { linkSync(tmp, path); } finally { unlinkSync(tmp); }
  const dfd = openSync(dirname(path), 'r'); try { fsyncSync(dfd); } finally { closeSync(dfd); }
  return 'written';
}

// The verifier: the close-out is valid in exactly one of two forms.
//  signed:   a key-destroyed line whose composition equals composition.json and, if it carries intent_ref, refers to a
//            key-destroy-intent line (same seq and tag, same composition and key_commit); the key file is absent.
//  unsigned: no key-destroyed line; the key-destroy-intent line is the head of the chain (no line after it); the marker's
//            intent_seq / intent_tag / composition_sha256 equal that line and composition.json; the key file is absent.
export function verifyCloseOut({ events, compositionSha256, keyState, marker }) {
  const kd = events.filter((x) => x.o.kind === 'key-destroyed');
  const intents = events.filter((x) => x.o.kind === 'key-destroy-intent');
  if (keyState !== 'absent') return { ok: false, why: `key file ${keyState}` };
  if (typeof compositionSha256 !== 'string') return { ok: false, why: 'no composition.json' };
  if (kd.length > 1 || intents.length > 1) return { ok: false, why: 'more than one close-out line' };
  if (kd.length === 1) {
    const k = kd[0].o;
    if (k.composition_sha256 !== compositionSha256) return { ok: false, why: 'signed key-destroyed composition differs' };
    if (k.intent_ref) {
      const it = intents[0];
      if (!it || it.o.seq !== k.intent_ref.seq || it.tag !== k.intent_ref.tag) return { ok: false, why: 'intent_ref does not match the intent line' };
      if (it.o.composition_sha256 !== compositionSha256 || it.o.key_commit !== k.key_commit) return { ok: false, why: 'intent and key-destroyed differ' };
    }
    return { ok: true, form: 'signed' };
  }
  if (intents.length !== 1) return { ok: false, why: 'no close-out line' };
  const it = intents[0];
  if (events.at(-1) !== it) return { ok: false, why: 'intent is not the head of the chain' };
  if (!marker) return { ok: false, why: 'no unsigned marker' };
  if (marker.intent_seq !== it.o.seq || marker.intent_tag !== it.tag || marker.composition_sha256 !== it.o.composition_sha256 || it.o.composition_sha256 !== compositionSha256) return { ok: false, why: 'marker does not match the intent' };
  return { ok: true, form: 'unsigned-marker' };
}

// Pre-read state (L-R4-1): classify before any key read. Returns one of
//   { state: 'normal' }                       key file present, no close-out pending: read the key and run a session
//   { state: 'intent-key-intact' }            TKL-5 before step 3: read the key, the finalize session redoes 3-4 (signed)
//   { state: 'finalized', form }              nothing to do (form signed | unsigned-marker; marker written here if due)
//   { state: 'hold', why }                    a named keyless HOLD (written to run/keyless-hold.json), never a raw error
export function closeOutState(runDir, keyPath, { mutate = true } = {}) {
  const runRun = join(runDir, 'run');
  const events = rawEvents(runRun);
  const ks = keyFileState(keyPath);
  const compPath = join(runRun, 'composition.json');
  const compSha = existsSync(compPath) ? sha(readFileSync(compPath)) : null;
  const markerPath = join(runRun, MARKER);
  const marker = existsSync(markerPath) ? JSON.parse(readFileSync(markerPath, 'utf8')) : null;
  const hasKd = events.some((x) => x.o.kind === 'key-destroyed');
  const intent = events.filter((x) => x.o.kind === 'key-destroy-intent').at(-1) ?? null;
  const hold = (why, detail = {}) => {
    if (mutate) { try { writeOnce(join(runRun, KEYLESS_HOLD), Buffer.from(JSON.stringify({ kind: 'keyless-hold', cause: why, ...detail, key_state: ks.state, events: events.length }) + '\n')); } catch { /* an earlier keyless hold stays */ } }
    return { state: 'hold', why, ...detail };
  };
  if (hasKd || marker) {
    const v = verifyCloseOut({ events, compositionSha256: compSha, keyState: ks.state === 'zeroed' ? 'zeroed' : ks.state, marker });
    return v.ok ? { state: 'finalized', form: v.form } : hold('close-out-invalid', { detail: v.why });
  }
  if (intent) {
    if (ks.state === 'intact') return { state: 'intent-key-intact' };
    if (ks.state === 'zeroed' || ks.state === 'absent') {
      if (events.at(-1) !== intent) return hold('intent-not-head', { detail: `last line ${events.at(-1).o.kind}` });
      if (intent.o.composition_sha256 !== compSha) return hold('intent-composition-mismatch');
      if (intent.o.key_dev !== undefined && ks.state === 'zeroed' && (ks.dev !== intent.o.key_dev || ks.ino !== intent.o.key_ino)) return hold('intent-key-file-mismatch');
      if (!mutate) return { state: 'finalize-unsigned-due', observed: ks.state };
      if (ks.state === 'zeroed') { unlinkSync(keyPath); const dfd = openSync(dirname(keyPath), 'r'); try { fsyncSync(dfd); } finally { closeSync(dfd); } }
      const m = { kind: 'key-destroyed-unsigned', intent_seq: intent.o.seq, intent_tag: intent.tag, composition_sha256: intent.o.composition_sha256, observed: ks.state, key_dev: ks.dev ?? intent.o.key_dev ?? null, key_ino: ks.ino ?? intent.o.key_ino ?? null };
      writeOnce(markerPath, Buffer.from(JSON.stringify(m) + '\n'));
      const v = verifyCloseOut({ events, compositionSha256: compSha, keyState: keyFileState(keyPath).state, marker: m });
      return v.ok ? { state: 'finalized', form: v.form, observed: ks.state } : hold('close-out-invalid', { detail: v.why });
    }
    if (ks.state === 'unexpected' && ks.mode === 0o600 && ks.size === KEY_BYTES && ks.nlink === 1) return hold('intent-key-not-zeroed', { detail: 'key file 0600 and not zero after the intent (crash between chmod and overwrite): operator review; chmod 0400 lets a resume redo the signed destroy' });
    return hold('key-file-unexpected', { detail: JSON.stringify(ks) });
  }
  // a 0400 key with another hard link is read normally: the finalize session refuses it with a MACed HOLD (M-C).
  if (ks.state === 'intact' || (ks.state === 'unexpected' && ks.nlink > 1 && ks.mode === 0o400 && ks.size === KEY_BYTES)) return { state: 'normal' };
  if (ks.state === 'absent') {
    const complete = events.some((x) => x.o.kind === 'session-end' && x.o.reason === 'complete');
    const lastFinalize = events.filter((x) => x.o.kind === 'session').at(-1)?.o.cause === 'finalize';
    if (complete && compSha && lastFinalize) return hold('tkl5-unsigned-close-out', { detail: 'key gone, composition present, last session finalize, no intent and no key-destroyed line (pre-intent run): operator review' });
    return hold('key-missing', { detail: `no key file; complete ${complete}, composition ${compSha ? 'present' : 'absent'}, close-out lines none` });
  }
  return hold('key-file-unexpected', { detail: JSON.stringify(ks) });
}
