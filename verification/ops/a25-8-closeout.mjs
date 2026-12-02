// A25-8 close-out (TKL-5, CoS 00:22; M-R5-1 + L-R5-2..5, CoS 01:22 on CONTROL-RESULT-5 5db18b24): keyless state of a
// run's key close-out, the unsigned completion marker, and the verifier that accepts either close-out form.
// KEYLESS: nothing here reads the key or checks a MAC. Order of a finalize (supervisor, with the key):
//   1. compose + final verify + composition.json (once);  2. MACed key-destroy-intent {key_commit, composition_sha256,
//   key_dev, key_ino}, fsynced local + mirror;  3. zero-overwrite + fsync, unlink + dir fsync;  4. MACed key-destroyed
//   {intent_ref: {seq, tag}}. A crash between 2 and 4 is recovered on resume: key intact -> redo 3-4 (MAC-verified by
//   the session); key zeroed or absent -> unsigned marker run/key-destroyed.unsigned.json (outside the MAC chain).
// M-R5-1: the keyless path acts only on lines in the keyless view: the per-session prefix that is BYTE-IDENTICAL in the
// local and the mirror EVENTS (G-N1), well formed, with contiguous seq and this run_id. A close-out line anywhere else
// (local-only, mirror-only, after a defect) is HOLD close-out-unverified. The keyless path never reports "signed": a
// key-destroyed line seen keylessly is "signed-not-reverified". Residual (TKL-5 row): once the key is gone nobody can
// re-verify the MAC chain; whoever can write both copies can still forge a close-out (both forms).
import { existsSync, readdirSync, readFileSync, lstatSync, openSync, writeSync, fsyncSync, closeSync, linkSync, unlinkSync } from 'node:fs';
import { join, dirname, basename } from 'node:path';
import { createHash } from 'node:crypto';
import { KINDS } from '../harness/a25-8-events.mjs';

export const MARKER = 'key-destroyed.unsigned.json';
export const KEYLESS_HOLD = 'keyless-hold.json';
export const PENDING_SIGNOFF = 'closeout-pending-signoff.json';
const KEY_BYTES = 32;
const sha = (b) => createHash('sha256').update(b).digest('hex');
const CLOSE_KINDS = new Set(['key-destroy-intent', 'key-destroyed']);

// EVENTS lines of the local run dir as { o, tag } (complete lines only). Diagnostics only: the keyless decision uses
// keylessView, never this.
export function rawEvents(runRun) {
  const files = existsSync(runRun) ? readdirSync(runRun).filter((f) => /^EVENTS\.s\d+$/.test(f)).sort((a, b) => Number(a.slice(8)) - Number(b.slice(8))) : [];
  const out = [];
  for (const f of files) {
    const t = readFileSync(join(runRun, f), 'utf8'); const lines = t.split('\n'); lines.pop();
    for (const l of lines) { const i = l.lastIndexOf('\t'); if (i < 0) continue; let o; try { o = JSON.parse(l.slice(0, i)); } catch { continue; } out.push({ o, tag: l.slice(i + 1) }); }
  }
  return out;
}
const parseLine = (l) => {
  const i = l.lastIndexOf('\t'); if (i < 0) return null;
  const tag = l.slice(i + 1); if (!/^[0-9a-f]{64}$/.test(tag)) return null;
  let o; try { o = JSON.parse(l.slice(0, i)); } catch { return null; }
  return o && typeof o === 'object' ? { o, tag } : null;
};
// The keyless view (M-R5-1). For each session s (local EVENTS.s<s>), the lines byte-identical in local and mirror up to
// the first difference; a session's view continues only if the previous one ended cleanly at the end of both copies'
// common prefix (as readLog: the next session starts at the common head). Each line must parse, carry a 64-hex tag,
// seq = its index from 0 and this run_id, and a known kind. Returns { events, unverified, diverged }: unverified are the
// parsable lines outside the view (either copy); diverged = two copies differ before the tail (readLog would throw).
export function keylessView(runRun, mirrorDir, run_id) {
  const events = []; const unverified = []; const recorded = []; const tails = []; const unparsable = []; let diverged = false; let stop = false;
  for (let s = 1; existsSync(join(runRun, `EVENTS.s${s}`)); s++) {
    const rd = (p) => { if (!existsSync(p)) return { ls: [], torn: 0, raw: '' }; const t = readFileSync(p, 'utf8'); const ls = t.split('\n'); const last = ls.pop(); return { ls, torn: last ? 1 : 0, raw: t }; };
    const A = rd(join(runRun, `EVENTS.s${s}`)); const B = mirrorDir ? rd(join(mirrorDir, `EVENTS.s${s}`)) : { ls: [], torn: 0 };
    const a = A.ls, b = B.ls;
    let n = 0;
    if (!stop) {
      while (n < a.length && n < b.length && a[n] === b[n]) {
        const x = parseLine(a[n]);
        if (!x || x.o.seq !== events.length || x.o.run_id !== run_id || !KINDS.includes(x.o.kind)) { stop = true; break; }
        events.push({ ...x, raw: a[n], s }); n += 1;
      }
      if (!stop && n < Math.min(a.length, b.length)) { diverged = true; stop = true; }
      if (!stop && Math.abs(a.length - b.length) > 1) { diverged = true; stop = true; }
    }
    const rest = [...a.slice(n).map((l) => ({ l, side: 'local' })), ...b.slice(n).map((l) => ({ l, side: 'mirror' }))].map((r) => ({ ...r, x: parseLine(r.l) }));
    // what readLog counts as dropped for this session (lines in one copy only, plus torn segments)
    // L-R7-1: a COMPLETE line outside the view that does not parse (JSON, 64-hex tag) is kept as unparsable (a crash only
    // leaves a torn segment without its newline, counted in torn); the close-out HOLDs on it when the key is not intact.
    tails.push({ s, inView: !stop, count: rest.length + A.torn + B.torn, lines: rest.filter((r) => r.x).map((r) => ({ ...r.x, s, side: r.side })),
      junk: rest.filter((r) => !r.x).map((r) => ({ s, side: r.side, sha256: sha(Buffer.from(r.l, 'utf8')) })),
      // O-R7-1: the same tail bytes readLog hashes (eventsTail: the copy after its first n lines)
      digests: [['local', A], ['mirror', B]].map(([side, X]) => { const t = Buffer.from(X.raw.split('\n').slice(n).join('\n'), 'utf8'); return t.length ? { s, side, bytes: t.length, sha256: sha(t) } : null; }).filter(Boolean) });
  }
  // L-R6-1 (CONTROL-RESULT-6): a session tail is RECORDED as dropped when a later session in the view emitted
  // events-tail-dropped with count = all tails of the sessions before it (readLog's count is cumulative). Such lines
  // were never acted on and the chain says so; they are not stray. Everything else outside the view is unverified.
  const isRec = new Set(); const substituted = [];
  for (const ev of events) {
    if (ev.o.kind !== 'events-tail-dropped') continue;
    const before = tails.filter((t) => t.s < ev.s); const cum = before.reduce((a, t) => a + t.count, 0);
    // L-R8-1 (CoS 05:52): every tail the record names must be on disk with the same {s, side, bytes, sha256}; a
    // missing, shortened, re-torn or replaced tail (any bytes) is reported on its own, not only by losing "recorded".
    if (Array.isArray(ev.o.tails)) {
      const disk = before.flatMap((t) => t.digests);
      for (const rt of ev.o.tails) {
        const d = disk.find((x) => rt && x.s === rt.s && x.side === rt.side);
        if (!d || d.bytes !== rt.bytes || d.sha256 !== rt.sha256) substituted.push({ seq: ev.o.seq, s: rt?.s, side: rt?.side, recorded: rt?.sha256 ?? null, disk: d?.sha256 ?? null });
      }
    }
    // O-R7-1: when the record carries the tail digests (every session written from b-next on does), they must equal the
    // tails now on disk; a substituted tail is then not recorded, so its lines are unverified (HOLD when keyless).
    const digestsOk = !('tails' in ev.o) || JSON.stringify(ev.o.tails) === JSON.stringify(before.flatMap((t) => t.digests));
    if (cum > 0 && ev.o.count === cum && digestsOk && before.every((t) => t.inView)) for (const t of before) isRec.add(t.s);
  }
  for (const t of tails) { for (const x of t.lines) (isRec.has(t.s) ? recorded : unverified).push(x); if (!isRec.has(t.s)) unparsable.push(...t.junk); }
  return { events, unverified, recorded, unparsable, diverged, substituted };
}
// Key file state, keyless: intact = 0400 regular 32 B, not all zero; zeroed = 32 B all zero (step 3 overwrite done);
// absent; unexpected = anything else (symlink, other size, nlink > 1). The bytes read for the zero test are wiped.
export function keyFileState(p) {
  let st; try { st = lstatSync(p); } catch (e) { if (e.code === 'ENOENT') return { state: 'absent' }; throw e; }
  const base = { dev: st.dev, ino: st.ino, mode: st.mode & 0o777, size: st.size, nlink: st.nlink };
  if (!st.isFile() || st.size !== KEY_BYTES || st.nlink !== 1) return { state: 'unexpected', ...base };
  let zero = false;
  if ((st.mode & 0o400) !== 0) { let b = null; try { b = readFileSync(p); zero = b.every((x) => x === 0); } catch { return { state: 'unexpected', ...base }; } finally { b?.fill(0); } }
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

// Lines that may follow the intent before key-destroyed (or stand after it as the head in the unsigned form): the
// sessions of a finalize redo (L-R5-2) and a dropped torn tail at their start. After key-destroyed: its session-end
// and later refusals (a session that found the run finalized).
const isRedo = (o) => (o.kind === 'session' && o.cause === 'finalize') || o.kind === 'events-tail-dropped';
const intentIsHead = (events) => { const ii = events.map((x) => x.o.kind).lastIndexOf('key-destroy-intent'); return ii >= 0 && events.slice(ii + 1).every((x) => isRedo(x.o)); };
const isAfterKd = (o) => (o.kind === 'session-end' && o.reason === 'finalized') || o.kind === 'refused' || o.kind === 'events-tail-dropped';
// The verifier (L-R5-4 strict). events: the keyless view. Exactly one form is valid:
//  signed-not-reverified: exactly one intent and one key-destroyed; key-destroyed after the intent with only redo lines
//    between, intent_ref = {seq, tag} of the intent, same key_commit and composition (= composition.json); only
//    session-end finalized / refused / tail-dropped after it; no marker; key file absent.
//  unsigned-marker: exactly one intent, no key-destroyed, the intent the head (redo lines after it allowed); the marker's
//    intent_seq / intent_tag / composition_sha256 equal the intent and composition.json; key file absent.
export function verifyCloseOut({ events, compositionSha256, keyState, marker }) {
  const kdI = events.flatMap((x, i) => (x.o.kind === 'key-destroyed' ? [i] : []));
  const inI = events.flatMap((x, i) => (x.o.kind === 'key-destroy-intent' ? [i] : []));
  if (keyState !== 'absent') return { ok: false, why: `key file ${keyState}` };
  if (typeof compositionSha256 !== 'string') return { ok: false, why: 'no composition.json' };
  if (kdI.length > 1 || inI.length > 1) return { ok: false, why: 'more than one close-out line' };
  if (inI.length !== 1) return { ok: false, why: kdI.length ? 'key-destroyed without a key-destroy-intent' : 'no close-out line' };
  const ii = inI[0]; const it = events[ii];
  if (it.o.composition_sha256 !== compositionSha256) return { ok: false, why: 'intent composition differs from composition.json' };
  if (kdI.length === 1) {
    const ki = kdI[0]; const k = events[ki].o;
    if (marker) return { ok: false, why: 'a marker next to a key-destroyed line' };
    if (ki < ii) return { ok: false, why: 'key-destroyed before the intent' };
    if (!events.slice(ii + 1, ki).every((x) => isRedo(x.o))) return { ok: false, why: 'lines other than a finalize redo between intent and key-destroyed' };
    if (!events.slice(ki + 1).every((x) => isAfterKd(x.o))) return { ok: false, why: 'key-destroyed is not the head of the chain' };
    if (!k.intent_ref || k.intent_ref.seq !== it.o.seq || k.intent_ref.tag !== it.tag) return { ok: false, why: 'intent_ref does not match the intent line' };
    if (k.key_commit !== it.o.key_commit || k.composition_sha256 !== compositionSha256) return { ok: false, why: 'intent and key-destroyed differ' };
    return { ok: true, form: 'signed-not-reverified' };
  }
  if (!events.slice(ii + 1).every((x) => isRedo(x.o))) return { ok: false, why: 'intent is not the head of the chain' };
  if (!marker) return { ok: false, why: 'no unsigned marker' };
  if (marker.intent_seq !== it.o.seq || marker.intent_tag !== it.tag || marker.composition_sha256 !== it.o.composition_sha256) return { ok: false, why: 'marker does not match the intent' };
  return { ok: true, form: 'unsigned-marker' };
}

// Pre-read state (L-R4-1), keyless. The caller (run CLI) holds the run lock when mutate is true (L-R5-3). Returns
//   { state: 'normal' }              key file present, no close-out pending: read the key and run a session
//   { state: 'intent-key-intact' }   TKL-5 before step 3: read the key; the finalize session redoes 3-4 (MAC-verified)
//   { state: 'finalized', form, signoff }  nothing to do. form signed-not-reverified | unsigned-marker (marker written
//                                    here when due). signoff 'in-session' when the view holds the finalize session's own
//                                    session-end finalized after key-destroyed; else 'pending-control-signoff' (also
//                                    written to run/closeout-pending-signoff.json): the composition does not count as
//                                    evidence until control signs it off (CoS 01:22, M-R5-1 (c)).
//   { state: 'hold', why }           a named keyless HOLD (run/keyless-hold.json), never a raw error
// obs-1: a keyless HOLD recorded by the CLI for a log that does not verify with the key intact (first write wins).
export function recordKeylessHold(runDir, why, detail, keyState) {
  try { writeOnce(join(runDir, 'run', KEYLESS_HOLD), Buffer.from(JSON.stringify({ kind: 'keyless-hold', cause: why, detail, key_state: keyState }) + '\n')); return true; } catch { return false; }
}
export function closeOutState(runDir, keyPath, { mirrorDir, run_id, mutate = true } = {}) {
  const runRun = join(runDir, 'run');
  const ks = keyFileState(keyPath);
  const hold = (why, detail = {}) => {
    if (mutate) { try { writeOnce(join(runRun, KEYLESS_HOLD), Buffer.from(JSON.stringify({ kind: 'keyless-hold', cause: why, ...detail, key_state: ks.state }) + '\n')); } catch { /* an earlier keyless hold stays */ } }
    return { state: 'hold', why, ...detail };
  };
  if (typeof run_id !== 'string' || typeof mirrorDir !== 'string') return hold('closeout-config', { detail: 'run_id and mirrorDir are required' });
  const view = keylessView(runRun, mirrorDir, run_id);
  const events = view.events;
  const compPath = join(runRun, 'composition.json');
  const compSha = existsSync(compPath) ? sha(readFileSync(compPath)) : null;
  const markerPath = join(runRun, MARKER);
  let marker = null;
  if (existsSync(markerPath)) {
    try { marker = JSON.parse(readFileSync(markerPath, 'utf8')); } catch { return hold('marker-invalid', { detail: 'key-destroyed.unsigned.json is not valid JSON' }); }
    // L-R6-2: an existing marker must be a JSON object (null, an array or a number is not "no marker"), before any change
    if (!marker || typeof marker !== 'object' || Array.isArray(marker)) return hold('marker-invalid', { detail: `key-destroyed.unsigned.json is ${marker === null ? 'null' : Array.isArray(marker) ? 'an array' : typeof marker}, not an object` });
  }
  if (view.diverged) return hold('events-diverged', { detail: 'local and mirror EVENTS differ before the tail' });
  // L-R8-1 (CoS 05:52): a recorded dropped tail that is missing or whose bytes/sha256 differ from the record is a HOLD
  // before any key check (tampering after the fact; the record and the disk no longer agree).
  if (view.substituted.length) return hold('tail-substituted', { detail: view.substituted.map((x) => `events-tail-dropped seq ${x.seq}: s${x.s} ${x.side} recorded ${String(x.recorded).slice(0, 12)} disk ${x.disk === null ? 'missing' : x.disk.slice(0, 12)}`).join('; ') });
  let stray = view.unverified.filter((x) => CLOSE_KINDS.has(x.o.kind));
  // L-R6-1 (b): a crash between the local and the mirror append of key-destroyed (key already unlinked). When the only
  // stray close-out line is one LOCAL-only key-destroyed (the append order is local, then mirror) with the next seq, in
  // the last session, after an in-view intent that is the head (only finalize-redo lines after it), and the key is
  // absent, it is ignored (never acted on, content not trusted): the close-out falls back to the unsigned-marker form
  // (pending control sign-off), exactly what the intent alone gives keylessly.
  // L-R7-1 (CoS 03:07): the stray must also carry this run_id (a 64-hex tag is required by parseLine), intent_ref = the
  // head intent's {seq, tag} and its key_commit, and no later session file may exist in EITHER copy; else HOLD below.
  const lastS = view.events.at(-1)?.s;
  const headIntent = events.filter((x) => x.o.kind === 'key-destroy-intent').at(-1) ?? null;
  const kdStray = stray.length === 1 ? stray[0] : null;
  if (kdStray && ks.state === 'absent' && kdStray.o.kind === 'key-destroyed' && kdStray.side === 'local' && intentIsHead(events) && headIntent
    && kdStray.o.run_id === run_id && kdStray.o.seq === events.length && kdStray.s === lastS
    && kdStray.o.intent_ref && kdStray.o.intent_ref.seq === headIntent.o.seq && kdStray.o.intent_ref.tag === headIntent.tag && kdStray.o.key_commit === headIntent.o.key_commit
    && !existsSync(join(runRun, `EVENTS.s${lastS + 1}`)) && !existsSync(join(mirrorDir, `EVENTS.s${lastS + 1}`))) stray = [];
  if (view.unparsable.length && ks.state !== 'intact') return hold('close-out-unverified', { detail: `${view.unparsable.length} complete line(s) outside the byte-identical local+mirror chain do not parse (JSON / 64-hex tag)` });
  // With the key intact the session (MAC, G-N1) decides; a stray line is then a dropped tail or caught by the MAC.
  // Without it, a close-out line outside the view is never acted on (a crash between the local and the mirror append
  // of a close-out line also lands here: named, operator review).
  if (stray.length && ks.state !== 'intact') return hold('close-out-unverified', { detail: `${stray.length} close-out line(s) outside the byte-identical local+mirror chain (kinds ${[...new Set(stray.map((x) => x.o.kind))].join(',')})` });
  const kd = events.find((x) => x.o.kind === 'key-destroyed') ?? null;
  const intent = events.filter((x) => x.o.kind === 'key-destroy-intent').at(-1) ?? null;
  const finalized = (form) => {
    const ki = events.indexOf(kd);
    const inSession = form === 'signed-not-reverified' && events.slice(ki + 1).some((x) => x.o.kind === 'session-end' && x.o.reason === 'finalized');
    const signoff = inSession ? 'in-session' : 'pending-control-signoff';
    if (!inSession && mutate) writeOnce(join(runRun, PENDING_SIGNOFF), Buffer.from(JSON.stringify({ kind: 'closeout-pending-signoff', form, composition_sha256: compSha, intent_seq: intent?.o.seq ?? null }) + '\n'));
    return { state: 'finalized', form, signoff };
  };
  if (kd || marker) {
    const v = verifyCloseOut({ events, compositionSha256: compSha, keyState: ks.state, marker });
    return v.ok ? finalized(v.form) : hold('close-out-invalid', { detail: v.why });
  }
  if (intent) {
    if (ks.state === 'intact') return { state: 'intent-key-intact' };
    if (ks.state === 'zeroed' || ks.state === 'absent') {
      if (intent.o.key_dev !== undefined && ks.state === 'zeroed' && (ks.dev !== intent.o.key_dev || ks.ino !== intent.o.key_ino)) return hold('intent-key-file-mismatch');
      const m = { kind: 'key-destroyed-unsigned', intent_seq: intent.o.seq, intent_tag: intent.tag, composition_sha256: intent.o.composition_sha256, observed: ks.state, key_dev: ks.dev ?? intent.o.key_dev ?? null, key_ino: ks.ino ?? intent.o.key_ino ?? null };
      // L-R5-5: validate the would-be close-out (key as it will be: absent) BEFORE any unlink or write.
      const pre = verifyCloseOut({ events, compositionSha256: compSha, keyState: 'absent', marker: m });
      if (!pre.ok) return hold(/head/.test(pre.why) ? 'intent-not-head' : /composition/.test(pre.why) ? 'intent-composition-mismatch' : 'close-out-invalid', { detail: pre.why });
      if (!mutate) return { state: 'finalize-unsigned-due', observed: ks.state };
      if (ks.state === 'zeroed') { unlinkSync(keyPath); const dfd = openSync(dirname(keyPath), 'r'); try { fsyncSync(dfd); } finally { closeSync(dfd); } }
      writeOnce(markerPath, Buffer.from(JSON.stringify(m) + '\n'));
      const v = verifyCloseOut({ events, compositionSha256: compSha, keyState: keyFileState(keyPath).state, marker: m });
      return v.ok ? { ...finalized(v.form), observed: ks.state } : hold('close-out-invalid', { detail: v.why });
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
