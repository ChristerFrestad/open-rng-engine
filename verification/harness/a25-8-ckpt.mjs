// A25-8 checkpoint codec, key file and JOURNAL (design v2 §2/§3, r2 D1 key K-b, r8 §6 two generations + 96 -> gen-1,
// e1 E4). The module holds no key of its own: keys arrive as a parameter; it draws no entropy and reads no clock.
//
// Checkpoint file (one per part per generation):
//   'A25-8CK2' | u32 hlen | header JSON | iv[12] | u32 clen | AES-256-GCM(K_run) ciphertext | gcm tag[16] | HMAC(K_mac)[32]
// The GCM AAD is magic|header, so the plaintext header is bound twice (GCM and HMAC). The iv is derived, never drawn:
// sha256('A25-8 ckpt iv v1'|stream|j|gen|session)[0..12]; (stream, j, gen, session) is written at most once per run,
// because a session writes each generation of a part once and every session has a fresh index.
// Header (plaintext, no state): { v:2, run_id, plan_digest, binding, key_commit, slice:{stream, j}, gen, k, segs_done,
//   payload_len, generator:'os-csprng/stateless', blobs:[{id,len}], events_seq, session }
// Blobs (state, encrypted): 'sha' d_j midstate (108 B), 'counters' JSON, 'acc:<x>:<prop>' each fixed accumulator array.
import { createCipheriv, createDecipheriv, createHash, createHmac, hkdfSync, timingSafeEqual } from 'node:crypto';

export const MAGIC = Buffer.from('A25-8CK2', 'latin1');
export const EXIT_A25_8_CKPT_CORRUPT = 96;
export const EXIT_A25_8_BINDING = 97;
export const GENERATOR = 'os-csprng/stateless';
export class CkptError extends Error { constructor(code, why) { super(`${code} ${why}`); this.code = code; this.why = why; } }
const corrupt = (why) => { throw new CkptError(EXIT_A25_8_CKPT_CORRUPT, why); };
const sha = (b) => createHash('sha256').update(b).digest();
const u32 = (v) => { const b = Buffer.alloc(4); b.writeUInt32BE(v); return b; };

// ---- keys (r2 D1 / Sec K3: K_run is 32 bytes in a K-b file, 0400 in a 0700 keys/ dir outside the run tree, never
// mirrored. K_mac, K_enc, K_nonce = HKDF-SHA256(K_run, salt = run_id, info "A25-8 mac v2" | "A25-8 enc v2" | "A25-8 nonce v2").) ----
export const KEY_BYTES = 32;
export const HKDF_INFO = Object.freeze({ K_mac: 'A25-8 mac v2', K_enc: 'A25-8 enc v2', K_nonce: 'A25-8 nonce v2' });
export function splitKey(key, run_id) {
  if (!Buffer.isBuffer(key) || key.length !== KEY_BYTES) throw new CkptError(EXIT_A25_8_BINDING, 'key-length');
  if (typeof run_id !== 'string' || run_id === '') throw new CkptError(EXIT_A25_8_BINDING, 'key-salt');
  const d = (info) => Buffer.from(hkdfSync('sha256', key, Buffer.from(run_id, 'utf8'), Buffer.from(info, 'utf8'), 32));
  return Object.freeze({ K_mac: d(HKDF_INFO.K_mac), K_enc: d(HKDF_INFO.K_enc), K_nonce: d(HKDF_INFO.K_nonce) });
}
// OBS-2 (CoS 21:55): the derived keys are zeroed when the session or the final read ends (the object stays frozen;
// its Buffers are filled with 0). Any later use then MACs/decrypts with a zero key and fails closed.
export function zeroKeys(keys) { if (keys) for (const k of Object.values(keys)) if (Buffer.isBuffer(k)) k.fill(0); }
// K3: every tag and commit comparison is constant-time (length mismatch is a plain false).
export const tagEq = (a, b) => Buffer.isBuffer(a) && Buffer.isBuffer(b) && a.length === b.length && timingSafeEqual(a, b);
export const keyCommit = (key) => sha(Buffer.concat([Buffer.from('A25-8 key commit v1\0', 'latin1'), key])).toString('hex');
export const macFn = (K_mac) => (bytes) => createHmac('sha256', K_mac).update(bytes).digest();

// B-NONCE: unique per (part, gen, session); keyed by K_nonce so it is not predictable without the key.
export function ckptIv(stream, j, gen, session, K_nonce) {
  return createHmac('sha256', K_nonce).update(`A25-8 ckpt iv v2\0${stream}\0${j}\0${gen}\0${session}`, 'utf8').digest().subarray(0, 12);
}

export function encodeCkpt(header, blobs, keys) {
  const h = { ...header, blobs: blobs.map((b) => ({ id: b.id, len: b.bytes.length })) };
  const hj = Buffer.from(JSON.stringify(h), 'utf8');
  const iv = ckptIv(h.slice.stream, h.slice.j, h.gen, h.session, keys.K_nonce);
  const c = createCipheriv('aes-256-gcm', keys.K_enc, iv);
  c.setAAD(Buffer.concat([MAGIC, hj]));
  const ct = Buffer.concat([c.update(Buffer.concat(blobs.map((b) => b.bytes))), c.final()]);
  const body = Buffer.concat([MAGIC, u32(hj.length), hj, iv, u32(ct.length), ct, c.getAuthTag()]);
  return Buffer.concat([body, macFn(keys.K_mac)(body)]);
}

// Integrity only (exit 96 class): magic, lengths, HMAC, GCM. Returns { header, blobs: Map(id -> Buffer), tag }.
export function decodeCkpt(buf, keys) {
  if (!Buffer.isBuffer(buf) || buf.length < MAGIC.length + 4 + 2 + 12 + 4 + 16 + 32) corrupt('length');
  if (!buf.subarray(0, 8).equals(MAGIC)) corrupt('magic');
  const body = buf.subarray(0, buf.length - 32), tag = buf.subarray(buf.length - 32);
  if (!tagEq(macFn(keys.K_mac)(body), tag)) corrupt('hmac'); // M-A8-17 anchor
  const hlen = body.readUInt32BE(8);
  if (12 + hlen + 12 + 4 + 16 > body.length) corrupt('header-length');
  const hj = body.subarray(12, 12 + hlen);
  let header; try { header = JSON.parse(hj.toString('utf8')); } catch { corrupt('header-json'); }
  let o = 12 + hlen;
  const iv = body.subarray(o, o + 12); o += 12;
  const clen = body.readUInt32BE(o); o += 4;
  if (o + clen + 16 !== body.length) corrupt('cipher-length');
  const ct = body.subarray(o, o + clen), gtag = body.subarray(o + clen);
  let plain;
  try { const d = createDecipheriv('aes-256-gcm', keys.K_enc, iv); d.setAAD(Buffer.concat([MAGIC, hj])); d.setAuthTag(gtag); plain = Buffer.concat([d.update(ct), d.final()]); } catch { corrupt('gcm'); }
  if (!Array.isArray(header.blobs)) corrupt('blobs');
  const blobs = new Map(); let p = 0;
  for (const b of header.blobs) {
    if (!b || typeof b.id !== 'string' || !Number.isSafeInteger(b.len) || b.len < 0 || blobs.has(b.id)) corrupt('blob-entry');
    blobs.set(b.id, Buffer.from(plain.subarray(p, p + b.len))); p += b.len;
  }
  if (p !== plain.length) corrupt('blob-sum');
  return { header, blobs, tag: Buffer.from(tag) };
}

// Binding (exit 97: the whole run halts, no resume, no restart; v2 §3 step 2).
export function checkBinding(header, expect) {
  const bad = [];
  if (header.v !== 2) bad.push('v');
  if (header.run_id !== expect.run_id) bad.push('run_id');
  if (header.plan_digest !== expect.plan_digest) bad.push('plan_digest');
  if (header.key_commit !== expect.key_commit) bad.push('key_commit'); // M-A8-19 anchor
  if (JSON.stringify(header.binding) !== JSON.stringify(expect.binding)) bad.push('binding'); // M-A8-16 anchor
  if (bad.length) throw new CkptError(EXIT_A25_8_BINDING, `binding ${bad.join(',')}`);
  return true;
}
// Slice and state (r8: treated as corrupt, so 96 -> gen-1 + replay; never restart-0). segEnds: pinned segment ends.
export function checkSlice(header, blobs, want) {
  if (!header.slice || header.slice.stream !== want.stream || header.slice.j !== want.j) corrupt('slice'); // M-A8-15
  if (header.generator !== GENERATOR) corrupt('generator');
  if (!Number.isSafeInteger(header.k) || !want.segEnds.includes(header.k)) corrupt('k-not-at-segment-boundary'); // M-A8-7
  if (header.segs_done !== want.segEnds.indexOf(header.k) + 1) corrupt('segs-done');
  const s = blobs.get('sha');
  if (!s || s.length !== 108) corrupt('sha-midstate');
  if (s.readUInt32BE(32) * 2 ** 32 + s.readUInt32BE(36) !== header.k * want.outcome_bytes) corrupt('midstate-length'); // M-A8-1/2
  if (header.payload_len !== (want.payload ? header.k * want.outcome_bytes : 0)) corrupt('payload-len');
  for (const [id, len] of want.accLens) { const b = blobs.get(id); if (!b || b.length !== len) corrupt(`acc ${id}`); } // M-A8-3/4
  if (!blobs.has('counters')) corrupt('counters');
  return true;
}

// ---- JOURNAL: chained MACed lines, one per committed generation: { seq, part_key, gen, k, ckpt_sha256 } ----
const JDOM = Buffer.from('A25-8 journal v1', 'latin1');
const JGEN = Buffer.from('A25-8 journal v1 genesis', 'latin1');
export const journalGenesis = (mac, run_id, plan_digest) => mac(Buffer.concat([JGEN, Buffer.from(`${run_id}\0${plan_digest}`, 'utf8')]));
export function journalLine(mac, prevTag, obj) {
  const json = JSON.stringify(obj);
  const tag = mac(Buffer.concat([JDOM, prevTag, Buffer.from(json, 'utf8')]));
  return { line: Buffer.from(`${json}\t${tag.toString('hex')}\n`, 'utf8'), tag };
}
export function verifyJournal(mac, buf, run_id, plan_digest) {
  let prev = journalGenesis(mac, run_id, plan_digest);
  const out = [];
  const text = Buffer.from(buf).toString('utf8');
  if (text !== '' && !text.endsWith('\n')) corrupt('journal-torn');
  for (const l of text.split('\n').slice(0, -1)) {
    // L-5 (CoS 21:55): the tag is exactly 64 lowercase hex digits, as in EVENTS (no trailing junk, no uppercase).
    const i = l.lastIndexOf('\t');
    if (i < 0) corrupt(`journal-mac at ${out.length}`);
    const json = l.slice(0, i); const want = l.slice(i + 1);
    if (!/^[0-9a-f]{64}$/.test(want)) corrupt(`journal-tag-format at ${out.length}`);
    const tag = mac(Buffer.concat([JDOM, prev, Buffer.from(json, 'utf8')]));
    if (!tagEq(tag, Buffer.from(want, 'hex'))) corrupt(`journal-mac at ${out.length}`);
    const o = JSON.parse(json);
    if (o.seq !== out.length) corrupt('journal-seq');
    out.push(o); prev = tag;
  }
  return { lines: out, prevTag: prev };
}
