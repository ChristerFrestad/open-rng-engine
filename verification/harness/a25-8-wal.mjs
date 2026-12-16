// A25-8 write-ahead outcome journal (r8 §2, §4, §7; Sec W1–W4, W9; e1–e3 as frozen; IMPL-NOTES).
// Runs only in the keyed parent's D-frame path. The helper is keyless and never imports this module.
// The MAC is injected as mac(bytes) -> 32-byte Buffer so that this module holds no key and does no I/O itself.
// File I/O goes through the io object that walCommitThenIngest receives (append and fdatasync, local and mirror).
//
// Record (binary, big-endian):
//   hdr  = 'A8W1' | run_id[16] | part u32 | seg u32 | session u32 | batch u32 | first_outcome_idx u64 | count u32 | byte_len u32   (52 bytes)
//   rec  = hdr | bytes[byte_len] | tag[32]
//   tag  = mac('A25-8 wal v1' | prev_tag | hdr | bytes)
//   genesis prev_tag (batch 0 of seg s) = mac('A25-8 wal v1 genesis' | run_id | part | seg | gen_tag | plan_digest)
export const MAGIC = Buffer.from('A8W1', 'latin1');
export const HDR_BYTES = 52;
export const TAG_BYTES = 32;
const DOM = Buffer.from('A25-8 wal v1', 'latin1');
const DOM_GEN = Buffer.from('A25-8 wal v1 genesis', 'latin1');

export class WalError extends Error { constructor(code, why) { super(`${code} ${why}`); this.code = code; this.why = why; } }
// K3: constant-time tag comparison (no early exit on the first differing byte).
const ctEq = (a, b) => { if (!Buffer.isBuffer(a) || !Buffer.isBuffer(b) || a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i]; return d === 0; };
const fail = (why) => { throw new WalError(99, why); }; // 99 wal-trunc: sticky HOLD + FINDING

const u32 = (b, o, v) => { if (!Number.isSafeInteger(v) || v < 0 || v > 0xffffffff) fail('field-range'); b.writeUInt32BE(v, o); };

export function encodeHeader(h) {
  const b = Buffer.alloc(HDR_BYTES);
  MAGIC.copy(b, 0);
  if (!Buffer.isBuffer(h.run_id) || h.run_id.length !== 16) fail('run-id');
  h.run_id.copy(b, 4);
  u32(b, 20, h.part); u32(b, 24, h.seg); u32(b, 28, h.session); u32(b, 32, h.batch);
  if (!Number.isSafeInteger(h.first_outcome_idx) || h.first_outcome_idx < 0) fail('field-range');
  b.writeBigUInt64BE(BigInt(h.first_outcome_idx), 36);
  u32(b, 44, h.count); u32(b, 48, h.byte_len);
  return b;
}
export function decodeHeader(b, o = 0) {
  if (b.length - o < HDR_BYTES) return null;
  if (!b.subarray(o, o + 4).equals(MAGIC)) fail('magic');
  return { run_id: Buffer.from(b.subarray(o + 4, o + 20)), part: b.readUInt32BE(o + 20), seg: b.readUInt32BE(o + 24),
    session: b.readUInt32BE(o + 28), batch: b.readUInt32BE(o + 32), first_outcome_idx: Number(b.readBigUInt64BE(o + 36)),
    count: b.readUInt32BE(o + 44), byte_len: b.readUInt32BE(o + 48) };
}
export function genesisTag(mac, { run_id, part, seg, gen_tag, plan_digest }) {
  const n = Buffer.alloc(8); n.writeUInt32BE(part, 0); n.writeUInt32BE(seg, 4);
  return mac(Buffer.concat([DOM_GEN, run_id, n, gen_tag, plan_digest]));
}
export function recordTag(mac, prevTag, hdrBytes, bytes) { return mac(Buffer.concat([DOM, prevTag, hdrBytes, bytes])); }
export function encodeRecord(mac, prevTag, h, bytes) {
  if (bytes.length !== h.byte_len) fail('byte-len');
  const hb = encodeHeader(h);
  const tag = recordTag(mac, prevTag, hb, bytes);
  if (!Buffer.isBuffer(tag) || tag.length !== TAG_BYTES) fail('mac-length');
  return { rec: Buffer.concat([hb, bytes, tag]), tag };
}

// Verify one segment's WAL file from genesis (r8 §7 steps 1–2). expect = { run_id, part, seg, B, outcome_bytes,
// seg_outcomes (n for this segment), genesis }. Only the final record may be torn (shorter than declared); a complete
// record with a bad MAC anywhere, or any other defect, is 99. Returns { records: [{hdr, bytes, tag}], head, torn }.
// A25-8 build: expect.start_batch / expect.start_idx (default 0) let a continuation file (one WAL file per session,
// e1 E4: a file is never appended after a torn tail) continue the segment's numbering after the earlier files.
export function verifyChain(mac, buf, expect) {
  const b0 = expect.start_batch ?? 0;
  const out = []; let o = 0; let prev = expect.genesis; let next = expect.start_idx ?? 0; let torn = false;
  while (o < buf.length) {
    const rest = buf.length - o;
    if (rest < HDR_BYTES) { torn = true; break; }
    const h = decodeHeader(buf, o);
    const full = HDR_BYTES + h.byte_len + TAG_BYTES;
    if (rest < full) { torn = true; break; } // only the last record can be short: nothing follows it by construction
    const hb = buf.subarray(o, o + HDR_BYTES), bytes = buf.subarray(o + HDR_BYTES, o + HDR_BYTES + h.byte_len);
    const tag = buf.subarray(o + HDR_BYTES + h.byte_len, o + full);
    if (!ctEq(recordTag(mac, prev, hb, bytes), tag)) fail('mac'); // M-A8-92 anchor: never a torn tail
    if (!h.run_id.equals(expect.run_id) || h.part !== expect.part || h.seg !== expect.seg) fail('splice'); // M-A8-103
    if (h.batch !== b0 + out.length) fail('order'); // gap, duplicate or reorder (M-A8-89, M-A8-90)
    if (h.first_outcome_idx !== next) fail('offset');
    const lastCount = expect.seg_outcomes % expect.B || expect.B;
    const isLast = next + h.count === expect.seg_outcomes;
    if (h.count !== (isLast ? lastCount : expect.B)) fail('count'); // count is plan-fixed (M-A8-118)
    if (next + h.count > expect.seg_outcomes) fail('overrun');
    if (h.byte_len !== h.count * expect.outcome_bytes) fail('byte-len');
    out.push({ hdr: h, bytes: Buffer.from(bytes), tag: Buffer.from(tag) });
    prev = Buffer.from(tag); next += h.count; o += full;
  }
  return { records: out, head: { batch: b0 + out.length - 1, tag: prev, journaled: next }, torn };
}

// r8 §7 step 3 (W4): the WAL head must be at or beyond the last MACed hb head and the checkpoint coverage.
export function headCheck(head, hbHead, ckptJournaled) {
  if (head.batch < hbHead.batch) fail('head-behind-hb'); // M-A8-104 anchor
  if (head.batch === hbHead.batch && hbHead.batch >= 0 && !ctEq(head.tag, hbHead.tag)) fail('head-tag-mismatch');
  if (head.journaled < ckptJournaled) fail('head-behind-checkpoint');
  return true;
}

// r8 §2: the only function that releases a batch to consumers. Order: append local, append mirror, fdatasync both,
// and only on success, ingest. Any error is FINDING + HOLD with no retry and no ingest (M-A8-87, 88, 100, 101).
// io = { appendLocal(buf), appendMirror(buf), syncLocal(), syncMirror(), ingest(hdr, bytes), hook? }
export function walCommitThenIngest(io, mac, state, bytes) {
  const h = { run_id: state.run_id, part: state.part, seg: state.seg, session: state.session, batch: state.batch,
    first_outcome_idx: state.next, count: bytes.length / state.outcome_bytes, byte_len: bytes.length };
  if (!Number.isInteger(h.count) || h.count !== state.expectCount) fail('count');
  const { rec, tag } = encodeRecord(mac, state.prevTag, h, bytes);
  io.hook?.('before-append', h);
  io.appendLocal(rec);
  io.appendMirror(rec);
  io.hook?.('before-fsync', h);
  io.syncLocal();
  io.syncMirror(); // M-A8-88 anchor
  io.hook?.('before-ingest', h);
  io.ingest(h, bytes); // T-ORDER: the only consumer call site
  state.prevTag = tag; state.batch += 1; state.next += h.count;
  return tag;
}

// r8 §7 step 4: replay is pure. It ingests every verified record after the checkpoint coverage, in order, and draws
// no entropy and emits nothing. fromJournaled is the checkpoint's "consumed through" count.
export function replay(records, fromJournaled, ingest) {
  let at = 0;
  for (const r of records) {
    const end = r.hdr.first_outcome_idx + r.hdr.count;
    if (end <= fromJournaled) { at = end; continue; }
    if (r.hdr.first_outcome_idx !== fromJournaled && r.hdr.first_outcome_idx < fromJournaled) fail('checkpoint-mid-batch');
    if (r.hdr.first_outcome_idx !== Math.max(at, fromJournaled)) fail('replay-gap'); // M-A8-89
    ingest(r.hdr, r.bytes); at = end;
  }
  return Math.max(at, fromJournaled); // the continuation's from (M-A8-106: from = first_outcome_idx + c of the journaled head)
}
