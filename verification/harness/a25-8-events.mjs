// A25-8 EVENTS writer (v2 §10, r8 §2; I4 of A25-8-TK-SPLIT-INTERFACES-draft 1db8038e). Append-only, one MACed JSON line
// per event, chained: tag = mac('A25-8 events v1' | prev_tag | line bytes). Written local then mirror, fdatasync both,
// and only then returned (G-N1: MACed and fdatasync'd before any action that relies on the line). Any I/O error
// throws EventsError: the caller treats it as FINDING + HOLD with no retry (r8 §8).
// Line: <json>\t<tag hex>\n ; json has no tab or newline (JSON.stringify escapes them).
// K3: constant-time tag comparison (no early exit on the first differing byte).
const ctEq = (a, b) => { if (!Buffer.isBuffer(a) || !Buffer.isBuffer(b) || a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i]; return d === 0; };
export const KINDS = Object.freeze(['hb', 'commit', 'finding', 'hold', 'hold-continue', 'hold-for-review', 'sup-exit',
  'operator-stop', 'consumed', 'lapsed', 'clock-gap', 'resume', 'refused', 'hold-for-review-lift',
  // A25-8 build (t1849u), append-only additions: session bookkeeping, the r8 §6 wal-delete line, the e1 E4 torn-tail
  // line, the IMPL-NOTES N6 ack line, the S-2 discard line, replay bracketing, spawn records (e1 E5), part-done and T-K
  // samples (r8 §10).
  'session', 'session-end', 'spawn', 'part-done', 'discard', 'wal-delete', 'wal-torn-tail', 'gen-fallback', 'replay-start',
  'replay-end', 'operator-stop-ack', 'events-tail-dropped', 'tk-sample',
  // round 3 (r2 D1 K1/K2): the signed record that the K-b key file was destroyed after composition and the final verify.
  'key-destroyed', 'key-destroy-intent',
  // R18 F2 (CoS 20:15 CET, DIAG-R17 host VM pause): the supervisor's own tick gap > 30 s, MACed and chained like any line.
  'pause',
  // E-R18-3 (4) (CoS 23:15 CET): a supervisor tick gap with no matching witness heartbeat gap: a stall, not discounted.
  'stall']);
const DOM = Buffer.from('A25-8 events v1', 'latin1');
const DOM_GEN = Buffer.from('A25-8 events v1 genesis', 'latin1');
export class EventsError extends Error { constructor(why) { super(`EVENTS ${why}`); this.why = why; } }
const hex = (b) => Buffer.from(b).toString('hex');

export function eventsGenesis(mac, { run_id, plan_digest }) {
  if (typeof run_id !== 'string' || typeof plan_digest !== 'string') throw new EventsError('genesis-input');
  return mac(Buffer.concat([DOM_GEN, Buffer.from(run_id, 'utf8'), Buffer.from([0]), Buffer.from(plan_digest, 'utf8')]));
}
// io = { appendLocal(buf), appendMirror(buf), syncLocal(), syncMirror() }, as for the WAL; state = { prevTag, seq }.
export function createEvents(io, mac, state, { boot_id, run_id }) {
  return function append(ev) {
    if (!ev || !KINDS.includes(ev.kind)) throw new EventsError(`kind ${ev && ev.kind}`);
    const obj = { seq: state.seq, run_id, boot_id, ...ev };
    const json = JSON.stringify(obj, (k, v) => (typeof v === 'bigint' ? v.toString() : v));
    const tag = mac(Buffer.concat([DOM, state.prevTag, Buffer.from(json, 'utf8')]));
    if (!Buffer.isBuffer(tag) || tag.length !== 32) throw new EventsError('mac-length');
    const line = Buffer.from(`${json}\t${hex(tag)}\n`, 'utf8');
    try { io.appendLocal(line); io.appendMirror(line); io.syncLocal(); io.syncMirror(); } catch (e) { throw new EventsError(`io ${e && e.code || e}`); }
    state.prevTag = tag; state.seq += 1;
    return obj;
  };
}
// Verify a whole EVENTS buffer from genesis. Returns the parsed objects; throws on any MAC, seq or format break.
// start (optional, A25-8 build): { prevTag, seq } continues a chain from an earlier session file (one EVENTS file per
// session, so a torn tail of a dead session is never appended after); seq then counts from start.seq.
export function verifyEvents(mac, buf, { run_id, plan_digest, start = null }) {
  let prev = start ? start.prevTag : eventsGenesis(mac, { run_id, plan_digest });
  const seq0 = start ? start.seq : 0;
  const out = [];
  const text = Buffer.from(buf).toString('utf8');
  if (text !== '' && !text.endsWith('\n')) throw new EventsError('torn-tail');
  for (const l of text.split('\n').slice(0, -1)) {
    const i = l.lastIndexOf('\t');
    if (i < 0) throw new EventsError('format');
    const json = l.slice(0, i);
    const tag = mac(Buffer.concat([DOM, prev, Buffer.from(json, 'utf8')]));
    const want = l.slice(i + 1);
    if (!/^[0-9a-f]{64}$/.test(want) || !ctEq(tag, Buffer.from(want, 'hex'))) throw new EventsError(`mac at seq ${seq0 + out.length}`);
    const o = JSON.parse(json);
    if (o.seq !== seq0 + out.length || o.run_id !== run_id || !KINDS.includes(o.kind)) throw new EventsError(`chain at seq ${seq0 + out.length}`);
    out.push(o); prev = tag;
  }
  if (start) out.headTag = prev;
  return out;
}
