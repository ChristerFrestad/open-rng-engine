// A25-8 fail-closed EVENTS reader for the INJ / startGate path. When the per-run key is present the
// MAC chain is verified from genesis across EVENTS.s<n> files. Every complete line is parsed; a torn
// tail, a missing tab, a bad tag, invalid JSON, or a MAC/seq break throws (never a silent drop).
// After finalize the key is gone: a pre-destroy mac-verify-receipt.json is accepted when its
// events_sha256 matches the files; otherwise the read is disclosed as mac_chain UKJENT.
import { createHash } from 'node:crypto';
import { existsSync, readdirSync, readFileSync, openSync, writeSync, fsyncSync, closeSync, mkdirSync, linkSync, unlinkSync, renameSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { verifyEvents, eventsGenesis, EventsError } from '../harness/a25-8-events.mjs';
import { splitKey, macFn, zeroKeys } from '../harness/a25-8-ckpt.mjs';
import { readLog, layout } from '../harness/a25-8-supervisor.mjs';
import { makeIo } from '../harness/a25-8-io.mjs';

export const RECEIPT_NAME = 'mac-verify-receipt.json';
const sha256 = (b) => createHash('sha256').update(b).digest('hex');

function eventFiles(runDir) {
  const local = join(runDir, 'run');
  if (!existsSync(local)) return [];
  return readdirSync(local).filter((f) => /^EVENTS\.s\d+$/.test(f)).sort((a, b) => Number(a.slice(8)) - Number(b.slice(8)));
}

function hashEventFiles(runDir) {
  const h = createHash('sha256');
  const local = join(runDir, 'run');
  for (const f of eventFiles(runDir)) h.update(readFileSync(join(local, f)));
  return h.digest('hex');
}

function parseKeylessLine(line, file, idx) {
  const i = line.lastIndexOf('\t');
  if (i < 0) throw new EventsError(`malformed ${file} line ${idx}: no tag`);
  const json = line.slice(0, i); const tag = line.slice(i + 1);
  if (!/^[0-9a-f]{64}$/.test(tag)) throw new EventsError(`malformed ${file} line ${idx}: tag`);
  let o; try { o = JSON.parse(json); } catch { throw new EventsError(`unreadable ${file} line ${idx}: JSON`); }
  if (!o || typeof o !== 'object' || Array.isArray(o)) throw new EventsError(`malformed ${file} line ${idx}: not an object`);
  return o;
}

// Keyless parse: every complete line must be well formed. seq must be contiguous from 0 across
// EVENTS.s<n> files. This path does not check mirror byte-identity (that is the close-out view).
function readKeyless(runDir) {
  const events = [];
  const local = join(runDir, 'run');
  for (const f of eventFiles(runDir)) {
    const text = readFileSync(join(local, f), 'utf8');
    if (text !== '' && !text.endsWith('\n')) throw new EventsError(`torn-tail ${f}`);
    const lines = text.split('\n');
    lines.pop();
    lines.forEach((l, idx) => {
      if (l === '') throw new EventsError(`malformed ${f} line ${idx}: empty`);
      const o = parseKeylessLine(l, f, idx);
      if (o.seq !== events.length) throw new EventsError(`seq ${o.seq} at ${f} line ${idx}, expected ${events.length}`);
      events.push(o);
    });
  }
  return events;
}

function readKeyed(runDir, key, plan) {
  if (!plan || typeof plan.run_id !== 'string' || typeof plan.plan_digest !== 'string') throw new EventsError('keyed read needs plan.run_id and plan.plan_digest');
  const keys = splitKey(key, plan.run_id);
  try {
    const mac = macFn(keys.K_mac);
    const events = [];
    let start = null;
    const local = join(runDir, 'run');
    for (const f of eventFiles(runDir)) {
      const buf = readFileSync(join(local, f));
      const st = start ?? { prevTag: eventsGenesis(mac, { run_id: plan.run_id, plan_digest: plan.plan_digest }), seq: 0 };
      const v = verifyEvents(mac, buf, { run_id: plan.run_id, plan_digest: plan.plan_digest, start: st });
      events.push(...v);
      start = { prevTag: v.headTag ?? st.prevTag, seq: st.seq + v.length };
      // verifyEvents without start does not set headTag; recompute from the last line tag.
      const text = buf.toString('utf8');
      const last = text.trimEnd().split('\n').filter(Boolean).at(-1);
      if (last) start.prevTag = Buffer.from(last.slice(last.lastIndexOf('\t') + 1), 'hex');
    }
    return { events, head_tag: start ? Buffer.from(start.prevTag).toString('hex') : null, n_sessions: eventFiles(runDir).length };
  } finally { zeroKeys(keys); }
}

export function readEventsFailClosed(runDir, { key = null, plan = null } = {}) {
  const events_sha256 = hashEventFiles(runDir);
  const n_sessions = eventFiles(runDir).length;
  if (key) {
    const keyed = readKeyed(runDir, key, plan);
    return { events: keyed.events, events_sha256, mac_chain: 'verified', dropped: 0, n_lines: keyed.events.length, n_sessions, head_tag: keyed.head_tag, disclosure: null };
  }
  const events = readKeyless(runDir);
  const recPath = join(runDir, 'run', RECEIPT_NAME);
  if (existsSync(recPath)) {
    let receipt; try { receipt = JSON.parse(readFileSync(recPath, 'utf8')); } catch { throw new EventsError('mac-verify-receipt unreadable'); }
    if (!receipt || receipt.kind !== 'mac-verify-receipt' || receipt.verified !== true) throw new EventsError('mac-verify-receipt invalid');
    if (receipt.events_sha256 !== events_sha256) throw new EventsError('mac-verify-receipt events_sha256 mismatch');
    return { events, events_sha256, mac_chain: 'receipt', dropped: 0, n_lines: events.length, n_sessions, receipt, disclosure: 'MAC chain verified before key destruction; receipt events_sha256 matches the EVENTS files' };
  }
  return { events, events_sha256, mac_chain: 'UKJENT', dropped: 0, n_lines: events.length, n_sessions, disclosure: 'per-run MAC keys destroyed at finalize; chain not re-verifiable (UKJENT). Lines were parsed fail-closed (none dropped).' };
}

function writeReceiptFsync(path, bytes, { replace = false } = {}) {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  if (existsSync(path) && !replace) {
    if (!Buffer.from(readFileSync(path)).equals(bytes)) throw new Error(`${path} differs from the recomputed receipt`);
    return 'existing';
  }
  const tmp = `${path}.tmp.${process.pid}`;
  const fd = openSync(tmp, 'wx', 0o600);
  try { writeSync(fd, bytes); fsyncSync(fd); } finally { closeSync(fd); }
  if (replace) renameSync(tmp, path);
  else { try { linkSync(tmp, path); } finally { try { unlinkSync(tmp); } catch { /* gone */ } } }
  const dfd = openSync(dirname(path), 'r'); try { fsyncSync(dfd); } finally { closeSync(dfd); }
  return 'written';
}

// Called during finalize while the key is still intact, before destroy. Writes local and, when the
// mirror run dir exists, the same bytes there. Fail-closed: a MAC break throws and finalize HOLDs.
export function writeMacVerifyReceipt({ runDir, mirrorDir, key, plan, replace = false }) {
  if (!plan || typeof plan.run_id !== 'string' || typeof plan.plan_digest !== 'string') throw new EventsError('receipt needs plan.run_id and plan.plan_digest');
  const keys = splitKey(key, plan.run_id);
  let n_lines = 0; let head_tag = null; let n_sessions = 0;
  try {
    const mac = macFn(keys.K_mac);
    const io = makeIo(() => {});
    const L = layout(runDir, mirrorDir ?? join(runDir, 'mirror'));
    const log = readLog(mac, L, plan.run_id, plan.plan_digest, io);
    n_lines = log.lines.length;
    n_sessions = Math.max(0, (log.nextSession ?? 1) - 1);
    head_tag = log.head?.prevTag ? Buffer.from(log.head.prevTag).toString('hex') : null;
  } finally { zeroKeys(keys); }
  const receipt = {
    kind: 'mac-verify-receipt',
    verified: true,
    run_id: plan.run_id,
    plan_digest: plan.plan_digest,
    events_sha256: hashEventFiles(runDir),
    n_lines,
    n_sessions,
    head_tag,
  };
  const bytes = Buffer.from(`${JSON.stringify(receipt)}\n`);
  writeReceiptFsync(join(runDir, 'run', RECEIPT_NAME), bytes, { replace });
  if (mirrorDir) {
    mkdirSync(mirrorDir, { recursive: true, mode: 0o700 });
    writeReceiptFsync(join(mirrorDir, RECEIPT_NAME), bytes, { replace });
  }
  return receipt;
}

export { sha256 as eventsSha256Of };
