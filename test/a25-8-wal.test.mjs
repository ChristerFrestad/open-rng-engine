// A25-8 WAL: chain verification, torn tail, head check, replay, commit-then-ingest order, and an in-process
// T-WAL-KILL model (r8 §2, §4, §7, §10). node --test, zero dependencies. NOT RUN until the HoQ T-K slot.
// The process-level T-WAL-KILL (real kill -9 of the supervisor) lives in a25-8-tk.test.mjs; this file models the
// fsync boundary with a fake disk whose un-synced bytes are lost, at any byte, on a simulated crash.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHmac, createHash } from 'node:crypto';
import { mkdtempSync, writeFileSync, readFileSync, rmSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { pathToFileURL } from 'node:url';
import * as WAL from '../verification/harness/a25-8-wal.mjs';

const SRC = readFileSync(new URL('../verification/harness/a25-8-wal.mjs', import.meta.url), 'utf8');
const dir = mkdtempSync(join(tmpdir(), 'a25-8-wal-'));
test.after(() => { rmSync(dir, { recursive: true, force: true }); assert.equal(existsSync(dir), false); });

// A test-only key made from a fixed label; never a run key.
const KEY = createHash('sha256').update('a25-8 wal test key, not a secret').digest();
const mac = (b) => createHmac('sha256', KEY).update(b).digest();
const RUN = Buffer.alloc(16, 7);
const OB = 4, B = 8, N = 8 * 5 + 3; // 6 batches, the last holds 3
// Deterministic test source: outcome i is u32be(i * 2654435761 mod 2^32).
const outcomes = (from, n) => { const b = Buffer.alloc(n * OB); for (let i = 0; i < n; i++) b.writeUInt32BE(Number((BigInt(from + i) * 2654435761n) & 0xffffffffn), i * OB); return b; };

class Disk { // bytes become durable only at sync; crash() keeps durable bytes plus any prefix of the un-synced tail
  constructor() { this.durable = Buffer.alloc(0); this.pending = Buffer.alloc(0); }
  append(b) { this.pending = Buffer.concat([this.pending, b]); }
  sync() { this.durable = Buffer.concat([this.durable, this.pending]); this.pending = Buffer.alloc(0); }
  crash(keep) { const k = Math.min(keep, this.pending.length); return Buffer.concat([this.durable, this.pending.subarray(0, k)]); }
}
const genesis = (W) => W.genesisTag(mac, { run_id: RUN, part: 1, seg: 0, gen_tag: Buffer.alloc(32, 1), plan_digest: Buffer.alloc(32, 2) });
const expect = (W) => ({ run_id: RUN, part: 1, seg: 0, B, outcome_bytes: OB, seg_outcomes: N, genesis: genesis(W) });

// Consumer: a running sha256 over ingested bytes plus an outcome count; the "accumulator".
const consumer = () => { const h = createHash('sha256'); let n = 0; return { ingest: (hdr, b) => { h.update(b); n += hdr.count; }, done: () => ({ sha: h.digest('hex'), n }) }; };
const reference = () => { const c = consumer(); c.ingest({ count: N }, outcomes(0, N)); return c.done(); };

// Run with a crash at hook point `at` of batch `kb`, keeping `keep` un-synced bytes; then verify + replay + continue.
function runWithCrash(W, kb, at, keep) {
  const local = new Disk(), mirror = new Disk(); const c = consumer();
  const st = { run_id: RUN, part: 1, seg: 0, session: 0, batch: 0, next: 0, outcome_bytes: OB, prevTag: genesis(W), expectCount: B };
  let crashed = false;
  const io = { appendLocal: (b) => local.append(b), appendMirror: (b) => mirror.append(b), syncLocal: () => local.sync(), syncMirror: () => mirror.sync(),
    ingest: (h, b) => c.ingest(h, b), hook: (p, h) => { if (h.batch === kb && p === at) { crashed = true; throw new Error('crash'); } } };
  try {
    while (st.next < N) { const n = Math.min(B, N - st.next); st.expectCount = n; W.walCommitThenIngest(io, mac, st, outcomes(st.next, n)); }
  } catch (e) { if (!crashed) throw e; }
  // Simulated crash: process memory (the consumer) is lost; the disk keeps durable bytes plus a torn prefix.
  const buf = local.crash(keep);
  const v = W.verifyChain(mac, buf, expect(W));
  const r = consumer(); const from = W.replay(v.records, 0, r.ingest);
  // Continue with the same deterministic source from `from` (fresh entropy in production; same source here).
  if (from < N) r.ingest({ count: N - from }, outcomes(from, N - from));
  return { res: r.done(), torn: v.torn, from };
}

test('T-WAL-KILL (model): every hook point x batch x torn prefix replays to the uninterrupted reference', () => {
  const ref = reference();
  for (let kb = 0; kb < 6; kb++) for (const at of ['before-append', 'before-fsync', 'before-ingest'])
    for (const keep of [0, 1, 10, WAL.HDR_BYTES, WAL.HDR_BYTES + 5, 1e9]) {
      const { res } = runWithCrash(WAL, kb, at, keep);
      assert.deepEqual(res, ref, `kb=${kb} at=${at} keep=${keep}`);
    }
});
test('torn tail: only the final short record is dropped; a complete record with a bad MAC is 99', () => {
  const local = new Disk(); const st = { run_id: RUN, part: 1, seg: 0, session: 0, batch: 0, next: 0, outcome_bytes: OB, prevTag: genesis(WAL), expectCount: B };
  const io = { appendLocal: (b) => local.append(b), appendMirror: () => {}, syncLocal: () => local.sync(), syncMirror: () => {}, ingest: () => {} };
  for (let i = 0; i < 3; i++) WAL.walCommitThenIngest(io, mac, st, outcomes(st.next, B));
  const good = local.durable;
  assert.equal(WAL.verifyChain(mac, good.subarray(0, good.length - 3), expect(WAL)).torn, true);
  for (const pos of [WAL.HDR_BYTES + 1, good.length - 1, good.length - WAL.TAG_BYTES - 2]) {
    const bad = Buffer.from(good); bad[pos] ^= 1;
    assert.throws(() => WAL.verifyChain(mac, bad, expect(WAL)), (e) => e.code === 99, `pos ${pos}`);
  }
  // splice: a record from another part
  const e2 = { ...expect(WAL), part: 2 }; assert.throws(() => WAL.verifyChain(mac, good, e2), (e) => e.code === 99);
});
test('head check (W4): behind the hb head or the checkpoint coverage is 99', () => {
  const h = { batch: 2, tag: Buffer.alloc(32, 3), journaled: 24 };
  assert.equal(WAL.headCheck(h, { batch: 2, tag: Buffer.alloc(32, 3) }, 24), true);
  assert.throws(() => WAL.headCheck(h, { batch: 3, tag: Buffer.alloc(32, 3) }, 0), (e) => e.code === 99);
  assert.throws(() => WAL.headCheck(h, { batch: 2, tag: Buffer.alloc(32, 4) }, 0), (e) => e.code === 99);
  assert.throws(() => WAL.headCheck(h, { batch: 1, tag: Buffer.alloc(32, 3) }, 25), (e) => e.code === 99);
});
test('fsync failure: no ingest, no retry, the error propagates (M-A8-100, M-A8-101)', () => {
  for (const which of ['syncLocal', 'syncMirror', 'appendLocal', 'appendMirror']) {
    let ingested = 0; const st = { run_id: RUN, part: 1, seg: 0, session: 0, batch: 0, next: 0, outcome_bytes: OB, prevTag: genesis(WAL), expectCount: B };
    const io = { appendLocal: () => {}, appendMirror: () => {}, syncLocal: () => {}, syncMirror: () => {}, ingest: () => { ingested++; } };
    let calls = 0; io[which] = () => { calls++; const e = new Error('EIO'); e.code = 'EIO'; throw e; };
    assert.throws(() => WAL.walCommitThenIngest(io, mac, st, outcomes(0, B)));
    assert.equal(ingested, 0, which); assert.equal(calls, 1, which); assert.equal(st.batch, 0, which);
  }
});
test('T-ORDER: walCommitThenIngest is the only consumer call site and ingest follows both syncs', () => {
  assert.equal((SRC.match(/io\.ingest\(/g) || []).length, 1);
  const i = SRC.indexOf('io.ingest('); assert.ok(SRC.lastIndexOf('io.syncLocal()', i) > 0 && SRC.lastIndexOf('io.syncMirror()', i) > SRC.lastIndexOf('io.syncLocal()', i));
});
test('B is from the plan: a batch whose size differs from expectCount is refused (M-A8-118)', () => {
  const st = { run_id: RUN, part: 1, seg: 0, session: 0, batch: 0, next: 0, outcome_bytes: OB, prevTag: genesis(WAL), expectCount: B };
  const io = { appendLocal: () => {}, appendMirror: () => {}, syncLocal: () => {}, syncMirror: () => {}, ingest: () => {} };
  assert.throws(() => WAL.walCommitThenIngest(io, mac, st, outcomes(0, B - 1)), (e) => e.code === 99);
});

const probes = (M, ref) => [
      () => { for (let kb = 0; kb < 6; kb++) for (const at of ['before-append', 'before-fsync', 'before-ingest']) for (const keep of [0, 10, 1e9]) assert.deepEqual(runWithCrash(M, kb, at, keep).res, ref); },
      () => { const st = { run_id: RUN, part: 1, seg: 0, session: 0, batch: 0, next: 0, outcome_bytes: OB, prevTag: genesis(M), expectCount: B };
        const d = new Disk(); const io = { appendLocal: (b) => d.append(b), appendMirror: () => {}, syncLocal: () => d.sync(), syncMirror: () => {}, ingest: () => {} };
        for (let i = 0; i < 3; i++) M.walCommitThenIngest(io, mac, st, outcomes(st.next, B));
        const bad = Buffer.from(d.durable); bad[bad.length - 1] ^= 1; assert.throws(() => M.verifyChain(mac, bad, expect(M)), (e) => e.code === 99);
        assert.throws(() => M.verifyChain(mac, d.durable, { ...expect(M), part: 2 }), (e) => e.code === 99); },
      () => { assert.throws(() => M.headCheck({ batch: 2, tag: Buffer.alloc(32), journaled: 24 }, { batch: 3, tag: Buffer.alloc(32) }, 0), (e) => e.code === 99); },
      () => { let synced = 0, ingested = 0; const st = { run_id: RUN, part: 1, seg: 0, session: 0, batch: 0, next: 0, outcome_bytes: OB, prevTag: genesis(M), expectCount: B };
        const io = { appendLocal: () => {}, appendMirror: () => {}, syncLocal: () => {}, syncMirror: () => { synced++; }, ingest: () => { assert.equal(synced, 1); ingested++; } };
        M.walCommitThenIngest(io, mac, st, outcomes(0, B)); assert.equal(ingested, 1);
        const st2 = { ...st, batch: 0, next: 0, prevTag: genesis(M) }; assert.throws(() => M.walCommitThenIngest(io, mac, st2, outcomes(0, B - 1)), (e) => e.code === 99); },
      () => { const ib = []; assert.equal(M.replay([], 24, () => ib.push(1)), 24); },
];
test('every mutant probe passes on the unmutated module', () => { const ref = reference(); for (const t of probes(WAL, ref)) t(); });

export const MUTANTS = [
  ['M-A8-87', "  io.syncLocal();\n  io.syncMirror(); // M-A8-88 anchor\n  io.hook?.('before-ingest', h);\n  io.ingest(h, bytes);", "  io.ingest(h, bytes);\n  io.syncLocal();\n  io.syncMirror(); // M-A8-88 anchor\n  io.hook?.('before-ingest', h);"],
  ['M-A8-88', "  io.syncMirror(); // M-A8-88 anchor", ''],
  ['M-A8-89', "    if (r.hdr.first_outcome_idx !== Math.max(at, fromJournaled)) fail('replay-gap'); // M-A8-89\n    ingest(r.hdr, r.bytes); at = end;", "    if (r === records[1]) { at = end; continue; }\n    ingest(r.hdr, r.bytes); at = end;"],
  ['M-A8-90', "    ingest(r.hdr, r.bytes); at = end;", "    ingest(r.hdr, r.bytes); if (r === records[0]) ingest(r.hdr, r.bytes); at = end;"],
  ['M-A8-92', "if (!recordTag(mac, prev, hb, bytes).equals(tag)) fail('mac');", "if (!recordTag(mac, prev, hb, bytes).equals(tag)) { torn = true; break; }"],
  ['M-A8-103', "if (!h.run_id.equals(expect.run_id) || h.part !== expect.part || h.seg !== expect.seg) fail('splice');", ''],
  ['M-A8-104', "  if (head.batch < hbHead.batch) fail('head-behind-hb');", ''],
  ['M-A8-106', "  return Math.max(at, fromJournaled);", "  return Math.max(at, fromJournaled) + 1;"],
  ['M-A8-118', "  if (!Number.isInteger(h.count) || h.count !== state.expectCount) fail('count');", ''],
];
for (const [id, find, repl] of MUTANTS) {
  test(`${id} is killed`, async () => {
    assert.equal(SRC.split(find).length - 1, 1, `${id}: anchor must occur exactly once`);
    const f = join(dir, `${id}.mjs`); writeFileSync(f, SRC.replace(find, repl));
    const M = await import(pathToFileURL(f).href);
    const ref = reference(); let killed = false;
    const tries = probes(M, ref);
    for (const t of tries) { try { t(); } catch { killed = true; } }
    assert.equal(killed, true, `${id} survived`);
  });
}
