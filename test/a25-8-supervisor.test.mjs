// A25-8 build (t1849u): supervisor main path, kill -9 / reboot resume byte-identity (r8 §10 T-WAL-KILL), checkpoint
// 96/97 and gen-1 fallback, cause holds (J1), operator stop (N6), T-FSYNC-ERR, T-RES, T-PM. Fake helper only.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, readFileSync, readdirSync, mkdirSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import * as E from './fixtures/a25-8-sup-env.mjs';
import { runSession, readFinalState, splitSegments, checkSeams, restorePayload, M1_MARGIN_S } from '../verification/harness/a25-8-supervisor.mjs';
import { verifyEvents, eventsGenesis } from '../verification/harness/a25-8-events.mjs';
import { splitKey, macFn } from '../verification/harness/a25-8-ckpt.mjs';

// CoS 04:39: test scratch lives in a per-file mkdtemp under os.tmpdir(), never under the repo root (B8 walk race, r8-npmtest-1)
const SCR = mkdtempSync(join(tmpdir(), 'rng-a25-8-'));
const tmp = () => mkdtempSync(join(SCR, 'r-'));
const DRIVER = join(E.ROOT, 'test/fixtures/a25-8-sup-driver.mjs');
const BACKSTOP = join(E.ROOT, 'tools/ci/entropy-backstop.mjs');
process.on('exit', () => { try { rmSync(SCR, { recursive: true, force: true }); } catch { /* best effort */ } });

function drive(cfg) {
  const f = join(cfg.runDir, '..', `cfg-${Math.random().toString(36).slice(2)}.json`);
  writeFileSync(f, JSON.stringify(cfg));
  const r = spawnSync(process.execPath, ['--import', BACKSTOP, DRIVER, f], { cwd: E.ROOT, encoding: 'utf8', timeout: 900_000 });
  let out = null; try { out = JSON.parse(r.stdout); } catch { /* killed */ }
  return { out, signal: r.signal, status: r.status, stderr: r.stderr };
}
function newRun(extra = {}) {
  const d = tmp(); const runDir = join(d, 'run'); const bootFile = join(d, 'boot');
  writeFileSync(bootFile, 'boot-1');
  return { d, runDir, bootFile, reboot: (b) => writeFileSync(bootFile, b), ...extra };
}
const PLAN = { M: 3000, N: 2, S: 3, B: 32 };
const final = (runDir, plan = E.a8Plan({ ...PLAN, extra: { fault_injection: true } })) => readFinalState({ plan, runDir, mirrorDir: `${runDir}/mirror`, key: E.KEY, binding: E.binding, fsync: () => {}, consumersFor: E.consumersFor, kTests: E.K });
const snap = (st) => JSON.stringify(Object.fromEntries(Object.entries(st).map(([k, v]) => [k, v.accs ? { d: v.d, k: v.k, accs: v.accs.map((a) => Object.entries(a).filter(([, x]) => ArrayBuffer.isView(x)).map(([p, x]) => [p, Buffer.from(x.buffer, x.byteOffset, x.byteLength).toString('hex')])) } : { d: v.d, digest: v.digest, statistics: v.statistics }])));
const events = (runDir) => readdirSync(join(runDir, 'run')).filter((f) => f.startsWith('EVENTS.s')).sort().flatMap((f) => readFileSync(join(runDir, 'run', f), 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l.split('\t')[0])));

let REF = null;
function reference() {
  if (REF) return REF;
  const r = newRun(); const x = drive({ runDir: r.runDir, bootFile: r.bootFile, plan: PLAN });
  assert.equal(x.out?.status, 'complete', x.stderr);
  REF = { r, st: null };
  return REF;
}

test('A25-8 main path: uninterrupted run completes, EVENTS chain verifies, every part done at n_j', async () => {
  const { r } = reference();
  const ev = events(r.runDir);
  assert.equal(ev.filter((o) => o.kind === 'part-done').length, 2);
  assert.equal(ev.at(-1).kind, 'session-end'); assert.equal(ev.at(-1).reason, 'complete');
  const mac = macFn(splitKey(E.KEY, 'a8t').K_mac);
  const buf = readFileSync(join(r.runDir, 'run', 'EVENTS.s1'));
  const v = verifyEvents(mac, buf, { run_id: 'a8t', plan_digest: E.a8Plan({ ...PLAN, extra: { fault_injection: true } }).plan_digest });
  assert.ok(v.length >= 10);
  const st = await final(r.runDir); REF.st = snap(st);
  assert.equal(st['S01/0'].k, E.a8Plan(PLAN).streams[0].parts[0]);
});

test('A25-8 checkSeams: T-PM refuses a missing seam', () => {
  assert.throws(() => checkSeams({ ...E.seams({ spawnPart: () => null }), wallMs: undefined }), /seam/);
});

// r8 §10 T-WAL-KILL: kill -9 at each offset, reboot (boot_id change), resume: final accumulators and payload SHA
// byte-identical to the uninterrupted reference.
for (const [point, n] of [['batch-start', 3], ['before-fill', 2], ['before-fsync', 4], ['after-fsync', 5], ['seg-final', 2], ['after-fsync', 1], ['seg-final', 5]]) {
  test(`A25-8 T-WAL-KILL: kill -9 at ${point}#${n}, reboot, resume is byte-identical to the uninterrupted run`, async () => {
    const ref = reference(); if (!ref.st) ref.st = snap(await final(ref.r.runDir));
    const r = newRun();
    const a = drive({ runDir: r.runDir, bootFile: r.bootFile, plan: PLAN, kill: { point, n } });
    assert.equal(a.signal, 'SIGKILL', `the driver was not killed at ${point}#${n}: ${a.stderr}`);
    r.reboot('boot-2');
    const b = drive({ runDir: r.runDir, bootFile: r.bootFile, plan: PLAN });
    assert.equal(b.out?.status, 'complete', b.stderr + JSON.stringify(b.out));
    assert.equal(snap(await final(r.runDir)), ref.st);
    const ev = events(r.runDir);
    assert.ok(ev.some((o) => o.kind === 'resume' && o.session === 2));
  });
}

test('A25-8 J1: kill -9 without a reboot and without an operator-stop line is FINDING + sticky HOLD', () => {
  const r = newRun();
  const a = drive({ runDir: r.runDir, bootFile: r.bootFile, plan: PLAN, kill: { point: 'after-fsync', n: 3 } });
  assert.equal(a.signal, 'SIGKILL');
  const b = drive({ runDir: r.runDir, bootFile: r.bootFile, plan: PLAN });
  assert.equal(b.out?.status, 'hold', JSON.stringify(b.out) + b.stderr);
  const c = drive({ runDir: r.runDir, bootFile: r.bootFile, plan: PLAN });
  assert.equal(c.out?.status, 'hold'); assert.equal(c.out?.why, 'sticky-hold');
  r.reboot('boot-9');
  const d = drive({ runDir: r.runDir, bootFile: r.bootFile, plan: PLAN });
  assert.equal(d.out?.status, 'hold', 'a later reboot does not clear a sticky HOLD');
});

test('A25-8 checkpoint: a corrupt latest generation falls back to gen-1 + WAL replay (96), result byte-identical', async () => {
  const ref = reference(); if (!ref.st) ref.st = snap(await final(ref.r.runDir));
  const r = newRun();
  const a = drive({ runDir: r.runDir, bootFile: r.bootFile, plan: PLAN, kill: { point: 'seg-final', n: 4 } });
  assert.equal(a.signal, 'SIGKILL');
  for (const dir of ['run', 'mirror']) {
    const cdir = join(r.runDir, dir, 'ckpt'); const files = readdirSync(cdir).filter((f) => f.startsWith('S01.p0.')).sort();
    const last = files.at(-1); const buf = readFileSync(join(cdir, last)); buf[buf.length - 40] ^= 1; writeFileSync(join(cdir, last), buf);
  }
  r.reboot('boot-2');
  const b = drive({ runDir: r.runDir, bootFile: r.bootFile, plan: PLAN });
  assert.equal(b.out?.status, 'complete', b.stderr + JSON.stringify(b.out));
  assert.ok(events(r.runDir).some((o) => o.kind === 'gen-fallback'));
  assert.equal(snap(await final(r.runDir)), ref.st);
});

// SUP93 (CoS 03:01, FLAKE-SUP93.md): the test above only hits this shape when part 0 has journaled WAL batches of its
// next segment at the kill (about 1 in 60 under load). Here the kill is pinned to part 0's own hooks, so the shape is
// deterministic: 16 batches per segment (500 outcomes, B 32), kill after the fsync of seg 2 batch 2.
const P0 = 'S01/0';
const corruptLatest = (r) => { for (const dir of ['run', 'mirror']) {
  const cdir = join(r.runDir, dir, 'ckpt'); const last = readdirSync(cdir).filter((f) => f.startsWith('S01.p0.')).sort().at(-1);
  const buf = readFileSync(join(cdir, last)); buf[buf.length - 40] ^= 1; writeFileSync(join(cdir, last), buf); } };
test('SUP93 a: gen-1 fallback with WAL of the next segment already journaled completes byte-identical (not HOLD mac)', async () => {
  const ref = reference(); if (!ref.st) ref.st = snap(await final(ref.r.runDir));
  const r = newRun();
  const a = drive({ runDir: r.runDir, bootFile: r.bootFile, plan: PLAN, kill: { point: 'after-fsync', part: P0, n: 16 + 16 + 3 } });
  assert.equal(a.signal, 'SIGKILL');
  assert.ok(readFileSync(join(r.runDir, 'run', 'wal', 'S01.p0.s2.e1.wal')).length > 0, 'seg 2 has journaled WAL at the kill');
  corruptLatest(r); r.reboot('boot-2');
  const b = drive({ runDir: r.runDir, bootFile: r.bootFile, plan: PLAN });
  assert.equal(b.out?.status, 'complete', b.stderr + JSON.stringify(b.out));
  const ev = events(r.runDir);
  assert.ok(ev.some((o) => o.kind === 'gen-fallback' && o.part === 0 && o.gen === 2));
  assert.ok(ev.some((o) => o.kind === 'commit' && o.part === 0 && o.seg === 1 && o.gen === 3), 'seg 1 re-committed as gen 3');
  assert.equal(snap(await final(r.runDir)), ref.st);
});
test('SUP93 b: after a fallback re-commit, a later resume (no new corruption) replays every WAL file of the segment', async () => {
  const ref = reference(); if (!ref.st) ref.st = snap(await final(ref.r.runDir));
  const r = newRun();
  const a = drive({ runDir: r.runDir, bootFile: r.bootFile, plan: PLAN, kill: { point: 'after-fsync', part: P0, n: 16 + 16 + 3 } });
  assert.equal(a.signal, 'SIGKILL');
  corruptLatest(r); r.reboot('boot-2');
  const b = drive({ runDir: r.runDir, bootFile: r.bootFile, plan: PLAN, kill: { point: 'after-fsync', part: P0, n: 2 } }); // seg 2 batches 3, 4 in session 2
  assert.equal(b.signal, 'SIGKILL', b.stderr + JSON.stringify(b.out));
  assert.ok(readFileSync(join(r.runDir, 'run', 'wal', 'S01.p0.s2.e2.wal')).length > 0, 'session 2 continued seg 2 in a second WAL file');
  r.reboot('boot-3');
  const c = drive({ runDir: r.runDir, bootFile: r.bootFile, plan: PLAN });
  assert.equal(c.out?.status, 'complete', c.stderr + JSON.stringify(c.out));
  assert.equal(snap(await final(r.runDir)), ref.st);
});
test('SUP93 d: the only generation corrupt (full replay from 0) with WAL of the next segment journaled completes byte-identical', async () => {
  const ref = reference(); if (!ref.st) ref.st = snap(await final(ref.r.runDir));
  const r = newRun();
  const a = drive({ runDir: r.runDir, bootFile: r.bootFile, plan: PLAN, kill: { point: 'after-fsync', part: P0, n: 16 + 3 } }); // seg 1 batch 2
  assert.equal(a.signal, 'SIGKILL');
  assert.deepEqual(readdirSync(join(r.runDir, 'run', 'ckpt')).filter((f) => f.startsWith('S01.p0.')), ['S01.p0.g1.ckpt']);
  assert.ok(readFileSync(join(r.runDir, 'run', 'wal', 'S01.p0.s1.e1.wal')).length > 0);
  corruptLatest(r); r.reboot('boot-2');
  const b = drive({ runDir: r.runDir, bootFile: r.bootFile, plan: PLAN });
  assert.equal(b.out?.status, 'complete', b.stderr + JSON.stringify(b.out));
  assert.ok(events(r.runDir).some((o) => o.kind === 'gen-fallback' && o.part === 0 && o.gen === 1));
  assert.equal(snap(await final(r.runDir)), ref.st);
});
test('SUP93 c: the WAL genesis anchor is the first journaled generation at the segment start, in every WAL file', async () => {
  const r = newRun();
  drive({ runDir: r.runDir, bootFile: r.bootFile, plan: PLAN, kill: { point: 'after-fsync', part: P0, n: 16 + 16 + 3 } });
  corruptLatest(r); r.reboot('boot-2');
  drive({ runDir: r.runDir, bootFile: r.bootFile, plan: PLAN, kill: { point: 'after-fsync', part: P0, n: 2 } });
  const mac = macFn(splitKey(E.KEY, 'a8t').K_mac);
  const jl = readFileSync(join(r.runDir, 'run', 'JOURNAL'), 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l.split('\t')[0])).filter((o) => o.part_key === P0);
  assert.deepEqual(jl.map((o) => [o.gen, o.k]), [[1, 500], [2, 1000], [3, 1000]]);
  const W = await import('../verification/harness/a25-8-wal.mjs');
  const pd = Buffer.from(E.a8Plan({ ...PLAN, extra: { fault_injection: true } }).plan_digest, 'hex');
  const f1 = readFileSync(join(r.runDir, 'run', 'wal', 'S01.p0.s2.e1.wal'));
  const ok = (gt) => { const g = W.genesisTag(mac, { run_id: f1.subarray(4, 20), part: 0, seg: 2, gen_tag: Buffer.from(gt, 'hex'), plan_digest: pd }); return W.verifyChain(mac, f1, { run_id: f1.subarray(4, 20), part: 0, seg: 2, B: 32, outcome_bytes: 1, seg_outcomes: 500, genesis: g }).records.length; };
  assert.equal(ok(jl[1].ckpt_tag), 3, 'seg 2 WAL of session 1 is anchored to gen 2 (the first generation at k 1000)');
  assert.throws(() => ok(jl[2].ckpt_tag), /mac/, 'not to the re-committed gen 3');
});
test('A25-8 checkpoint: both generations unusable is a HOLD, never restart-0', () => {
  const r = newRun();
  const a = drive({ runDir: r.runDir, bootFile: r.bootFile, plan: PLAN, kill: { point: 'seg-final', n: 4 } });
  assert.equal(a.signal, 'SIGKILL');
  for (const dir of ['run', 'mirror']) { const cdir = join(r.runDir, dir, 'ckpt'); for (const f of readdirSync(cdir)) { const buf = readFileSync(join(cdir, f)); buf[buf.length - 40] ^= 1; writeFileSync(join(cdir, f), buf); } }
  r.reboot('boot-2');
  const b = drive({ runDir: r.runDir, bootFile: r.bootFile, plan: PLAN });
  assert.equal(b.out?.status, 'hold', JSON.stringify(b.out) + b.stderr);
  assert.ok(!events(r.runDir).some((o) => o.kind === 'spawn' && o.session === 2 && o.from_c === 0 && o.seg === 0 && o.part === 0));
});

test('A25-8 checkpoint: a binding change (97) is a binding halt', () => {
  const r = newRun();
  const a = drive({ runDir: r.runDir, bootFile: r.bootFile, plan: PLAN, kill: { point: 'seg-final', n: 2 } });
  assert.equal(a.signal, 'SIGKILL');
  r.reboot('boot-2');
  const b = drive({ runDir: r.runDir, bootFile: r.bootFile, plan: PLAN, binding: { ...E.binding, head: 'other' } });
  assert.equal(b.out?.status, 'hold'); assert.match(b.out.why, /97/);
});

test('A25-8 J1 helper side: a helper death without a line (exit 3) is FINDING + HOLD; an integrity fault is HOLD', () => {
  for (const fault of ['exit', 't-digest']) {
    const r = newRun();
    const a = drive({ runDir: r.runDir, bootFile: r.bootFile, plan: PLAN, faults: { 2: fault } });
    assert.equal(a.out?.status, 'hold', `${fault}: ${JSON.stringify(a.out)} ${a.stderr}`);
    assert.ok(events(r.runDir).some((o) => o.kind === 'finding' || o.kind === 'hold'));
  }
});

test('A25-8 J1: an oom-kill counter increase is FINDING + HOLD', () => {
  const r = newRun(); const oomFile = join(r.d, 'oom'); writeFileSync(oomFile, '1');
  const a = drive({ runDir: r.runDir, bootFile: r.bootFile, plan: PLAN, oomFile, faults: { 1: 'exit' } });
  assert.equal(a.out?.status, 'hold');
  assert.ok(events(r.runDir).some((o) => o.kind === 'finding' && /oom/.test(o.cause)));
});

test('A25-8 N6 operator stop of a helper: line, SIGTERM, discard, resume completes byte-identical', async () => {
  const ref = reference(); if (!ref.st) ref.st = snap(await final(ref.r.runDir));
  const r = newRun();
  const file = join(r.runDir, 'run', 'ctl', 'stop-1.json');
  const a = drive({ runDir: r.runDir, bootFile: r.bootFile, plan: PLAN, ctlAt: { point: 'after-fsync', n: 3, file, req: { target_role: 'helper', part: 'S01/0', reason: 'host-maintenance' } } });
  assert.ok(['stopped', 'complete'].includes(a.out?.status), JSON.stringify(a.out) + a.stderr);
  const ev = events(r.runDir);
  assert.ok(ev.some((o) => o.kind === 'operator-stop'), 'operator-stop line written before the signal');
  if (a.out.status === 'stopped') { const b = drive({ runDir: r.runDir, bootFile: r.bootFile, plan: PLAN }); assert.equal(b.out?.status, 'complete', JSON.stringify(b.out) + b.stderr); }
  assert.equal(snap(await final(r.runDir)), ref.st);
});

test('A25-8 N6 operator stop of the supervisor: ack line + exit 143, then resume on the same boot completes', async () => {
  const ref = reference(); if (!ref.st) ref.st = snap(await final(ref.r.runDir));
  const r = newRun();
  const file = join(r.runDir, 'run', 'ctl', 'stop-1.json');
  const a = drive({ runDir: r.runDir, bootFile: r.bootFile, plan: PLAN, ctlAt: { point: 'after-fsync', n: 2, file, req: { target_role: 'supervisor', reason: 'host-maintenance' } } });
  assert.equal(a.status, 143, `${a.status} ${a.signal} ${a.stderr}`);
  assert.ok(events(r.runDir).some((o) => o.kind === 'operator-stop-ack'));
  const b = drive({ runDir: r.runDir, bootFile: r.bootFile, plan: PLAN });
  assert.equal(b.out?.status, 'complete', JSON.stringify(b.out) + b.stderr);
  assert.equal(snap(await final(r.runDir)), ref.st);
});

test('A25-8 N6: a SIGTERM to the supervisor without an operator-stop line dies by the signal and resume HOLDs', () => {
  const r = newRun();
  const a = drive({ runDir: r.runDir, bootFile: r.bootFile, plan: PLAN, kill: { point: 'after-fsync', n: 2, signal: 'SIGTERM' } });
  assert.equal(a.signal, 'SIGTERM');
  const b = drive({ runDir: r.runDir, bootFile: r.bootFile, plan: PLAN });
  assert.equal(b.out?.status, 'hold');
});

test('A25-8 T-FSYNC-ERR: an fsync EIO is a HOLD with no ingest of that batch', async () => {
  const d = tmp(); const plan = E.a8Plan(PLAN); let n = 0;
  const fsync = (fd) => { n += 1; if (n === 40) { const e = new Error('EIO'); e.code = 'EIO'; throw e; } };
  const r = await runSession({ plan, runDir: join(d, 'run'), mirrorDir: join(d, 'run', 'mirror'), key: E.KEY, grant: E.grantView(), expect: E.expect(), helperExpect: E.helperExpect(), consumersFor: E.consumersFor, kTests: E.K, binding: E.binding, tickMs: 20,
    seams: E.seams({ fsync, spawnPart: E.fakeSpawnPart(plan.run_id) }) });
  assert.equal(r.status, 'hold', JSON.stringify(r));
});

test('A25-8 T-RES: a second session while the first holds the lock is refused', async () => {
  const d = tmp(); const plan = E.a8Plan(PLAN);
  const mk = () => runSession({ plan, runDir: join(d, 'run'), mirrorDir: join(d, 'run', 'mirror'), key: E.KEY, grant: E.grantView(), expect: E.expect(), helperExpect: E.helperExpect(), consumersFor: E.consumersFor, kTests: E.K, binding: E.binding, tickMs: 20,
    seams: E.seams({ spawnPart: E.fakeSpawnPart(plan.run_id) }) });
  const [a, b] = await Promise.all([mk(), mk()]);
  const st = [a.status, b.status].sort();
  assert.deepEqual(st, ['complete', 'refused']);
});

test('M-1: a boot_id-change resume HOLDs when the last wall stamp is older than the new btime minus the margin', () => {
  const r = newRun();
  const a = drive({ runDir: r.runDir, bootFile: r.bootFile, plan: PLAN, kill: { point: 'after-fsync', n: 3 } });
  assert.equal(a.signal, 'SIGKILL');
  r.reboot('boot-2');
  const late = Math.floor(Date.now() / 1000) + M1_MARGIN_S + 600; // the new boot is long after the supervisor's last stamp
  const b = drive({ runDir: r.runDir, bootFile: r.bootFile, plan: PLAN, btime: late });
  assert.equal(b.out?.status, 'hold', JSON.stringify(b.out) + b.stderr);
  assert.ok(events(r.runDir).some((o) => o.kind === 'finding' && o.cause === 'death-before-reboot'), 'FINDING names the M-1 cause');
  r.reboot('boot-3');
  assert.equal(drive({ runDir: r.runDir, bootFile: r.bootFile, plan: PLAN }).out?.status, 'hold', 'sticky');
});

test('M-1: a boot_id-change resume inside the margin is admitted (the btime edge)', () => {
  const r = newRun();
  const a = drive({ runDir: r.runDir, bootFile: r.bootFile, plan: PLAN, kill: { point: 'after-fsync', n: 3 } });
  assert.equal(a.signal, 'SIGKILL');
  r.reboot('boot-2');
  const b = drive({ runDir: r.runDir, bootFile: r.bootFile, plan: PLAN, btime: Math.floor(Date.now() / 1000) + M1_MARGIN_S - 60 });
  assert.equal(b.out?.status, 'complete', JSON.stringify(b.out) + b.stderr);
});

test('L-2: a lock whose pid answers kill(pid, 0) with EPERM is alive (refused); a stale lock is taken over once', async () => {
  const d = tmp(); const plan = E.a8Plan(PLAN);
  const mk = () => runSession({ plan, runDir: join(d, 'run'), mirrorDir: join(d, 'run', 'mirror'), key: E.KEY, grant: E.grantView(), expect: E.expect(), helperExpect: E.helperExpect(), consumersFor: E.consumersFor, kTests: E.K, binding: E.binding, tickMs: 20,
    seams: E.seams({ spawnPart: E.fakeSpawnPart(plan.run_id) }) });
  mkdirSync(join(d, 'run', 'run'), { recursive: true });
  writeFileSync(join(d, 'run', 'run', 'LOCK'), JSON.stringify({ pid: 1, boot_id: 'boot-1' })); // pid 1 under another uid: EPERM
  const a = await mk(); assert.equal(a.status, 'refused'); assert.equal(a.why, 'alive');
  writeFileSync(join(d, 'run', 'run', 'LOCK'), JSON.stringify({ pid: 2 ** 22 + 7, boot_id: 'boot-1' })); // no such pid: stale
  const [b, c] = await Promise.all([mk(), mk()]);
  assert.deepEqual([b.status, c.status].sort(), ['complete', 'refused']);
  assert.deepEqual(readdirSync(join(d, 'run', 'run')).filter((f) => f.startsWith('LOCK')), [], 'no lock or take-over file left behind');
});

test('L-4: resume needs the payload prefix (exists, length >= k*outcome_bytes); longer is truncated, never zero-extended', () => {
  const d = tmp(); const f = join(d, 'p.payload');
  assert.equal(restorePayload(f, 0), null, 'nothing checkpointed: a missing file is fine');
  assert.match(restorePayload(f, 8), /payload-short -1 < 8/);
  writeFileSync(f, Buffer.alloc(5, 7)); assert.match(restorePayload(f, 8), /payload-short 5 < 8/);
  assert.equal(readFileSync(f).length, 5, 'a short file is not padded');
  writeFileSync(f, Buffer.alloc(12, 7)); assert.equal(restorePayload(f, 8), null); assert.deepEqual(readFileSync(f), Buffer.alloc(8, 7));
});

test('A25-8 T-PM: the supervisor reads no env, argv, global, clock or /proc directly', () => {
  const src = readFileSync(join(E.ROOT, 'verification/harness/a25-8-supervisor.mjs'), 'utf8').split('\n').filter((l) => !/^\s*\/\//.test(l)).join('\n');
  for (const bad of ['seams-prod', 'process.env', 'process.argv', 'Date.now', 'hrtime', 'performance.now', '/proc/', 'globalThis']) assert.ok(!src.includes(bad), bad);
});

test('A25-8 splitSegments: segments are multiples of L and sum to n_j', () => {
  const s = splitSegments(1000, 10, 3); assert.equal(s.reduce((a, b) => a + b, 0), 1000); assert.ok(s.every((g) => g % 10 === 0));
});

// Kill mutants (r8 §10, M-A8-93/106 class): a resume that skips the WAL replay, or redraws journaled outcomes
// instead of continuing after them, must not pass the T-WAL-KILL check.
const SUP_SRC = readFileSync(join(E.ROOT, 'verification/harness/a25-8-supervisor.mjs'), 'utf8');
const HARNESS_URL = new URL('../verification/harness/', import.meta.url).href;
const MUTANTS = [
  { id: 'M-B-replay-skip', from: 'p.ingest(vals, bytes); p.replayed += 1;', to: 'p.replayed += 1;' },
  { id: 'M-B-redraw', from: "const c = p.inflight && p.inflight.seg === seg ? p.inflight.journaled : 0;", to: 'const c = 0;' },
  { id: 'M-B-no-gen-fallback', from: "emit({ kind: 'gen-fallback'", to: "throw new CkptError(96, 'mutant'); emit({ kind: 'gen-fallback'" },
];
for (const m of MUTANTS) {
  test(`A25-8 kill mutant ${m.id} is killed by the resume checks`, async () => {
    assert.equal(SUP_SRC.split(m.from).length, 2, `${m.id}: mutation site not unique`);
    const ref = reference(); if (!ref.st) ref.st = snap(await final(ref.r.runDir));
    const r = newRun();
    const mp = join(r.d, 'sup-mutant.mjs');
    writeFileSync(mp, SUP_SRC.replace(m.from, m.to).replace(/from '\.\//g, `from '${HARNESS_URL}`));
    const kill = m.id === 'M-B-no-gen-fallback' ? { point: 'seg-final', n: 4 } : { point: 'after-fsync', n: 5 };
    const a = drive({ runDir: r.runDir, bootFile: r.bootFile, plan: PLAN, kill, supPath: mp });
    assert.equal(a.signal, 'SIGKILL', a.stderr);
    if (m.id === 'M-B-no-gen-fallback') for (const dir of ['run', 'mirror']) { const cdir = join(r.runDir, dir, 'ckpt'); const last = readdirSync(cdir).filter((f) => f.startsWith('S01.p0.')).sort().at(-1); const buf = readFileSync(join(cdir, last)); buf[buf.length - 40] ^= 1; writeFileSync(join(cdir, last), buf); }
    r.reboot('boot-2');
    const b = drive({ runDir: r.runDir, bootFile: r.bootFile, plan: PLAN, supPath: mp });
    let survived = b.out?.status === 'complete';
    if (survived) { try { survived = snap(await final(r.runDir)) === ref.st; } catch { survived = false; } }
    assert.equal(survived, false, `${m.id} survived`);
  });
}

test('A25-8 T-PATH: an injection hook under a fault_injection:false plan is refused; a changed plan key changes plan_digest', async () => {
  const d = tmp(); const plan = E.a8Plan(PLAN);
  await assert.rejects(() => runSession({ plan, runDir: join(d, 'run'), mirrorDir: join(d, 'run', 'mirror'), key: E.KEY, grant: E.grantView(), expect: E.expect(), helperExpect: E.helperExpect(), consumersFor: E.consumersFor, kTests: E.K, binding: E.binding,
    seams: E.seams({ spawnPart: E.fakeSpawnPart(plan.run_id), hook: () => {} }) }), /T-PATH/);
  await assert.rejects(() => runSession({ plan: { ...plan, workers: 3 }, runDir: join(d, 'run2'), mirrorDir: join(d, 'run2', 'mirror'), key: E.KEY, grant: E.grantView(), expect: E.expect(), helperExpect: E.helperExpect(), consumersFor: E.consumersFor, kTests: E.K, binding: E.binding,
    seams: E.seams({ spawnPart: E.fakeSpawnPart(plan.run_id) }) }), /plan_digest-mismatch/);
});

test('K3: 32-byte K_run, HKDF-SHA256 (salt run_id, 3 labels) gives distinct keys; other lengths or no salt refused', async () => {
  const { hkdfSync } = await import('node:crypto');
  const { HKDF_INFO, tagEq } = await import('../verification/harness/a25-8-ckpt.mjs');
  const k = splitKey(E.KEY, 'a8t');
  assert.deepEqual(k.K_mac, Buffer.from(hkdfSync('sha256', E.KEY, Buffer.from('a8t'), Buffer.from(HKDF_INFO.K_mac), 32)));
  assert.equal(new Set([k.K_mac, k.K_enc, k.K_nonce].map((b) => b.toString('hex'))).size, 3);
  assert.notDeepEqual(splitKey(E.KEY, 'a8u').K_mac, k.K_mac, 'salt = run_id');
  assert.throws(() => splitKey(Buffer.alloc(64), 'a8t')); assert.throws(() => splitKey(E.KEY, ''));
  assert.equal(tagEq(Buffer.alloc(32), Buffer.alloc(31)), false); assert.equal(tagEq(Buffer.alloc(32, 1), Buffer.alloc(32, 1)), true);
});
