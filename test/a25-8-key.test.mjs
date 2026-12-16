// A25-8 round 2 O-2 (CoS ruling 20:53): evidenceRunKey through src/entropy fillBuffer (backstop unchanged), the K-b
// key file, and the run CLI's production binding (fake helper, injected grant; the real start stays refused).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync, readFileSync, readdirSync, statSync, chmodSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import * as E from './fixtures/a25-8-sup-env.mjs';
import { evidenceRunKey, writeKeyFile, readKeyFile, destroyKeyFile, keyPath, EXIT_KEY_HELPER } from '../verification/harness/a25-8-key.mjs';
import { splitKey } from '../verification/harness/a25-8-ckpt.mjs';
import * as SUP from '../verification/harness/a25-8-supervisor.mjs';
import { startOrResume } from '../verification/ops/a25-8-run.mjs';

// CoS 04:39: test scratch lives in a per-file mkdtemp under os.tmpdir(), never under the repo root (B8 walk race, r8-npmtest-1)
const SCR = mkdtempSync(join(tmpdir(), 'rng-a25-8-key-'));
process.on('exit', () => { try { rmSync(SCR, { recursive: true, force: true }); } catch { /* best effort */ } });
const BACKSTOP = join(E.ROOT, 'tools/ci/entropy-backstop.mjs');
const fakeEv = (tok) => ({ token: (g) => (g && g.open ? tok : null) });

test('O-2: evidenceRunKey: refused without an open grant, in helper mode, and a second time per grant; 32 fresh bytes', () => {
  assert.throws(() => evidenceRunKey({ open: false }, { env: {}, ev: fakeEv('t1') }), /no open evidence grant/);
  assert.throws(() => evidenceRunKey({ open: true }, { env: { ENTROPY_BACKSTOP_HELPER: 'a25' }, ev: fakeEv('t1') }), (e) => e.code === EXIT_KEY_HELPER);
  const a = evidenceRunKey({ open: true }, { env: {}, ev: fakeEv('t1') });
  assert.equal(a.length, 32); assert.ok(a.some((x) => x !== 0));
  assert.throws(() => evidenceRunKey({ open: true }, { env: {}, ev: fakeEv('t1') }), /single-shot/);
  const b = evidenceRunKey({ open: true }, { env: {}, ev: fakeEv('t2') });
  assert.notDeepEqual(a, b); assert.notEqual(a.buffer, b.buffer);
  assert.throws(() => evidenceRunKey({ open: true }, { env: {} }), /preload is not loaded|no open evidence grant/, 'the real API: refused without the preload, or (under it) for a grant it never opened');
});

test('O-2: under the real backstop preload the draw passes checkCaller; a direct randomBytes from harness code is still refused', () => {
  const d = mkdtempSync(join(SCR, 'p-'));
  const f = join(d, 'probe.mjs');
  writeFileSync(f, `const K = await import(${JSON.stringify(join(E.ROOT, 'verification/harness/a25-8-key.mjs'))});
const k = K.evidenceRunKey({ open: true }, { env: {}, ev: { token: () => 'tok' } });
process.stdout.write('draw ' + k.length + '\\n');
const { randomBytes } = await import('node:crypto');
try { randomBytes(4); process.stdout.write('direct allowed\\n'); } catch { process.stdout.write('direct refused\\n'); }
`);
  const r = spawnSync(process.execPath, ['--import', BACKSTOP, f], { cwd: E.ROOT, encoding: 'utf8', timeout: 900_000 });
  assert.match(r.stdout, /draw 32/, r.stderr); assert.match(r.stdout, /direct refused/); assert.doesNotMatch(r.stdout, /direct allowed/);
  const src = readFileSync(join(E.ROOT, 'verification/harness/a25-8-key.mjs'), 'utf8');
  for (const bad of ['randomBytes(', 'randomFillSync(', 'getRandomValues(', "from 'node:crypto'"]) assert.ok(!src.includes(bad), bad);
});

test('O-2: K-b file is 0400 in a 0700 keys/ dir; read refuses a widened mode; destroy unlinks it', () => {
  const d = mkdtempSync(join(SCR, 'k-')); const key = Buffer.alloc(32, 9);
  const p = writeKeyFile(d, 'run-a', key);
  assert.equal(p, keyPath(d, 'run-a')); assert.equal(statSync(p).mode & 0o777, 0o400); assert.equal(statSync(join(d, 'keys')).mode & 0o777, 0o700);
  assert.deepEqual(readKeyFile(d, 'run-a'), key);
  assert.throws(() => writeKeyFile(d, 'run-a', key), /EEXIST/, 'never overwritten');
  chmodSync(p, 0o600); assert.throws(() => readKeyFile(d, 'run-a'), /0400/); chmodSync(p, 0o400);
  chmodSync(join(d, 'keys'), 0o755); assert.throws(() => readKeyFile(d, 'run-a'), /0700/); chmodSync(join(d, 'keys'), 0o700);
  assert.throws(() => keyPath(d, '../x'));
  assert.equal(destroyKeyFile(d, 'run-a'), true); assert.equal(existsSync(p), false);
});

test('O-2 production binding: start draws once, resume reads the file, complete composes and destroys the key; no key bytes in any output', async () => {
  const d = mkdtempSync(join(SCR, 'b-')); const runDir = join(d, 'rd'); const mirrorDir = join(d, 'mirror');
  const plan = E.a8Plan({ M: 3000, N: 2, S: 2, B: 32 }); const planPath = join(d, 'plan.json'); writeFileSync(planPath, JSON.stringify(plan));
  let draws = 0, grants = 0; let drawn = null; let killAt = 1;
  const deps = {
    withGrant: async (fn) => { grants += 1; return fn({ open: true, n: grants }); },
    drawKey: (g) => { draws += 1; drawn = Buffer.from(evidenceRunKey(g, { env: {}, ev: { token: (x) => `tok-${x.n}` } })); return Buffer.from(drawn); },
    writeKey: writeKeyFile, readKey: readKeyFile, destroyKey: destroyKeyFile,
    grantView: () => E.grantView(), runSession: async (o) => { if (killAt-- > 0) return { status: 'stopped-for-test' }; return SUP.runSession({ ...o, tickMs: 20 }); },
    readFinalState: SUP.readFinalState, supervisorSigterm: SUP.supervisorSigterm, bootId: () => 'boot-1',
    bind: () => ({ binding: E.binding, expect: E.expect(), helperExpect: E.helperExpect(), kTests: E.K, consumersFor: E.consumersFor, seams: E.seams({ spawnPart: E.fakeSpawnPart(plan.run_id) }) }),
  };
  const a = await startOrResume({ cmd: 'start', runDir, mirrorDir, plan: planPath }, deps);
  assert.equal(a.status, 'stopped-for-test'); assert.equal(draws, 1); assert.ok(existsSync(keyPath(runDir, plan.run_id)));
  assert.equal(JSON.parse(readFileSync(join(runDir, 'a25-8-run.json'), 'utf8')).force_not_ready_env, 'unset', 'CoS 16:52: the launch record logs that OPEN_RNG_FORCE_NOT_READY is unset');
  await assert.rejects(() => startOrResume({ cmd: 'start', runDir, mirrorDir, plan: planPath }, deps), /use resume/);
  const b = await startOrResume({ cmd: 'resume', runDir }, deps);
  assert.equal(b.status, 'complete', JSON.stringify(b)); assert.equal(draws, 1, 'resume never draws'); assert.equal(b.key_destroyed, true);
  assert.equal(existsSync(keyPath(runDir, plan.run_id)), false);
  assert.ok(existsSync(join(runDir, 'run', 'composition.json')));
  const kd = readdirSync(join(runDir, 'run')).filter((f) => f.startsWith('EVENTS.s')).flatMap((f) => readFileSync(join(runDir, 'run', f), 'utf8').split('\n').filter(Boolean)).map((l) => JSON.parse(l.split('\t')[0])).filter((o) => o.kind === 'key-destroyed');
  assert.equal(kd.length, 1, 'one MACed key-destroyed line'); assert.equal(kd[0].composition_sha256, b.composition_sha256);
  const again = await SUP.runSession({ plan, runDir, mirrorDir, key: drawn, grant: E.grantView(), binding: E.binding, expect: E.expect(), helperExpect: E.helperExpect(), kTests: E.K, consumersFor: E.consumersFor, tickMs: 20, seams: E.seams({ spawnPart: E.fakeSpawnPart(plan.run_id) }), finalize: async () => { throw new Error('finalize twice'); } });
  assert.equal(again.status, 'refused', 'finalized once; later sessions are refused');
  const k = splitKey(drawn, plan.run_id); const needles = [drawn, k.K_mac, k.K_enc, k.K_nonce].flatMap((x) => [x.toString('hex'), x.toString('base64')]);
  const walk = (dir) => readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(join(dir, e.name)) : [join(dir, e.name)]));
  for (const f of [...walk(runDir), ...walk(mirrorDir)]) { const t = readFileSync(f); for (const n of needles) assert.ok(!t.includes(n) && !t.toString('latin1').includes(n), `T-L K4: key material in ${f}`); }
  await assert.rejects(() => startOrResume({ cmd: 'start', runDir: join(d, 'x'), mirrorDir: join(d, 'x', 'm'), plan: planPath }, deps), /outside --run-dir/);
});

test('K1/K2: a failed finalize (key not destroyed) is a HOLD, never a key-destroyed line', async () => {
  const d = mkdtempSync(join(SCR, 'f-')); const plan = E.a8Plan({ M: 3000, N: 2, S: 2, B: 32 });
  const o = { plan, runDir: join(d, 'rd'), mirrorDir: join(d, 'm'), key: E.KEY, grant: E.grantView(), binding: E.binding, expect: E.expect(), helperExpect: E.helperExpect(), kTests: E.K, consumersFor: E.consumersFor, tickMs: 20, seams: E.seams({ spawnPart: E.fakeSpawnPart(plan.run_id) }) };
  assert.equal((await SUP.runSession(o)).status, 'complete');
  const f = await SUP.runSession({ ...o, finalize: { compose: async () => ({ composition_sha256: 'x' }), keyId: () => ({ dev: 1, ino: 1 }), destroy: () => false } });
  assert.equal(f.status, 'hold');
  const ev = readdirSync(join(o.runDir, 'run')).filter((x) => x.startsWith('EVENTS.s')).flatMap((x) => readFileSync(join(o.runDir, 'run', x), 'utf8').split('\n').filter(Boolean)).map((l) => JSON.parse(l.split('\t')[0]));
  assert.ok(!ev.some((x) => x.kind === 'key-destroyed')); assert.ok(ev.some((x) => x.kind === 'finding' && x.cause === 'finalize-failed'));
});

test('OBS-1: destroy zero-overwrites the key bytes (fsync) before the unlink; nlink > 1 and a symlink are refused', async () => {
  const fs = await import('node:fs');
  const d = mkdtempSync(join(SCR, 'o1-')); const key = Buffer.alloc(32, 0xa5);
  const p = writeKeyFile(d, 'run-o', key);
  const fd = fs.openSync(p, 'r'); // same inode, read after the unlink
  try {
    assert.equal(destroyKeyFile(d, 'run-o'), true); assert.equal(existsSync(p), false);
    const b = Buffer.alloc(32, 1); fs.readSync(fd, b, 0, 32, 0);
    assert.deepEqual(b, Buffer.alloc(32), 'key bytes overwritten with zeros before unlink');
  } finally { fs.closeSync(fd); }
  assert.equal(destroyKeyFile(d, 'run-o'), true, 'absent file: nothing to destroy');
  const q = writeKeyFile(d, 'run-h', key); fs.linkSync(q, join(d, 'other-name'));
  assert.throws(() => destroyKeyFile(d, 'run-h'), /2 hard links/);
  assert.ok(existsSync(q)); assert.deepEqual(fs.readFileSync(join(d, 'other-name')), key, 'refused: nothing touched');
  fs.unlinkSync(join(d, 'other-name')); assert.equal(destroyKeyFile(d, 'run-h'), true);
  fs.writeFileSync(join(d, 'target'), key); fs.symlinkSync(join(d, 'target'), keyPath(d, 'run-s'));
  assert.throws(() => destroyKeyFile(d, 'run-s'), /not a 32-byte regular key file/);
  assert.deepEqual(fs.readFileSync(join(d, 'target')), key);
});

test('OBS-2: derived keys are zeroed when runSession and readFinalState end', async () => {
  const { zeroKeys } = await import('../verification/harness/a25-8-ckpt.mjs');
  const k = splitKey(Buffer.alloc(32, 3), 'z'); zeroKeys(k);
  for (const b of Object.values(k)) assert.deepEqual(b, Buffer.alloc(32));
  const d = mkdtempSync(join(SCR, 'o2-')); const runDir = join(d, 'run');
  const plan = E.a8Plan({ M: 3000, N: 2, S: 2, B: 32 }); let ctx = null;
  const key = Buffer.from(E.KEY);
  const r = await SUP.runSession({ plan, runDir, mirrorDir: join(runDir, 'mirror'), key, grant: E.grantView(), expect: E.expect(), helperExpect: E.helperExpect(), consumersFor: E.consumersFor, kTests: E.K, binding: E.binding, tickMs: 20,
    seams: E.seams({ spawnPart: E.fakeSpawnPart(plan.run_id) }), onCtx: (c) => { ctx = c; } });
  assert.equal(r.status, 'complete');
  assert.ok(ctx && ctx.keys);
  for (const n of ['K_mac', 'K_enc', 'K_nonce']) assert.deepEqual(ctx.keys[n], Buffer.alloc(32), n);
  assert.deepEqual(key, E.KEY, 'K_run itself is the caller\'s (the CLI zeroes it)');
  // readFinalState: works, then a second read still works (fresh derivation each call), and its keys are zeroed in finally.
  const st = await SUP.readFinalState({ plan, runDir, mirrorDir: join(runDir, 'mirror'), key, binding: E.binding, fsync: () => {}, consumersFor: E.consumersFor, kTests: E.K });
  assert.ok(st['S01/0']);
  const src = readFileSync(join(E.ROOT, 'verification/harness/a25-8-supervisor.mjs'), 'utf8');
  assert.match(src, /finally \{ zeroKeys\(keys\); \} \}\)\(\); \/\/ OBS-2/);
  assert.match(src, /catch \(e\) \{ zeroKeys\(keys\); throw e; \}/);
  await assert.rejects(async () => SUP.readFinalState({ plan, runDir: join(d, 'none'), mirrorDir: join(d, 'none', 'm'), key, binding: E.binding, fsync: () => {}, consumersFor: E.consumersFor, kTests: E.K }));
});

// ---------------- M-C (CoS 23:35): finalize on every resume, thrown finalize = HOLD, idempotent composition ----------------
function mcRun(tag) {
  const d = mkdtempSync(join(SCR, `mc-${tag}-`)); const runDir = join(d, 'rd'); const mirrorDir = join(d, 'mirror');
  const plan = E.a8Plan({ M: 3000, N: 2, S: 2, B: 32 }); const planPath = join(d, 'plan.json'); writeFileSync(planPath, JSON.stringify(plan));
  const st = { noFinalize: false, grants: 0 };
  const deps = {
    withGrant: async (fn) => { st.grants += 1; return fn({ open: true, n: st.grants }); },
    drawKey: (g) => Buffer.from(evidenceRunKey(g, { env: {}, ev: { token: (x) => `tok-mc-${tag}-${x.n}` } })),
    writeKey: writeKeyFile, readKey: readKeyFile, destroyKey: destroyKeyFile,
    grantView: () => E.grantView(), runSession: async (o) => SUP.runSession({ ...o, ...(st.noFinalize ? { finalize: undefined } : {}), tickMs: 20 }),
    readFinalState: SUP.readFinalState, supervisorSigterm: SUP.supervisorSigterm, bootId: () => 'boot-1',
    bind: () => ({ binding: E.binding, expect: E.expect(), helperExpect: E.helperExpect(), kTests: E.K, consumersFor: E.consumersFor, seams: E.seams({ spawnPart: E.fakeSpawnPart(plan.run_id) }) }),
  };
  const ev = () => readdirSync(join(runDir, 'run')).filter((f) => f.startsWith('EVENTS.s')).sort().flatMap((f) => readFileSync(join(runDir, 'run', f), 'utf8').split('\n').filter(Boolean)).map((l) => JSON.parse(l.split('\t')[0]));
  return { d, runDir, mirrorDir, plan, planPath, st, deps, ev, kp: keyPath(runDir, plan.run_id), comp: join(runDir, 'run', 'composition.json') };
}
test('M-C: crash after complete (no finalize in that invocation) -> the next resume finalizes once', async () => {
  const r = mcRun('crash'); r.st.noFinalize = true;
  const a = await startOrResume({ cmd: 'start', runDir: r.runDir, mirrorDir: r.mirrorDir, plan: r.planPath }, r.deps);
  assert.equal(a.status, 'complete'); assert.equal(a.finalized, false); assert.ok(existsSync(r.kp)); assert.equal(r.ev().filter((o) => o.kind === 'key-destroyed').length, 0);
  r.st.noFinalize = false;
  const b = await startOrResume({ cmd: 'resume', runDir: r.runDir }, r.deps);
  assert.equal(b.finalized, true, JSON.stringify(b)); assert.equal(existsSync(r.kp), false);
  const kd = r.ev().filter((o) => o.kind === 'key-destroyed'); assert.equal(kd.length, 1); assert.equal(kd[0].composition_sha256, b.composition_sha256);
  assert.ok(!r.ev().some((o) => o.kind === 'sup-exit'));
});
test('M-C: hard-linked key file -> HOLD finalize-failed (not sup-exit), key kept; after the link is removed the resume finalizes', async () => {
  const fs = await import('node:fs');
  const r = mcRun('link'); r.st.noFinalize = true;
  assert.equal((await startOrResume({ cmd: 'start', runDir: r.runDir, mirrorDir: r.mirrorDir, plan: r.planPath }, r.deps)).status, 'complete');
  r.st.noFinalize = false; fs.linkSync(r.kp, join(r.d, 'extra-link'));
  const b = await startOrResume({ cmd: 'resume', runDir: r.runDir }, r.deps);
  assert.equal(b.status, 'hold'); assert.equal(b.why, 'finalize-failed');
  const f = r.ev().filter((o) => o.kind === 'finding' && o.cause === 'finalize-failed'); assert.equal(f.length, 1); assert.match(f[0].why, /2 hard links/);
  assert.ok(!r.ev().some((o) => o.kind === 'sup-exit' || o.kind === 'key-destroyed')); assert.ok(existsSync(r.kp));
  const comp1 = fs.readFileSync(r.comp);
  fs.unlinkSync(join(r.d, 'extra-link'));
  const c = await startOrResume({ cmd: 'resume', runDir: r.runDir }, r.deps);
  assert.equal(c.finalized, true, JSON.stringify(c)); assert.equal(existsSync(r.kp), false);
  assert.deepEqual(fs.readFileSync(r.comp), comp1, 'existing composition reused byte-identically');
  assert.equal(r.ev().filter((o) => o.kind === 'key-destroyed').length, 1);
});
test('M-C: a composition.json that differs from the recomputed one is a HOLD, never overwritten, key kept', async () => {
  const fs = await import('node:fs');
  const r = mcRun('comp'); r.st.noFinalize = true;
  assert.equal((await startOrResume({ cmd: 'start', runDir: r.runDir, mirrorDir: r.mirrorDir, plan: r.planPath }, r.deps)).status, 'complete');
  fs.writeFileSync(r.comp, '{"forged":1}'); r.st.noFinalize = false;
  const b = await startOrResume({ cmd: 'resume', runDir: r.runDir }, r.deps);
  assert.equal(b.status, 'hold'); assert.equal(b.why, 'finalize-failed');
  assert.match(r.ev().find((o) => o.kind === 'finding' && o.cause === 'finalize-failed').why, /differs/);
  assert.equal(fs.readFileSync(r.comp, 'utf8'), '{"forged":1}'); assert.ok(existsSync(r.kp));
  assert.ok(!readdirSync(join(r.runDir, 'run')).some((f) => f.includes('composition.json.tmp')), 'no temp file left');
});

test('CoS 16:52: start refuses any defined OPEN_RNG_FORCE_NOT_READY before any key draw or run record (the launch record always says unset)', async () => {
  const d = mkdtempSync(join(SCR, 'n-')); const runDir = join(d, 'rd'); const mirrorDir = join(d, 'mirror');
  const plan = E.a8Plan({ M: 3000, N: 2, S: 2, B: 32 }); const planPath = join(d, 'plan.json'); writeFileSync(planPath, JSON.stringify(plan));
  let draws = 0;
  const deps = { withGrant: async (fn) => fn({ open: true }), drawKey: () => { draws += 1; throw new Error('must not draw'); } };
  for (const v of ['0', '1', '']) {
    process.env.OPEN_RNG_FORCE_NOT_READY = v;
    try { await assert.rejects(() => startOrResume({ cmd: 'start', runDir, mirrorDir, plan: planPath }, deps), /OPEN_RNG_FORCE_NOT_READY must be unset at start/, v); } finally { delete process.env.OPEN_RNG_FORCE_NOT_READY; }
  }
  assert.equal(draws, 0); assert.equal(existsSync(join(runDir, 'a25-8-run.json')), false);
});
