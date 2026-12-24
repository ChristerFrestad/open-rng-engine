// A25-8 INJ (tki) harness: kill offsets, oracle table, injectedCause (R-FI 3), fail-closed event reader,
// pre-destroy MAC receipt, strict (ord, events_sha256) identity, kRefH/startGate runner, isolated run root.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync, readFileSync, existsSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { createHash } from 'node:crypto';
import * as E from './fixtures/a25-8-sup-env.mjs';
import * as TK from '../verification/harness/a25-8-tk.mjs';
import { HOOK_POINTS, runSession } from '../verification/harness/a25-8-supervisor.mjs';
import { splitKey, macFn } from '../verification/harness/a25-8-ckpt.mjs';
import { CASES } from './hooks/a25-8-inject.mjs';
import { startOrResume } from '../verification/ops/a25-8-run.mjs';
import { evidenceRunKey, writeKeyFile, readKeyFile, destroyKeyFile, keyPath } from '../verification/harness/a25-8-key.mjs';

const SCR = mkdtempSync(join(tmpdir(), 'rng-a25-8-injh-'));
process.on('exit', () => { try { rmSync(SCR, { recursive: true, force: true }); } catch { /* best effort */ } });
const sha = (b) => createHash('sha256').update(b).digest('hex');
const HEX = (c) => c.repeat(64);

test('INJ_KILL_OFFSETS: 8 offsets, every point is in the closed I4 HOOK_POINTS set, stop is excluded', () => {
  assert.equal(TK.INJ_KILL_OFFSETS.length, 8);
  for (const [point, n] of TK.INJ_KILL_OFFSETS) {
    assert.ok(HOOK_POINTS.includes(point), point);
    assert.ok(Number.isInteger(n) && n >= 1, `${point}#${n}`);
  }
  assert.ok(!TK.INJ_KILL_OFFSETS.some(([p]) => p === 'stop'));
  assert.deepEqual([...new Set(TK.INJ_KILL_OFFSETS.map(([p]) => p))].sort(), ['after-fsync', 'batch-start', 'before-fill', 'before-fsync', 'hb', 'seg-final']);
});

test('INJ_REV2_KILL_OFFSETS keeps the frozen 8 and adds the four r8 §10 boundaries; stop stays excluded', async () => {
  const INJ = await import('../verification/harness/a25-8-inj.mjs');
  assert.equal(INJ.INJ_REV2_KILL_OFFSETS.length, 12);
  assert.deepEqual(INJ.INJ_REV2_KILL_OFFSETS.slice(0, 8), [...TK.INJ_KILL_OFFSETS]);
  for (const [point, n] of INJ.INJ_REV2_KILL_OFFSETS) {
    assert.ok(HOOK_POINTS.includes(point), point);
    assert.equal(n, point === 'before-fsync' || point === 'after-fsync' ? n : 1);
    assert.ok(Number.isInteger(n) && n >= 1, `${point}#${n}`);
  }
  assert.ok(!INJ.INJ_REV2_KILL_OFFSETS.some(([p]) => p === 'stop'));
  for (const p of ['mid-consumer', 'mid-checkpoint-write', 'between-ckpt-and-journal', 'between-wal-delete-and-unlink']) {
    assert.ok(HOOK_POINTS.includes(p), p);
    assert.ok(INJ.INJ_REV2_KILL_OFFSETS.some(([q, n]) => q === p && n === 1), p);
  }
  assert.deepEqual(HOOK_POINTS, ['batch-start', 'before-fill', 'before-fsync', 'after-fsync', 'hb', 'seg-final', 'stop', 'mid-consumer', 'mid-checkpoint-write', 'between-ckpt-and-journal', 'between-wal-delete-and-unlink']);
});

test('INJ list: 24 replay + 20 fixtures, every execution has fault_injection true and a non-null non-negative integer ord', async () => {
  const INJ = await import('../verification/harness/a25-8-inj.mjs');
  const list = INJ.injCampaign({ kTests: E.K });
  const replay = list.filter((x) => x.kind === 'replay');
  const fixtures = list.filter((x) => x.kind === 'fixture');
  assert.equal(replay.length, 24);
  assert.equal(fixtures.length, 20);
  assert.equal(list.length, 44);
  for (const [i, x] of list.entries()) {
    assert.equal(x.ord, i);
    assert.ok(Number.isInteger(x.ord) && x.ord >= 0);
    assert.equal(x.fault_injection, true);
    if (x.kind === 'replay') { assert.equal(x.plan.fault_injection, true); assert.match(x.plan.run_id, /^tki-/); }
  }
  assert.deepEqual(fixtures.map((x) => x.case), [...TK.INJ_FIXTURE_CASES]);
});

test('frozen oracle table maps all 20 fixture cases to terminal state, events and exit code; doc matches data', async () => {
  const INJ = await import('../verification/harness/a25-8-inj.mjs');
  const oracle = INJ.INJ_ORACLE;
  assert.deepEqual(Object.keys(oracle), [...TK.INJ_FIXTURE_CASES]);
  assert.deepEqual([...CASES], [...TK.INJ_FIXTURE_CASES]);
  for (const c of TK.INJ_FIXTURE_CASES) {
    const row = oracle[c];
    assert.ok(row.terminal === 'hold' || row.terminal === 'complete', c);
    assert.ok(Array.isArray(row.events) && row.events.length >= 1, c);
    assert.ok(Number.isInteger(row.exit_code) || typeof row.exit_signal === 'string', c);
  }
  assert.equal(oracle['T-RSS'].terminal, 'complete');
  assert.equal(oracle['T-CAP'].terminal, 'hold');
  const doc = readFileSync(join(E.ROOT, 'verification/a25-8-inj-oracle.md'), 'utf8');
  for (const c of TK.INJ_FIXTURE_CASES) assert.ok(doc.includes(`| ${c} |`), c);
  assert.match(doc, /injectedCause/);
});

test('injectedCause (R-FI 3): injected fixture findings are injected; a foreign cause is not; replay findings are never injected', async () => {
  const INJ = await import('../verification/harness/a25-8-inj.mjs');
  const fixture = { kind: 'fixture', case: 'T-CAUSE-SIGABRT' };
  assert.equal(INJ.injectedCause({ kind: 'finding', cause: 'same-boot-death-without-operator-stop', helper_signal: 'SIGABRT' }, fixture), true);
  assert.equal(INJ.injectedCause({ kind: 'finding', cause: 'oom-kill-increase' }, fixture), false);
  assert.equal(INJ.injectedCause({ kind: 'hb' }, fixture), false);
  const replay = { kind: 'replay', kill: { point: 'after-fsync', n: 1 } };
  assert.equal(INJ.injectedCause({ kind: 'finding', cause: 'bare-SIGKILL' }, replay), false);
  assert.equal(INJ.injectedCause({ kind: 'finding', cause: 'injected' }, replay), false);
  const j2 = { kind: 'fixture', case: 'J2-b-parent' };
  assert.equal(INJ.injectedCause({ kind: 'finding', cause: 'integrity: memory gate: heap-gate-tripped' }, j2), true);
  assert.equal(INJ.injectedCause({ kind: 'finding', cause: 'rss-gate' }, j2), false);
});

test('injectedCause: an unrelated foreign same-boot failure is not classified as injected', async () => {
  const INJ = await import('../verification/harness/a25-8-inj.mjs');
  const sigabrt = { kind: 'fixture', case: 'T-CAUSE-SIGABRT' };
  assert.equal(INJ.injectedCause({ kind: 'finding', cause: 'same-boot-unrelated-foreign-crash' }, sigabrt), false);
  assert.equal(INJ.injectedCause({ kind: 'finding', cause: 'same-boot-death-without-operator-stop', helper_signal: 'SIGSEGV' }, sigabrt), false);
  const enospc = { kind: 'fixture', case: 'T-CAUSE-ENOSPC' };
  assert.equal(INJ.injectedCause({ kind: 'finding', cause: 'same-boot-death-without-operator-stop', helper_signal: 'SIGABRT' }, enospc), false);
  const j2d = { kind: 'fixture', case: 'J2-d' };
  assert.equal(INJ.injectedCause({ kind: 'finding', cause: 'same-boot-death-without-operator-stop', helper_signal: null, helper_exit_code: null }, j2d), true);
  assert.equal(INJ.injectedCause({ kind: 'finding', cause: 'same-boot-death-without-operator-stop', helper_signal: 'SIGSEGV' }, j2d), false);
  for (const row of Object.values(INJ.INJ_ORACLE)) {
    assert.equal(String(row.injected_cause).includes('same-boot|') || /\|same-boot/.test(String(row.injected_cause)), false);
  }
});

test('fail-closed event reader: MAC-verifies when the key is present; never silently drops a torn or malformed line', async () => {
  const R = await import('../verification/ops/a25-8-events-read.mjs');
  const d = mkdtempSync(join(SCR, 'rd-'));
  const plan = E.a8Plan({ M: 3000, N: 2, S: 2, B: 32, extra: { fault_injection: true } });
  const runDir = join(d, 'run');
  const r = await runSession({ plan, runDir, mirrorDir: join(runDir, 'mirror'), key: E.KEY, grant: E.grantView(), expect: E.expect(), helperExpect: E.helperExpect(), consumersFor: E.consumersFor, kTests: E.K, binding: E.binding, tickMs: 20, seams: E.seams({ spawnPart: E.fakeSpawnPart(plan.run_id) }) });
  assert.equal(r.status, 'complete');
  const keyed = R.readEventsFailClosed(runDir, { key: E.KEY, plan });
  assert.equal(keyed.mac_chain, 'verified');
  assert.ok(keyed.events.length > 5);
  assert.equal(keyed.dropped, 0);
  assert.match(keyed.events_sha256, /^[0-9a-f]{64}$/);
  const evFile = join(runDir, 'run', 'EVENTS.s1');
  writeFileSync(evFile, `${readFileSync(evFile, 'utf8')}not-json-or-mac\n`);
  assert.throws(() => R.readEventsFailClosed(runDir, { key: E.KEY, plan }), /malformed|format|mac|unreadable/i);
  writeFileSync(evFile, readFileSync(evFile, 'utf8').replace(/not-json-or-mac\n$/, 'torn-without-newline'));
  assert.throws(() => R.readEventsFailClosed(runDir, { key: E.KEY, plan }), /torn|malformed|unreadable/i);
});

test('keyless finalized history stays readable with explicit UKJENT disclosure; a receipt is accepted when present', async () => {
  const R = await import('../verification/ops/a25-8-events-read.mjs');
  const d = mkdtempSync(join(SCR, 'kl-'));
  mkdirSync(join(d, 'run'), { recursive: true });
  const line = `${JSON.stringify({ seq: 0, run_id: 'x', kind: 'session', boot_id: 'b' })}\t${'ab'.repeat(32)}\n`;
  writeFileSync(join(d, 'run', 'EVENTS.s1'), line);
  const k = R.readEventsFailClosed(d, { key: null, plan: { run_id: 'x', plan_digest: '00'.repeat(32) } });
  assert.equal(k.mac_chain, 'UKJENT');
  assert.match(k.disclosure, /key/i);
  assert.equal(k.events.length, 1);
  writeFileSync(join(d, 'run', 'mac-verify-receipt.json'), JSON.stringify({ kind: 'mac-verify-receipt', verified: true, events_sha256: k.events_sha256, n_lines: 1, run_id: 'x' }));
  const rec = R.readEventsFailClosed(d, { key: null, plan: { run_id: 'x', plan_digest: '00'.repeat(32) } });
  assert.equal(rec.mac_chain, 'receipt');
  assert.equal(rec.receipt.verified, true);
});

test('pre-destroy MAC verification receipt is written and fsynced during finalize, before the key is destroyed', async () => {
  const d = mkdtempSync(join(SCR, 'fin-')); const runDir = join(d, 'rd'); const mirrorDir = join(d, 'mirror');
  const plan = E.a8Plan({ M: 3000, N: 2, S: 2, B: 32 }); const planPath = join(d, 'plan.json'); writeFileSync(planPath, JSON.stringify(plan));
  const deps = {
    withGrant: async (fn) => fn({ open: true }),
    drawKey: (g) => Buffer.from(evidenceRunKey(g, { env: {}, ev: { token: () => 'tok-inj-fin' } })),
    writeKey: writeKeyFile, readKey: readKeyFile, destroyKey: destroyKeyFile,
    grantView: () => E.grantView(), runSession: async (o) => runSession({ ...o, tickMs: 20 }),
    readFinalState: (await import('../verification/harness/a25-8-supervisor.mjs')).readFinalState,
    supervisorSigterm: (await import('../verification/harness/a25-8-supervisor.mjs')).supervisorSigterm,
    bootId: () => 'boot-1',
    bind: () => ({ binding: E.binding, expect: E.expect(), helperExpect: E.helperExpect(), kTests: E.K, consumersFor: E.consumersFor, seams: E.seams({ spawnPart: E.fakeSpawnPart(plan.run_id) }) }),
  };
  const a = await startOrResume({ cmd: 'start', runDir, mirrorDir, plan: planPath }, deps);
  assert.equal(a.status, 'complete', JSON.stringify(a));
  assert.equal(a.finalized, true);
  assert.equal(existsSync(keyPath(runDir, plan.run_id)), false);
  const recPath = join(runDir, 'run', 'mac-verify-receipt.json');
  assert.ok(existsSync(recPath), 'receipt written before key destruction');
  const rec = JSON.parse(readFileSync(recPath, 'utf8'));
  assert.equal(rec.kind, 'mac-verify-receipt');
  assert.equal(rec.verified, true);
  assert.equal(rec.run_id, plan.run_id);
  assert.match(rec.events_sha256, /^[0-9a-f]{64}$/);
  assert.ok(rec.n_lines > 0);
  const R = await import('../verification/ops/a25-8-events-read.mjs');
  const after = R.readEventsFailClosed(runDir, { key: null, plan });
  assert.equal(after.mac_chain, 'receipt');
  assert.equal(after.events_sha256, rec.events_sha256);
});

test('Rev 2 / INJ reference-list builder enforces P4: reject bad ord/sha, unique (ord, sha) and unique ord per class, duplicate sha is HOLD', async () => {
  const INJ = await import('../verification/harness/a25-8-inj.mjs');
  const ok = INJ.buildReferenceList({
    count: [{ run_id: 'c0', ord: 0, events_sha256: HEX('a'), events: [] }, { run_id: 'c1', ord: 1, events_sha256: HEX('b'), events: [] }],
    inj: [{ run_id: 'i0', ord: 0, events_sha256: HEX('c'), events: [], injectedCause: () => false }],
  });
  assert.equal(ok.status, 'ok');
  assert.equal(ok.reference_list.length, 3);
  assert.throws(() => INJ.buildReferenceList({ count: [{ run_id: 'c', ord: null, events_sha256: HEX('a'), events: [] }] }), /ord/);
  assert.throws(() => INJ.buildReferenceList({ count: [{ run_id: 'c', ord: -1, events_sha256: HEX('a'), events: [] }] }), /ord/);
  assert.throws(() => INJ.buildReferenceList({ count: [{ run_id: 'c', ord: 1.5, events_sha256: HEX('a'), events: [] }] }), /ord/);
  assert.throws(() => INJ.buildReferenceList({ count: [{ run_id: 'c', ord: 0, events_sha256: 'Y', events: [] }] }), /events_sha256/);
  assert.throws(() => INJ.buildReferenceList({ count: [{ run_id: 'c', ord: 0, events_sha256: 'A'.repeat(64), events: [] }] }), /events_sha256/);
  assert.throws(() => INJ.buildReferenceList({ count: [
    { run_id: 'c0', ord: 0, events_sha256: HEX('a'), events: [] },
    { run_id: 'c1', ord: 0, events_sha256: HEX('b'), events: [] },
  ] }), /ord/);
  const dup = INJ.buildReferenceList({ count: [
    { run_id: 'c0', ord: 0, events_sha256: HEX('a'), events: [] },
    { run_id: 'c1', ord: 1, events_sha256: HEX('a'), events: [] },
  ] });
  assert.equal(dup.status, 'HOLD');
  assert.match(dup.why, /events_sha256|FINDING|duplicate/i);
});

test('kRefH/startGate runner reads COUNT + INJ dirs, discloses keyless COUNT history, records HEAD and revision metadata', async () => {
  const G = await import('../verification/ops/a25-8-startgate.mjs');
  const d = mkdtempSync(join(SCR, 'sg-'));
  const countRoot = join(d, 'count'); const injRoot = join(d, 'inj');
  mkdirSync(join(countRoot, 'ex', '0000', 'run'), { recursive: true });
  mkdirSync(join(injRoot, 'ex', '0000', 'run'), { recursive: true });
  const hb = (t) => ({ kind: 'hb', boot_id: 'b', t_mono_ns: String(t), parts: [{ part: 'S01/0', helper_live: true }], run_id: 'c' });
  const writeEv = (dir, objs) => {
    const body = objs.map((o, i) => `${JSON.stringify({ seq: i, run_id: 'c', ...o })}\t${'cd'.repeat(32)}\n`).join('');
    writeFileSync(join(dir, 'run', 'EVENTS.s1'), body);
    writeFileSync(join(dir, 'run', 'composition.json'), '{}');
    return sha(body);
  };
  const cSha = writeEv(join(countRoot, 'ex', '0000'), [hb(0), { ...hb(3.6e12), seq: 1 }]);
  const iSha = writeEv(join(injRoot, 'ex', '0000'), [{ kind: 'finding', cause: 'oom-kill-increase', seq: 0 }]);
  writeFileSync(join(countRoot, 'reference-list.json'), JSON.stringify({ class: 'count', entries: [{ ord: 0, run_id: 'c', events_sha256: cSha, dir: 'ex/0000' }] }));
  writeFileSync(join(injRoot, 'reference-list.json'), JSON.stringify({ class: 'inj', entries: [{ ord: 0, run_id: 'i', events_sha256: iSha, dir: 'ex/0000', case: 'T-CAUSE-SIGABRT', kind: 'fixture' }] }));
  const r = G.runStartGate({ countRoot, injRoot, headSha: 'a'.repeat(40) });
  assert.equal(r.k_ref, 1, 'foreign INJ finding counts (R-FI 3); COUNT had none');
  assert.ok(r.H_ref > 0);
  assert.equal(r.gate.decision === 'GO' || r.gate.decision === 'HOLD-FOR-REVIEW', true);
  assert.equal(r.disclosure.count_mac_chain, 'UKJENT');
  assert.equal(r.head_sha, 'a'.repeat(40));
  assert.equal(r.prereg_sha256, TK.PREREG_SHA256);
  const cli = spawnSync(process.execPath, ['verification/ops/a25-8-startgate.mjs', '--count-root', countRoot, '--inj-root', injRoot], { encoding: 'utf8', cwd: E.ROOT });
  assert.equal(cli.status, 0, cli.stderr);
  const out = JSON.parse(cli.stdout);
  assert.equal(out.k_ref, 1);
  const injRow = r.reference_list.find((x) => x.inj === true);
  assert.ok(injRow, 'INJ row present');
  assert.equal(injRow.foreign_findings, 1, 'foreign finding is recorded on the INJ reference_list row');
});

test('startGate fails closed when --inj-root is provided but missing', async () => {
  const G = await import('../verification/ops/a25-8-startgate.mjs');
  const d = mkdtempSync(join(SCR, 'miss-'));
  const countRoot = join(d, 'count');
  mkdirSync(join(countRoot, 'ex', '0000', 'run'), { recursive: true });
  const body = `${JSON.stringify({ seq: 0, run_id: 'c', kind: 'hb', boot_id: 'b', t_mono_ns: '0', parts: [{ part: 'S01/0', helper_live: true }] })}\t${'cd'.repeat(32)}\n${JSON.stringify({ seq: 1, run_id: 'c', kind: 'hb', boot_id: 'b', t_mono_ns: String(3.6e12), parts: [{ part: 'S01/0', helper_live: true }] })}\t${'cd'.repeat(32)}\n`;
  writeFileSync(join(countRoot, 'ex', '0000', 'run', 'EVENTS.s1'), body);
  writeFileSync(join(countRoot, 'reference-list.json'), JSON.stringify({ class: 'count', entries: [{ ord: 0, run_id: 'c', events_sha256: sha(body), dir: 'ex/0000' }] }));
  const missing = join(d, 'no-such-inj-root');
  assert.throws(() => G.runStartGate({ countRoot, injRoot: missing }), /inj-root|exist|missing/i);
  const cli = spawnSync(process.execPath, ['verification/ops/a25-8-startgate.mjs', '--count-root', countRoot, '--inj-root', missing], { encoding: 'utf8', cwd: E.ROOT });
  assert.notEqual(cli.status, 0);
  assert.match(cli.stderr, /inj-root|exist|missing/i);
});

test('keyed reader keeps the chain across an empty EVENTS.s1 followed by a non-empty EVENTS.s2', async () => {
  const R = await import('../verification/ops/a25-8-events-read.mjs');
  const { createEvents, eventsGenesis } = await import('../verification/harness/a25-8-events.mjs');
  const d = mkdtempSync(join(SCR, 'emp-'));
  const runDir = join(d, 'run');
  mkdirSync(join(runDir, 'run'), { recursive: true });
  const plan = E.a8Plan({ extra: { fault_injection: true } });
  writeFileSync(join(runDir, 'run', 'EVENTS.s1'), '');
  const mac = macFn(splitKey(E.KEY, plan.run_id).K_mac);
  const chunks = [];
  const io = { appendLocal: (b) => chunks.push(Buffer.from(b)), appendMirror: () => {}, syncLocal: () => {}, syncMirror: () => {} };
  const state = { prevTag: eventsGenesis(mac, { run_id: plan.run_id, plan_digest: plan.plan_digest }), seq: 0 };
  const append = createEvents(io, mac, state, { boot_id: 'boot-1', run_id: plan.run_id });
  append({ kind: 'session', session: 2, boot_id: 'boot-1' });
  writeFileSync(join(runDir, 'run', 'EVENTS.s2'), Buffer.concat(chunks));
  const keyed = R.readEventsFailClosed(runDir, { key: E.KEY, plan });
  assert.equal(keyed.mac_chain, 'verified');
  assert.equal(keyed.events.length, 1);
  assert.equal(keyed.events[0].kind, 'session');
});

test('oracle event check requires every listed kind; finding does not substitute for hold', async () => {
  const D = await import('../verification/ops/a25-8-inj-run.mjs');
  const INJ = await import('../verification/harness/a25-8-inj.mjs');
  const oracle = INJ.INJ_ORACLE['J2-a-helper'];
  assert.equal(D.fixtureOracleMatch([{ kind: 'finding' }, { kind: 'hold' }], oracle), true);
  assert.equal(D.fixtureOracleMatch([{ kind: 'finding' }], oracle), false, 'hold absent must fail');
  assert.equal(D.fixtureOracleMatch([{ kind: 'hold' }], oracle), false, 'finding absent must fail');
});

test('INJ driver refuses a run root that overlaps a COUNT directory; dry-run writes nothing and records HEAD', async () => {
  const D = await import('../verification/ops/a25-8-inj-run.mjs');
  const d = mkdtempSync(join(SCR, 'drv-'));
  const count = join(d, 'count'); mkdirSync(count);
  assert.throws(() => D.assertIsolatedRoots({ runDir: count, mirrorDir: join(d, 'm'), countRunDir: count }), /COUNT|isolat/i);
  assert.throws(() => D.assertIsolatedRoots({ runDir: join(count, 'ex'), mirrorDir: join(d, 'm'), countRunDir: count }), /COUNT|isolat/i);
  D.assertIsolatedRoots({ runDir: join(d, 'inj'), mirrorDir: join(d, 'inj-m'), countRunDir: count });
  const dry = D.dryRun({ runDir: join(d, 'inj'), mirrorDir: join(d, 'inj-m'), countRunDir: count, kTests: E.K });
  assert.equal(dry.dry_run, true);
  assert.equal(dry.replay, 24);
  assert.equal(dry.fixtures, 20);
  assert.equal(dry.writes, 'nothing');
  assert.equal(existsSync(join(d, 'inj')), false);
  assert.match(dry.head_sha, /^[0-9a-f]{40}$/);
  assert.equal(dry.prereg_sha256, TK.PREREG_SHA256);
});

test('INJ smoke: isolated replay kill+resume is byte-identical to the uninterrupted reference; one HOLD fixture matches the oracle', async () => {
  const D = await import('../verification/ops/a25-8-inj-run.mjs');
  const d = mkdtempSync(join(SCR, 'smk-'));
  const runDir = join(d, 'inj'); const mirrorDir = join(d, 'inj-mirror'); const countRunDir = join(d, 'count');
  mkdirSync(countRunDir);
  const r = await D.runSmoke({ runDir, mirrorDir, countRunDir, kTests: E.K });
  assert.equal(r.fault_injection, true);
  assert.ok(r.replay.byte_identical, JSON.stringify(r.replay));
  assert.equal(r.replay.kill.point, 'after-fsync');
  assert.equal(r.fixture.case, 'J2-a-helper');
  assert.equal(r.fixture.terminal, 'hold');
  assert.equal(r.fixture.oracle_match, true);
  assert.ok(existsSync(join(runDir, 'inj-record.json')));
  const rec = JSON.parse(readFileSync(join(runDir, 'inj-record.json'), 'utf8'));
  assert.equal(rec.fault_injection, true);
  assert.match(rec.head_sha, /^[0-9a-f]{40}$/);
  assert.ok(!runDir.startsWith(countRunDir));
  assert.equal(readdirSync(countRunDir).length, 0, 'COUNT dir untouched');
});

test('frozen T-K plan_digest 62cac455 is unchanged; INJ_KILL_OFFSETS is not hashed into it', async () => {
  const L = await import('../verification/ops/a25-8-tk-launch.mjs');
  const m = L.materialize(E.K);
  assert.ok(m.plan_digest.startsWith('62cac455'));
  assert.equal(m.plan_digest, '62cac45577835a06f27cb1bc72344f61557cc4ae9ffa5022efa7b534367b5758');
  const tk = TK.buildTkPlan({ kTests: E.K });
  assert.equal(tk.plan_digest, m.plan_digest);
});

test('Rev 2 hook points fire at their supervisor boundaries and kill+resume is byte-identical', async () => {
  const D = await import('../verification/ops/a25-8-inj-run.mjs');
  const d = mkdtempSync(join(SCR, 'hk-'));
  const runDir = join(d, 'inj'); const mirrorDir = join(d, 'inj-mirror');
  mkdirSync(runDir); mkdirSync(mirrorDir);
  const r = await D.runCampaign({ runDir, mirrorDir, kTests: E.K, subset: 'tiny', randomKills: 1, fresh: true });
  assert.equal(r.pass, true, JSON.stringify(r));
  assert.equal(r.replays.length, 4);
  assert.ok(r.replays.filter((x) => x.classification === 'byte_identical_resume').every((x) => x.byte_identical && x.consumed_discards === 0 && x.mac_chain === 'verified'));
  assert.ok(r.replays.filter((x) => x.kill.point === 'mid-checkpoint-write' || x.kill.point === 'between-ckpt-and-journal').every((x) => x.classification === 'b6_fail_closed_hold' && x.hold === true && x.consumed_discards === 0 && x.mac_chain === 'verified'));
  assert.equal(r.subset, 'tiny');
  assert.equal(r.random.length, 1);
  assert.equal(r.random[0].consumed_discards, 0);
  assert.equal(r.fixtures[0].case, 'J2-a-helper');
  assert.equal(r.fixtures[0].oracle_match, true);
  assert.ok(existsSync(join(runDir, 'inj-run-report.json')));
  const report = JSON.parse(readFileSync(join(runDir, 'inj-run-report.json'), 'utf8'));
  assert.equal(report.subset, 'tiny');
  assert.ok(report.b6_fail_closed_hold.points.includes('mid-checkpoint-write'));
  assert.ok(existsSync(join(mirrorDir, 'ref')));
  assert.ok(readdirSync(join(mirrorDir, 'ref')).length > 0, 'isolated mirror root received reference files');
  assert.equal(existsSync(join(runDir, 'ref', 'mirror')), false, 'mirror files are not written under runDir/.../mirror');
});

test('INJ --mode run refuses a non-empty run root without --resume or --fresh; random schedule is seeded', async () => {
  const D = await import('../verification/ops/a25-8-inj-run.mjs');
  const d = mkdtempSync(join(SCR, 'cl-'));
  const runDir = join(d, 'inj'); mkdirSync(runDir); writeFileSync(join(runDir, 'keep.txt'), 'evidence');
  assert.throws(() => D.assertRunRootWritable(runDir, {}), /non-empty|--fresh/);
  assert.throws(() => D.assertRunRootWritable(runDir, { resume: true }), /resume is not implemented/);
  assert.equal(D.assertRunRootWritable(join(d, 'empty'), { fresh: true }), 'fresh');
  const a = D.randomKillSchedule({ count: 3, seedHex: 'seed-a' });
  const b = D.randomKillSchedule({ count: 3, seedHex: 'seed-a' });
  const c = D.randomKillSchedule({ count: 3, seedHex: 'seed-b' });
  assert.deepEqual(a, b);
  assert.notDeepEqual(a, c);
  const cli = spawnSync(process.execPath, ['verification/ops/a25-8-inj-run.mjs', '--mode', 'run', '--run-root', runDir, '--mirror-root', join(d, 'm'), '--subset', 'tiny'], { encoding: 'utf8', cwd: E.ROOT });
  assert.notEqual(cli.status, 0);
  assert.match(cli.stderr, /non-empty|--resume|--fresh/);
  assert.equal(readFileSync(join(runDir, 'keep.txt'), 'utf8'), 'evidence');
});

test('random-kill retry does not mask a landed failure; delays are unique; --resume and full subset fail closed', async () => {
  const D = await import('../verification/ops/a25-8-inj-run.mjs');
  assert.deepEqual(D.uniqueDelays([30, 30, 80, 30]), [30, 80]);
  assert.equal(D.classifyRandomKillAttempt({ landed: false, signal: null }).action, 'retry');
  assert.equal(D.classifyRandomKillAttempt({ landed: true, ok: false, byte_identical: false, consumed_discards: 0, mac_chain: 'verified' }).action, 'abort');
  assert.equal(D.classifyRandomKillAttempt({ landed: true, ok: true, hold: true, why: 'sticky-hold', consumed_discards: 0, mac_chain: 'verified' }).action, 'abort');
  assert.equal(D.classifyRandomKillAttempt({ landed: true, ok: true, hold: true, why: 'fully-journaled-segment-without-T', consumed_discards: 0, mac_chain: 'verified' }).action, 'b6');
  assert.equal(D.classifyRandomKillAttempt({ landed: true, ok: true, hold: false, byte_identical: true, consumed_discards: 0, mac_chain: 'verified' }).action, 'accept');
  const landedFailThenPass = [
    { landed: true, ok: false, byte_identical: false, consumed_discards: 1, mac_chain: 'verified' },
    { landed: true, ok: true, hold: false, byte_identical: true, consumed_discards: 0, mac_chain: 'verified' },
  ];
  const first = D.classifyRandomKillAttempt(landedFailThenPass[0]);
  assert.equal(first.action, 'abort', 'a failing landed attempt is not retried away by a later passing delay');
  const d = mkdtempSync(join(SCR, 'fc-'));
  await assert.rejects(() => D.runCampaign({ runDir: join(d, 'r'), mirrorDir: join(d, 'm'), kTests: E.K, subset: 'tiny', resume: true }), /resume is not implemented/);
  await assert.rejects(() => D.runCampaign({ runDir: join(d, 'r2'), mirrorDir: join(d, 'm2'), kTests: E.K, subset: 'full' }), /full runner is not yet wired/);
  const doc = readFileSync(join(E.ROOT, 'verification/a25-8-inj-oracle.md'), 'utf8');
  assert.match(doc, /B-6 fail-closed HOLD/);
  assert.match(doc, /finding, hold \| 0 \| `integrity: exception J2-a injected/);
});
