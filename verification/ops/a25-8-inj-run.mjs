#!/usr/bin/env node
// A25-8 INJ (tki) driver. dry-run prints the frozen 24 replay + 20 fixture campaign and writes nothing.
// smoke runs one small kill+resume replay against an uninterrupted reference and one HOLD fixture
// under an isolated run root. --mode run executes the Rev 2 schedule (or a tiny CI subset).
// A multi-hour live campaign is an operator action and is not started by dry-run or smoke.
import { mkdirSync, writeFileSync, existsSync, readdirSync, rmSync } from 'node:fs';
import { join, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync, execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { injCampaign, INJ_ORACLE, injectedCause } from '../harness/a25-8-inj.mjs';
import { PREREG_SHA256, SIZING_SHA256, SEGS_SHA256, INJ_KILL_OFFSETS } from '../harness/a25-8-tk.mjs';
import { readFinalState } from '../harness/a25-8-supervisor.mjs';
import { readEventsFailClosed } from './a25-8-events-read.mjs';
import { loadKTests } from '../harness/run-plan.mjs';
import * as E from '../../test/fixtures/a25-8-sup-env.mjs';

const ROOT = join(fileURLToPath(new URL('.', import.meta.url)), '..', '..');
const DRIVER = join(ROOT, 'test/fixtures/a25-8-inj-driver.mjs');
const BACKSTOP = join(ROOT, 'tools/ci/entropy-backstop.mjs');
const TINY_PLAN = { M: 3000, N: 2, S: 3, B: 32 };
export const RANDOM_KILL_DEFAULT = 2;
export const RANDOM_KILL_FULL = 24;

function gitHead() {
  try { return execFileSync('git', ['rev-parse', 'HEAD'], { cwd: ROOT, encoding: 'utf8' }).trim(); } catch { return '0'.repeat(40); }
}

function canon(p) { return resolve(p); }
function overlaps(a, b) {
  const x = canon(a), y = canon(b);
  return x === y || x.startsWith(y + sep) || y.startsWith(x + sep);
}

export function assertIsolatedRoots({ runDir, mirrorDir, countRunDir }) {
  if (!runDir || !mirrorDir) throw new Error('INJ: --run-dir and --mirror-dir are required');
  if (overlaps(runDir, mirrorDir)) throw new Error('INJ: run root and mirror must be distinct');
  if (countRunDir && (overlaps(runDir, countRunDir) || overlaps(mirrorDir, countRunDir))) throw new Error('INJ: run root/mirror must be isolated from the COUNT run directory');
}

export function dryRun({ runDir, mirrorDir, countRunDir = null, kTests }) {
  assertIsolatedRoots({ runDir, mirrorDir, countRunDir });
  const list = injCampaign({ kTests });
  return {
    dry_run: true, writes: 'nothing', fault_injection: true,
    replay: list.filter((x) => x.kind === 'replay').length,
    fixtures: list.filter((x) => x.kind === 'fixture').length,
    executions: list.map((x) => ({ ord: x.ord, kind: x.kind, entry: x.entry ?? null, case: x.case ?? null, kill: x.kill ?? null, run_id: x.plan?.run_id ?? null, fault_injection: true })),
    head_sha: gitHead(), prereg_sha256: PREREG_SHA256, sizing_sha256: SIZING_SHA256, segs_sha256: SEGS_SHA256,
  };
}

function drive(cfg) {
  const f = join(cfg.runDir, '..', `cfg-${Math.random().toString(36).slice(2)}.json`);
  writeFileSync(f, JSON.stringify(cfg));
  const r = spawnSync(process.execPath, ['--import', BACKSTOP, DRIVER, f], { cwd: ROOT, encoding: 'utf8', timeout: 900_000 });
  let out = null; try { out = JSON.parse(r.stdout); } catch { /* killed */ }
  return { out, signal: r.signal, status: r.status, stderr: r.stderr };
}

const snap = (st) => JSON.stringify(Object.fromEntries(Object.entries(st).map(([k, v]) => [k, v.accs ? { d: v.d, k: v.k } : { d: v.d, digest: v.digest }])));
// Strict oracle check: every listed event kind must be present. A finding does not stand in for a hold.
export function fixtureOracleMatch(events, oracle) {
  const kinds = new Set((events ?? []).map((o) => o.kind));
  return Array.isArray(oracle?.events) && oracle.events.every((k) => kinds.has(k));
}

function dirNonEmpty(p) {
  if (!existsSync(p)) return false;
  return readdirSync(p).length > 0;
}

export function assertRunRootWritable(runDir, { resume = false, fresh = false } = {}) {
  if (resume) throw new Error('INJ run: --resume is not implemented; refusing a partial campaign');
  if (!dirNonEmpty(runDir)) return 'fresh';
  if (fresh) return 'fresh';
  throw new Error('INJ run: run root is non-empty; pass --fresh (live evidence is never clobbered)');
}

export function uniqueDelays(delays) {
  const out = []; const seen = new Set();
  for (const d of delays) { if (!seen.has(d)) { seen.add(d); out.push(d); } }
  return out;
}

// Random-kill policy: retry only when the kill did not land. A landed failure aborts.
// A landed B-6 HOLD is recorded, never retried away.
export function classifyRandomKillAttempt(r) {
  if (!r || r.landed !== true) return { action: 'retry', why: 'kill did not land' };
  if (r.hold === true && r.why === 'fully-journaled-segment-without-T') {
    if (r.consumed_discards !== 0 || r.mac_chain !== 'verified') return { action: 'abort', why: 'B-6 HOLD missing consumed_discards===0 or mac verified' };
    return { action: 'b6', why: 'B-6 fail-closed HOLD' };
  }
  if (r.hold) return { action: 'abort', why: `non-B-6 HOLD ${r.why ?? ''}` };
  if (!r.ok || r.byte_identical !== true || r.consumed_discards !== 0 || r.mac_chain !== 'verified') {
    return { action: 'abort', why: r.why ?? 'landed kill did not resume byte-identically' };
  }
  return { action: 'accept', why: 'byte-identical resume' };
}

// Deterministic SHA-256 counter PRNG (public, reproducible; not entropy).
export function seededU32(seedHex, i) {
  return createHash('sha256').update(`A25-8 inj random-kill v1\0${seedHex}\0${i}`).digest().readUInt32BE(0);
}

export function randomKillSchedule({ count, seedHex, minMs = 40, maxMs = 900 }) {
  if (!Number.isInteger(count) || count < 0) throw new Error('INJ: random kill count must be a non-negative integer');
  const span = Math.max(1, maxMs - minMs);
  return Array.from({ length: count }, (_, i) => ({ i, delay_ms: minMs + (seededU32(seedHex, i) % span) }));
}

function consumedDiscards(events) {
  return (events ?? []).filter((o) => o.kind === 'consumed').length;
}

function macStatus(runDir, plan) {
  try {
    const ev = readEventsFailClosed(runDir, { key: E.KEY, plan });
    return { mac_chain: ev.mac_chain, receipt_verified: ev.mac_chain === 'receipt' || ev.receipt?.verified === true, events: ev.events, events_sha256: ev.events_sha256 };
  } catch (e) {
    return { mac_chain: 'FAIL', receipt_verified: false, error: String(e.message || e), events: [], events_sha256: null };
  }
}

async function replayOnce({ runDir, mirrorDir, planShape, kill, killAfterMs, refSt, plan }) {
  const rpDir = runDir; const rpBoot = join(runDir, '..', `boot-${Math.random().toString(36).slice(2)}`);
  mkdirSync(rpDir, { recursive: true }); mkdirSync(mirrorDir, { recursive: true }); writeFileSync(rpBoot, 'boot-1');
  const killed = drive({ runDir: rpDir, mirrorDir, bootFile: rpBoot, planShape, kill, killAfterMs });
  if (killed.signal !== 'SIGKILL') return { ok: false, landed: false, why: `kill did not land: ${killed.stderr} ${JSON.stringify(killed.out)}`, signal: killed.signal };
  writeFileSync(rpBoot, 'boot-2');
  const resumed = drive({ runDir: rpDir, mirrorDir, bootFile: rpBoot, planShape });
  const mac = macStatus(rpDir, plan);
  const consumed_discards = consumedDiscards(mac.events);
  // B-6: death after the last WAL fsync and before the MACed commit record is fail-closed HOLD, not a resume.
  if (resumed.out?.status === 'hold' && resumed.out?.why === 'fully-journaled-segment-without-T') {
    const finding = mac.events.some((o) => o.kind === 'finding' && String(o.cause ?? '').includes('fully-journaled-segment-without-T'));
    const holdLine = mac.events.some((o) => o.kind === 'hold' && String(o.cause ?? '').includes('fully-journaled-segment-without-T'));
    const ok = finding && holdLine && consumed_discards === 0 && mac.mac_chain === 'verified';
    return { ok, landed: true, hold: true, classification: 'b6_fail_closed_hold', why: resumed.out.why, byte_identical: false, consumed_discards, mac_chain: mac.mac_chain, receipt_verified: mac.receipt_verified, signal: 'SIGKILL' };
  }
  if (resumed.out?.status !== 'complete') return { ok: false, landed: true, hold: resumed.out?.status === 'hold', why: `resume failed: ${resumed.stderr} ${JSON.stringify(resumed.out)}`, signal: 'SIGKILL', consumed_discards, mac_chain: mac.mac_chain };
  const rpSt = snap(await readFinalState({ plan, runDir: rpDir, mirrorDir, key: E.KEY, binding: E.binding, fsync: () => {}, consumersFor: E.consumersFor, kTests: E.K }));
  return { ok: rpSt === refSt && consumed_discards === 0 && mac.mac_chain === 'verified', landed: true, hold: false, classification: 'byte_identical_resume', byte_identical: rpSt === refSt, consumed_discards, mac_chain: mac.mac_chain, receipt_verified: mac.receipt_verified, signal: 'SIGKILL' };
}

const B6_HOLD_POINTS = new Set(['mid-checkpoint-write', 'between-ckpt-and-journal']);

async function runFixtureCase({ runDir, mirrorDir, planShape, caseId, plan }) {
  mkdirSync(runDir, { recursive: true }); mkdirSync(mirrorDir, { recursive: true });
  const boot = join(runDir, '..', `boot-${caseId}`);
  writeFileSync(boot, 'boot-1');
  if (caseId === 'T-RSS') {
    const fx = drive({ runDir, mirrorDir, bootFile: boot, planShape, inject: caseId });
    const mac = macStatus(runDir, plan);
    const oracle = INJ_ORACLE[caseId];
    const foreign = mac.events.filter((o) => o.kind === 'finding');
    const oracle_match = fx.out?.status === oracle.terminal && fixtureOracleMatch(mac.events, oracle) && foreign.length === 0;
    return { case: caseId, terminal: fx.out?.status ?? null, oracle_match, foreign_findings: foreign.length, injected: [], mac_chain: mac.mac_chain, receipt_verified: mac.receipt_verified };
  }
  if (caseId === 'T-CAP') {
    let last = null;
    for (let i = 1; i <= 8; i++) {
      const a = drive({ runDir, mirrorDir, bootFile: boot, planShape: { M: 6000, N: 1, S: 12, B: 32 }, kill: { point: 'after-fsync', n: 2 } });
      if (a.out?.status === 'hold') { last = a; break; }
      if (a.signal !== 'SIGKILL') return { case: caseId, terminal: a.out?.status ?? a.signal, oracle_match: false, foreign_findings: 1, why: 'T-CAP kill missed' };
      writeFileSync(boot, `boot-${i + 1}`);
    }
    if (!last) last = drive({ runDir, mirrorDir, bootFile: boot, planShape: { M: 6000, N: 1, S: 12, B: 32 } });
    const capPlan = E.a8Plan({ M: 6000, N: 1, S: 12, B: 32, extra: { fault_injection: true } });
    const mac = macStatus(runDir, capPlan);
    const oracle = INJ_ORACLE[caseId];
    const findings = mac.events.filter((o) => o.kind === 'finding');
    const injected = findings.filter((o) => injectedCause(o, { kind: 'fixture', case: caseId }));
    const foreign = findings.filter((o) => !injectedCause(o, { kind: 'fixture', case: caseId }));
    const oracle_match = last.out?.status === oracle.terminal && fixtureOracleMatch(mac.events, oracle) && injected.length >= 1 && foreign.length === 0;
    return { case: caseId, terminal: last.out?.status ?? null, oracle_match, foreign_findings: foreign.length, injected: injected.map((o) => o.cause), mac_chain: mac.mac_chain, receipt_verified: mac.receipt_verified };
  }
  const fx = drive({ runDir, mirrorDir, bootFile: boot, planShape, inject: caseId });
  const fx2 = drive({ runDir, mirrorDir, bootFile: boot, planShape });
  const mac = macStatus(runDir, plan);
  const oracle = INJ_ORACLE[caseId];
  const eventsOk = fixtureOracleMatch(mac.events, oracle);
  const terminal = fx2.out?.status ?? fx.out?.status ?? null;
  const findings = mac.events.filter((o) => o.kind === 'finding');
  const injected = findings.filter((o) => injectedCause(o, { kind: 'fixture', case: caseId }));
  const foreign = findings.filter((o) => !injectedCause(o, { kind: 'fixture', case: caseId }));
  const oracle_match = terminal === oracle.terminal && eventsOk && (caseId === 'T-RSS' || injected.length >= 1) && foreign.length === 0;
  return { case: caseId, terminal, oracle_match, foreign_findings: foreign.length, injected: injected.map((o) => ({ cause: o.cause, helper_signal: o.helper_signal ?? null, helper_exit_code: o.helper_exit_code ?? null })), first_status: fx.out?.status ?? fx.signal, mac_chain: mac.mac_chain, receipt_verified: mac.receipt_verified };
}

export async function runSmoke({ runDir, mirrorDir, countRunDir, kTests }) {
  assertIsolatedRoots({ runDir, mirrorDir, countRunDir });
  mkdirSync(runDir, { recursive: true, mode: 0o700 });
  mkdirSync(mirrorDir, { recursive: true, mode: 0o700 });
  const planShape = { M: 3000, N: 2, S: 3, B: 32 };
  const plan = E.a8Plan({ ...planShape, extra: { fault_injection: true } });

  const refDir = join(runDir, 'ref'); const refBoot = join(runDir, 'ref-boot');
  mkdirSync(refDir, { recursive: true }); writeFileSync(refBoot, 'boot-1');
  const ref = drive({ runDir: refDir, bootFile: refBoot, planShape });
  if (ref.out?.status !== 'complete') throw new Error(`INJ smoke: uninterrupted reference failed: ${ref.stderr} ${JSON.stringify(ref.out)}`);
  const refSt = snap(await readFinalState({ plan, runDir: refDir, mirrorDir: join(refDir, 'mirror'), key: E.KEY, binding: E.binding, fsync: () => {}, consumersFor: E.consumersFor, kTests: E.K }));

  const kill = { point: 'after-fsync', n: 1 };
  const rpDir = join(runDir, 'ex', '0000'); const rpBoot = join(runDir, 'replay-boot');
  mkdirSync(rpDir, { recursive: true }); writeFileSync(rpBoot, 'boot-1');
  const killed = drive({ runDir: rpDir, bootFile: rpBoot, planShape, kill });
  if (killed.signal !== 'SIGKILL') throw new Error(`INJ smoke: kill did not land: ${killed.stderr}`);
  writeFileSync(rpBoot, 'boot-2');
  const resumed = drive({ runDir: rpDir, bootFile: rpBoot, planShape });
  if (resumed.out?.status !== 'complete') throw new Error(`INJ smoke: resume failed: ${resumed.stderr} ${JSON.stringify(resumed.out)}`);
  const rpSt = snap(await readFinalState({ plan, runDir: rpDir, mirrorDir: join(rpDir, 'mirror'), key: E.KEY, binding: E.binding, fsync: () => {}, consumersFor: E.consumersFor, kTests: E.K }));
  const byte_identical = rpSt === refSt;

  const fxDir = join(runDir, 'ex', '0001'); const fxBoot = join(runDir, 'fix-boot');
  mkdirSync(fxDir, { recursive: true }); writeFileSync(fxBoot, 'boot-1');
  const fx = drive({ runDir: fxDir, bootFile: fxBoot, planShape: { M: 3000, N: 2, S: 3, B: 32 }, inject: 'J2-a-helper' });
  const fx2 = drive({ runDir: fxDir, bootFile: fxBoot, planShape: { M: 3000, N: 2, S: 3, B: 32 } });
  const ev = readEventsFailClosed(fxDir, { key: E.KEY, plan: E.a8Plan({ M: 3000, N: 2, S: 3, B: 32, extra: { fault_injection: true } }) });
  const oracle = INJ_ORACLE['J2-a-helper'];
  const oracle_match = fx2.out?.status === oracle.terminal && fixtureOracleMatch(ev.events, oracle);
  const findings = ev.events.filter((o) => o.kind === 'finding');
  const foreign = findings.filter((o) => !injectedCause(o, { kind: 'fixture', case: 'J2-a-helper' }));

  const record = {
    fault_injection: true, head_sha: gitHead(), prereg_sha256: PREREG_SHA256, sizing_sha256: SIZING_SHA256, segs_sha256: SEGS_SHA256,
    smoke: true, replay: { kill, byte_identical, ord: 0 }, fixture: { case: 'J2-a-helper', terminal: fx2.out?.status ?? null, oracle_match, foreign_findings: foreign.length, first_status: fx.out?.status ?? fx.signal },
  };
  writeFileSync(join(runDir, 'inj-record.json'), `${JSON.stringify(record, null, 2)}\n`);
  return { ...record, fixture: { ...record.fixture, exit_code: fx.status } };
}

export async function runCampaign({ runDir, mirrorDir, countRunDir, kTests, resume = false, fresh = false, subset = null, randomKills = RANDOM_KILL_DEFAULT, seedHex = 'a25-8-inj-rev2', fullRandom = false }) {
  assertIsolatedRoots({ runDir, mirrorDir, countRunDir });
  if (resume) throw new Error('INJ run: --resume is not implemented; refusing a partial campaign');
  if (subset !== 'tiny') throw new Error('INJ run: multi-class full runner is not yet wired; pass --subset tiny');
  if (dirNonEmpty(mirrorDir) && !fresh) throw new Error('INJ run: mirror root is non-empty; pass --fresh (live evidence is never clobbered)');
  const mode = assertRunRootWritable(runDir, { resume, fresh });
  if (mode === 'fresh' && fresh) {
    if (dirNonEmpty(runDir)) rmSync(runDir, { recursive: true, force: true });
    if (dirNonEmpty(mirrorDir)) rmSync(mirrorDir, { recursive: true, force: true });
  }
  mkdirSync(runDir, { recursive: true, mode: 0o700 });
  mkdirSync(mirrorDir, { recursive: true, mode: 0o700 });
  const planShape = TINY_PLAN;
  const plan = E.a8Plan({ ...planShape, extra: { fault_injection: true } });
  const campaign = [
    { ord: 0, kind: 'replay', entry: 'tiny', kill: { point: 'mid-consumer', n: 1 }, fault_injection: true },
    { ord: 1, kind: 'replay', entry: 'tiny', kill: { point: 'mid-checkpoint-write', n: 1 }, fault_injection: true },
    { ord: 2, kind: 'replay', entry: 'tiny', kill: { point: 'between-ckpt-and-journal', n: 1 }, fault_injection: true },
    { ord: 3, kind: 'replay', entry: 'tiny', kill: { point: 'between-wal-delete-and-unlink', n: 1 }, fault_injection: true },
    { ord: 4, kind: 'fixture', case: 'J2-a-helper', fault_injection: true },
  ];
  for (const x of campaign) {
    if (!Number.isInteger(x.ord) || x.ord < 0) throw new Error(`INJ run: ord must be a non-negative integer (got ${x.ord})`);
    if (x.fault_injection !== true) throw new Error('INJ run: fault_injection must be true');
  }

  const refDir = join(runDir, 'ref'); const refMirror = join(mirrorDir, 'ref'); const refBoot = join(runDir, 'ref-boot');
  mkdirSync(refDir, { recursive: true }); mkdirSync(refMirror, { recursive: true }); writeFileSync(refBoot, 'boot-1');
  const ref = drive({ runDir: refDir, mirrorDir: refMirror, bootFile: refBoot, planShape });
  if (ref.out?.status !== 'complete') throw new Error(`INJ run: uninterrupted reference failed: ${ref.stderr} ${JSON.stringify(ref.out)}`);
  const refSt = snap(await readFinalState({ plan, runDir: refDir, mirrorDir: refMirror, key: E.KEY, binding: E.binding, fsync: () => {}, consumersFor: E.consumersFor, kTests: E.K }));
  const refMac = macStatus(refDir, plan);

  const replays = [];
  for (const x of campaign.filter((e) => e.kind === 'replay')) {
    const rpDir = join(runDir, 'ex', String(x.ord).padStart(4, '0'));
    const rpMirror = join(mirrorDir, 'ex', String(x.ord).padStart(4, '0'));
    const r = await replayOnce({ runDir: rpDir, mirrorDir: rpMirror, planShape, kill: x.kill, refSt, plan });
    if (!r.ok) throw new Error(`INJ run: replay ord ${x.ord} ${x.kill.point}#${x.kill.n} failed: ${r.why ?? JSON.stringify(r)}`);
    if (B6_HOLD_POINTS.has(x.kill.point)) {
      if (!r.hold || r.classification !== 'b6_fail_closed_hold') throw new Error(`INJ run: ${x.kill.point} must fail closed HOLD (B-6), got ${JSON.stringify(r)}`);
      if (r.consumed_discards !== 0 || r.mac_chain !== 'verified') throw new Error(`INJ run: ${x.kill.point} B-6 HOLD missing consumed_discards===0 or mac verified`);
    } else if (r.hold || !r.byte_identical || r.consumed_discards !== 0 || r.mac_chain !== 'verified') {
      throw new Error(`INJ run: replay ord ${x.ord} ${x.kill.point}#${x.kill.n} did not resume byte-identically: ${JSON.stringify(r)}`);
    }
    replays.push({ ord: x.ord, kill: x.kill, entry: x.entry, classification: r.classification, hold: r.hold === true, byte_identical: r.byte_identical, consumed_discards: r.consumed_discards, mac_chain: r.mac_chain, receipt_verified: r.receipt_verified });
  }

  const nRandom = fullRandom ? RANDOM_KILL_FULL : randomKills;
  const random = [];
  const sched = randomKillSchedule({ count: Math.min(1, nRandom), seedHex });
  for (const item of sched) {
    const rpDir = join(runDir, 'rand', String(item.i).padStart(4, '0'));
    let recorded = null;
    const delays = uniqueDelays([item.delay_ms, Math.max(20, Math.floor(item.delay_ms / 2)), 30, 80, 150]);
    for (const delay of delays) {
      const attemptDir = join(rpDir, `d${delay}`);
      const attemptMirror = join(mirrorDir, 'rand', String(item.i).padStart(4, '0'), `d${delay}`);
      const r = await replayOnce({ runDir: attemptDir, mirrorDir: attemptMirror, planShape, killAfterMs: delay, refSt, plan });
      const verdict = classifyRandomKillAttempt(r);
      if (verdict.action === 'retry') continue;
      if (verdict.action === 'abort') throw new Error(`INJ run: random kill ${item.i} landed and failed: ${verdict.why} ${JSON.stringify(r)}`);
      recorded = { ...r, delay_ms: delay, classification: verdict.action === 'b6' ? 'b6_fail_closed_hold' : 'byte_identical_resume' };
      break;
    }
    if (!recorded) throw new Error(`INJ run: random kill ${item.i} never landed`);
    random.push({ i: item.i, delay_ms: recorded.delay_ms, classification: recorded.classification, hold: recorded.hold === true, byte_identical: recorded.byte_identical, consumed_discards: recorded.consumed_discards, mac_chain: recorded.mac_chain, receipt_verified: recorded.receipt_verified });
  }

  const fixtures = [];
  for (const x of campaign.filter((e) => e.kind === 'fixture')) {
    const fxDir = join(runDir, 'fx', String(x.ord).padStart(4, '0'));
    const fxMirror = join(mirrorDir, 'fx', String(x.ord).padStart(4, '0'));
    const r = await runFixtureCase({ runDir: fxDir, mirrorDir: fxMirror, planShape, caseId: x.case, plan });
    if (!r.oracle_match) throw new Error(`INJ run: fixture ${x.case} failed oracle: ${JSON.stringify(r)}`);
    fixtures.push({ ord: x.ord, ...r, injectedCause: (r.injected ?? []).length > 0 || x.case === 'T-RSS' });
  }

  const replayMacOk = [...replays, ...random].every((x) => x.mac_chain === 'verified' || x.receipt_verified === true);
  const report = {
    mode: 'run', fault_injection: true, subset: 'tiny',
    head_sha: gitHead(), prereg_sha256: PREREG_SHA256, sizing_sha256: SIZING_SHA256, segs_sha256: SEGS_SHA256,
    kill_offsets: campaign.filter((e) => e.kind === 'replay').map((e) => e.kill),
    frozen_kill_offsets: INJ_KILL_OFFSETS,
    random_kills: random.length, seed: seedHex,
    reference: { mac_chain: refMac.mac_chain, receipt_verified: refMac.receipt_verified },
    replays, random, fixtures,
    b6_fail_closed_hold: {
      points: [...B6_HOLD_POINTS],
      replays: replays.filter((x) => x.classification === 'b6_fail_closed_hold').map((x) => x.kill),
      random: random.filter((x) => x.classification === 'b6_fail_closed_hold').map((x) => x.i),
    },
    pre_destroy_mac_receipt: {
      reference: refMac.receipt_verified, replay_all_verified_or_keyed: replayMacOk,
    },
    pass: replays.every((x) => (x.classification === 'b6_fail_closed_hold' ? B6_HOLD_POINTS.has(x.kill.point) && x.consumed_discards === 0 && x.mac_chain === 'verified' : x.byte_identical && x.consumed_discards === 0 && x.mac_chain === 'verified'))
      && random.every((x) => (x.classification === 'b6_fail_closed_hold' ? x.consumed_discards === 0 && x.mac_chain === 'verified' : x.byte_identical && x.consumed_discards === 0 && x.mac_chain === 'verified'))
      && fixtures.every((x) => x.oracle_match)
      && replayMacOk,
  };
  writeFileSync(join(runDir, 'inj-run-report.json'), `${JSON.stringify(report, null, 2)}\n`);
  return report;
}

function parseArgs(argv) {
  let cmd = null; const rest = [];
  if (argv[0] === '--mode') {
    if (argv[1] !== 'run') throw new Error(`a25-8-inj-run: unknown --mode ${argv[1]} (run)`);
    cmd = 'run'; rest.push(...argv.slice(2));
  } else {
    cmd = argv[0]; rest.push(...argv.slice(1));
    if (!['dry-run', 'smoke'].includes(cmd)) throw new Error(`a25-8-inj-run: unknown command ${cmd} (dry-run | smoke | --mode run)`);
  }
  const o = { cmd, runDir: null, mirrorDir: null, countRunDir: null, resume: false, fresh: false, subset: null, randomKills: RANDOM_KILL_DEFAULT, fullRandom: false, seedHex: 'a25-8-inj-rev2' };
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i], v = () => { const x = rest[++i]; if (x === undefined) throw new Error(`a25-8-inj-run: ${a} needs a value`); return x; };
    if (a === '--run-dir' || a === '--run-root') o.runDir = v();
    else if (a === '--mirror-dir' || a === '--mirror-root') o.mirrorDir = v();
    else if (a === '--count-run-dir') o.countRunDir = v();
    else if (a === '--resume') o.resume = true;
    else if (a === '--fresh') o.fresh = true;
    else if (a === '--subset') o.subset = v();
    else if (a === '--random-kills') { o.randomKills = Number(v()); if (!Number.isInteger(o.randomKills) || o.randomKills < 0) throw new Error('a25-8-inj-run: --random-kills must be a non-negative integer'); }
    else if (a === '--random-kills-full') o.fullRandom = true;
    else if (a === '--seed') o.seedHex = v();
    else throw new Error(`a25-8-inj-run: unknown argument ${a}`);
  }
  if (!o.runDir || !o.mirrorDir) throw new Error('a25-8-inj-run: --run-dir/--run-root and --mirror-dir/--mirror-root are required');
  return o;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  try {
    const o = parseArgs(process.argv.slice(2));
    const kTests = loadKTests(ROOT);
    if (o.cmd === 'dry-run') process.stdout.write(`${JSON.stringify(dryRun({ ...o, kTests }))}\n`);
    else if (o.cmd === 'smoke') runSmoke({ ...o, kTests }).then((r) => { process.stdout.write(`${JSON.stringify(r)}\n`); if (!r.replay.byte_identical || !r.fixture.oracle_match) process.exitCode = 2; }, (e) => { process.stderr.write(`${e.message}\n`); process.exitCode = 1; });
    else runCampaign({ ...o, kTests }).then((r) => { process.stdout.write(`${JSON.stringify({ pass: r.pass, subset: r.subset, replays: r.replays.length, fixtures: r.fixtures.length, random: r.random.length })}\n`); if (!r.pass) process.exitCode = 2; }, (e) => { process.stderr.write(`${e.message}\n`); process.exitCode = 1; });
  } catch (e) { process.stderr.write(`${e.message}\n`); process.exitCode = 1; }
}
