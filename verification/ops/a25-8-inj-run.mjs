#!/usr/bin/env node
// A25-8 INJ (tki) driver. dry-run prints the 24 replay + 20 fixture campaign and writes nothing.
// smoke runs one small kill+resume replay against an uninterrupted reference and one HOLD fixture
// under an isolated run root. A multi-hour live campaign is an operator action and is not started here.
import { mkdirSync, writeFileSync } from 'node:fs';
import { join, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync, execFileSync } from 'node:child_process';
import { injCampaign, INJ_ORACLE, injectedCause } from '../harness/a25-8-inj.mjs';
import { PREREG_SHA256, SIZING_SHA256, SEGS_SHA256 } from '../harness/a25-8-tk.mjs';
import { readFinalState } from '../harness/a25-8-supervisor.mjs';
import { readEventsFailClosed } from './a25-8-events-read.mjs';
import { loadKTests } from '../harness/run-plan.mjs';
import * as E from '../../test/fixtures/a25-8-sup-env.mjs';

const ROOT = join(fileURLToPath(new URL('.', import.meta.url)), '..', '..');
const DRIVER = join(ROOT, 'test/fixtures/a25-8-inj-driver.mjs');
const BACKSTOP = join(ROOT, 'tools/ci/entropy-backstop.mjs');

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

function parseArgs(argv) {
  const [cmd, ...rest] = argv;
  if (!['dry-run', 'smoke'].includes(cmd)) throw new Error(`a25-8-inj-run: unknown command ${cmd} (dry-run | smoke)`);
  const o = { cmd, runDir: null, mirrorDir: null, countRunDir: null };
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i], v = () => { const x = rest[++i]; if (x === undefined) throw new Error(`a25-8-inj-run: ${a} needs a value`); return x; };
    if (a === '--run-dir') o.runDir = v(); else if (a === '--mirror-dir') o.mirrorDir = v(); else if (a === '--count-run-dir') o.countRunDir = v();
    else throw new Error(`a25-8-inj-run: unknown argument ${a}`);
  }
  if (!o.runDir || !o.mirrorDir) throw new Error('a25-8-inj-run: --run-dir and --mirror-dir are required');
  return o;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  try {
    const o = parseArgs(process.argv.slice(2));
    const kTests = loadKTests(ROOT);
    if (o.cmd === 'dry-run') process.stdout.write(`${JSON.stringify(dryRun({ ...o, kTests }))}\n`);
    else runSmoke({ ...o, kTests }).then((r) => { process.stdout.write(`${JSON.stringify(r)}\n`); if (!r.replay.byte_identical || !r.fixture.oracle_match) process.exitCode = 2; }, (e) => { process.stderr.write(`${e.message}\n`); process.exitCode = 1; });
  } catch (e) { process.stderr.write(`${e.message}\n`); process.exitCode = 1; }
}
