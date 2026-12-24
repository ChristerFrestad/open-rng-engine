#!/usr/bin/env node
// A25-8 T-K SMOKE (TK-DISK, 2026-12-16). NOT EVIDENCE, NOT COUNTED, NOT T-K. A few minutes of scaled-down executions
// through the real run CLI (real helper, real key, real WAL, real finalize) to measure, on the machine at hand:
// wall time per execution, outcome throughput, WAL bytes written per copy against walBytesForPlan, and what is left on
// disk after the WAL is retired. Each smoke execution has its own run_id (smoke-<stamp>-eNNNN) and its own run-dir; it
// never touches a T-K run-dir (a dir with launch-record.json is refused) and is never resumed. The frozen T-K plan, its
// sizing and its statistics are untouched: the smoke divides each entry's part_outcomes by --scale (default 1000).
//
// Run WITH the backstop preload (the run CLI refuses without it), from a clean tree (the grant runs the READY check):
//   node --import ./tools/ci/entropy-backstop.mjs verification/ops/a25-8-tk-smoke.mjs --dir ABS [--scale 1000] [--entries k1,k2]
import { existsSync, mkdirSync, readdirSync, writeFileSync } from 'node:fs';
import { join, isAbsolute } from 'node:path';
import { fileURLToPath } from 'node:url';
import { availableParallelism } from 'node:os';
import { TK_ENTRIES, executionPlan } from '../harness/a25-8-tk.mjs';
import { canonicalJson, loadKTests } from './a25-8-tk-launch.mjs';
import { walBytesForPlan, dirBytes, retireWal, walDirs } from './a25-8-disk.mjs';

const fail = (m) => { throw new Error(`a25-8-tk-smoke: ${m}`); };
export const SMOKE_LABEL = 'SMOKE (not evidence, not counted, not T-K)';
export function smokeEntry(e, scale) {
  if (!Number.isSafeInteger(scale) || scale < 1) fail('scale must be a positive integer');
  return { ...e, part_outcomes: Math.max(1, Math.ceil(e.part_outcomes / scale)) };
}
const work = (plan) => { let n = 0, w = 0; for (const s of plan.streams) for (const part of s.segs) for (const k of part) { n += k; w += k * s.outcome_bytes; } return { outcomes: n, outcome_bytes_total: w }; };

export async function smoke({ dir, scale = 1000, entries = null, startOrResume = null, now = () => performance.now(), stamp = new Date().toISOString().replace(/[-:.]/g, '').slice(0, 15) }) {
  if (!isAbsolute(dir ?? '')) fail('--dir must be absolute');
  if (existsSync(join(dir, 'launch-record.json'))) fail('refused: this is a T-K run-dir');
  if (existsSync(dir) && readdirSync(dir).length) fail('refused: --dir must be new or empty');
  const run = startOrResume ?? (await import('./a25-8-run.mjs')).startOrResume;
  const kTests = loadKTests();
  const pick = entries ? TK_ENTRIES.filter((e) => entries.includes(e.key)) : TK_ENTRIES;
  if (!pick.length) fail('no entries selected');
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const rows = [];
  for (const [i, e0] of pick.entries()) {
    const plan = executionPlan({ classId: `smoke-${stamp}`, idx: i, e: smokeEntry(e0, scale), segs: 1, wal: true, kTests });
    const ex = join(dir, 'ex', String(i).padStart(4, '0')), mir = join(dir, 'mirror', String(i).padStart(4, '0'));
    mkdirSync(ex, { recursive: true, mode: 0o700 }); mkdirSync(mir, { recursive: true, mode: 0o700 });
    const planFile = join(ex, 'plan.json'); writeFileSync(planFile, canonicalJson(plan), { mode: 0o600 });
    const t0 = now();
    const r = await run({ cmd: 'start', runDir: ex, mirrorDir: mir, plan: planFile });
    const wall_ms = now() - t0;
    const w = walDirs(ex, mir);
    const wal_local = dirBytes(w.local), wal_mirror = dirBytes(w.mirror);
    const ok = r && r.status === 'complete' && r.finalized === true && r.key_destroyed === true;
    const ret = ok ? retireWal({ root: dir, ord: i, run_id: plan.run_id, exDir: ex, mirExDir: mir, result: r }) : null;
    const row = { label: SMOKE_LABEL, entry: e0.key, scale, run_id: plan.run_id, status: r?.status ?? null, finalized: r?.finalized ?? null, wall_ms: Math.round(wall_ms),
      ...work(plan), wal_projected: walBytesForPlan(plan), wal_local, wal_mirror, wal_retired: ret?.bytes ?? 0, left_after_retire: dirBytes(ex) + dirBytes(mir), parallelism: availableParallelism() };
    rows.push(row);
    process.stdout.write(`${JSON.stringify(row)}\n`);
    if (!ok) break;
  }
  return rows;
}

export function parseArgs(argv) {
  const o = { dir: null, scale: 1000, entries: null };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i], v = () => { const x = argv[++i]; if (x === undefined) fail(`${a} needs a value`); return x; };
    if (a === '--dir') o.dir = v(); else if (a === '--scale') { o.scale = Number(v()); if (!Number.isSafeInteger(o.scale) || o.scale < 1) fail('bad --scale'); }
    else if (a === '--entries') o.entries = v().split(',').filter(Boolean); else fail(`unknown argument ${a}`);
  }
  if (!o.dir) fail('--dir is required');
  return o;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  smoke(parseArgs(process.argv.slice(2))).then((rows) => { if (!rows.every((r) => r.finalized === true)) process.exitCode = 1; },
    (e) => { process.stderr.write(`${e.message}\n`); process.exitCode = 1; });
}
