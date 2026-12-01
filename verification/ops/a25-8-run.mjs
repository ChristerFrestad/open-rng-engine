#!/usr/bin/env node
// A25-8 run CLI (t1849u build). Commands: start | resume | status | stop | lift.
//   start/resume: the ONLY production binding of the supervisor seams (SEC-PAUSE-3) and of the key and grant. They
//     run inside startEvidenceRun (backstop preload + assertEvidenceRunReady + grant), so they refuse while the
//     harness is NOT-READY, and they refuse without a sanctioned run-key source (r2 D1 evidenceRunKey is not built:
//     open item, no key is drawn here). Nothing in this build starts T-K or a counted run.
//   status: keyless summary of the newest EVENTS file (advisory, no MAC check).
//   stop:   writes ctl/stop-<n>.json {target_role, reason, part}; the supervisor writes the MACed operator-stop line,
//           then signals (N2/N6). reason must be one of STOP_REASONS.
//   lift:   writes ctl/lift-<n>.json {ruling_path, ruling_sha256, clock_gap_seqs}; the supervisor checks F3.
import { readFileSync, writeFileSync, renameSync, existsSync, readdirSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { STOP_REASONS } from '../harness/a25-8-stop-decision.mjs';
import { eventsView } from './a25-8-resume-watchdog.mjs';

export function parseArgs(argv) {
  const [cmd, ...rest] = argv;
  if (!['start', 'resume', 'status', 'stop', 'lift'].includes(cmd)) throw new Error(`a25-8-run: unknown command ${cmd}`);
  const o = { cmd, runDir: null, plan: null, role: null, reason: null, part: null, ruling: null, seqs: null };
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i], v = () => { const x = rest[++i]; if (x === undefined) throw new Error(`a25-8-run: ${a} needs a value`); return x; };
    if (a === '--run-dir') o.runDir = v(); else if (a === '--plan') o.plan = v(); else if (a === '--role') o.role = v(); else if (a === '--reason') o.reason = v();
    else if (a === '--part') o.part = v(); else if (a === '--ruling') o.ruling = v(); else if (a === '--seqs') o.seqs = v().split(',').map(Number);
    else throw new Error(`a25-8-run: unknown argument ${a}`);
  }
  if (!o.runDir || !o.runDir.startsWith('/')) throw new Error('a25-8-run: --run-dir must be absolute');
  if (cmd === 'stop' && (!['supervisor', 'helper'].includes(o.role) || !STOP_REASONS.includes(o.reason) || (o.role === 'helper' && !o.part))) throw new Error(`a25-8-run: stop needs --role supervisor|helper, --reason ${STOP_REASONS.join('|')} and --part for a helper`);
  if (cmd === 'lift' && (!o.ruling || !o.ruling.startsWith('/') || !Array.isArray(o.seqs) || o.seqs.some((x) => !Number.isSafeInteger(x)))) throw new Error('a25-8-run: lift needs --ruling /abs/path and --seqs n,n');
  if (cmd === 'start' && !o.plan) throw new Error('a25-8-run: start needs --plan');
  return o;
}

function nextCtl(ctl, prefix) {
  const n = existsSync(ctl) ? readdirSync(ctl).filter((f) => f.startsWith(prefix)).length + 1 : 1;
  return join(ctl, `${prefix}${Date.now()}-${n}.json`);
}
function writeCtl(path, obj) { const tmp = `${path}.tmp`; writeFileSync(tmp, JSON.stringify(obj), { mode: 0o600 }); renameSync(tmp, path); return path; }

export function requestStop({ runDir, role, reason, part }) {
  return writeCtl(nextCtl(join(runDir, 'run', 'ctl'), 'stop-'), { target_role: role, reason, part: part ?? null });
}
export function requestLift({ runDir, ruling, seqs }) {
  const sha = createHash('sha256').update(readFileSync(ruling)).digest('hex');
  return writeCtl(nextCtl(join(runDir, 'run', 'ctl'), 'lift-'), { ruling_path: ruling, ruling_sha256: sha, clock_gap_seqs: seqs });
}
export function status({ runDir }) { return eventsView(join(runDir, 'run')); }

// The production key source. r2 D1 (evidenceRunKey) is not built and the backstop pins its callers, so this build
// draws no key: start/resume fail closed here (open item for HoQ/Sec, reported in CONTROL-REQUEST).
export function productionRunKey() {
  throw new Error('a25-8-run: no sanctioned run-key source (r2 D1 evidenceRunKey not built); start/resume refused');
}

export async function startOrResume(o, { startEvidenceRun } = {}) {
  const entry = startEvidenceRun ?? (await import('../harness/evidence-entry.mjs')).startEvidenceRun;
  return entry(async () => {
    const key = productionRunKey(); // throws: fail closed before any spawn
    void key; void o;
    throw new Error('a25-8-run: unreachable');
  });
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const o = parseArgs(process.argv.slice(2));
  const out = (x) => process.stdout.write(`${JSON.stringify(x)}\n`);
  if (o.cmd === 'status') out(status(o));
  else if (o.cmd === 'stop') out({ request: requestStop(o) });
  else if (o.cmd === 'lift') out({ request: requestLift(o) });
  else startOrResume(o).then(out, (e) => { process.stderr.write(`${e.message}\n`); process.exitCode = 1; });
}
