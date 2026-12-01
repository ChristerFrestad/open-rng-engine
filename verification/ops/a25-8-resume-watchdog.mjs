#!/usr/bin/env node
// A25-8 resume watchdog (t1849u build; r8 §5 admissible cause "boot_id change", REBOOT_CAP r8 §8). Keyless: it never
// reads the run key, never verifies MACs and never decides admissibility. The supervisor's stopDecision does that at
// resume (a non-admissible death is FINDING + sticky HOLD there, whatever the watchdog did). The watchdog only
// launches `resume` once per boot after a boot_id change, at the lowest priority, and never on the boot it ran on.
// It is meant to run from a boot trigger (e.g. an @reboot entry); none is installed by this build (open item).
// Usage: node verification/ops/a25-8-resume-watchdog.mjs --run-dir DIR --cpus 0-3 [--dry-run]
import { readFileSync, writeFileSync, renameSync, existsSync, readdirSync, openSync, fsyncSync, closeSync, mkdirSync } from 'node:fs';
import { spawn } from 'node:child_process';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { REBOOT_CAP } from '../harness/a25-8-stop-decision.mjs';
import { M1_MARGIN_S } from '../harness/a25-8-supervisor.mjs';

export const MARKER = 'watchdog-resumes.json';
export const AUTO_RESUME_CAP = REBOOT_CAP; // never more automatic resumes per run than reboots a part may take
const TERMINAL = new Set(['finding', 'hold', 'hold-for-review', 'sup-exit']);

// Keyless view of the newest session's EVENTS file: the last complete line's kind and every session's boot_id.
// Advisory only (no MAC check). Returns { lastKind, lastSessionBoot, sessions, complete, stopped }.
export function eventsView(localDir) {
  const files = existsSync(localDir) ? readdirSync(localDir).filter((f) => /^EVENTS\.s\d+$/.test(f)).sort((a, b) => Number(a.slice(8)) - Number(b.slice(8))) : [];
  const v = { lastKind: null, lastSessionBoot: null, sessions: files.length, complete: false, terminal: null, operatorStopped: false, lastWallMs: null };
  for (const f of files) {
    const lines = readFileSync(join(localDir, f), 'utf8').split('\n'); lines.pop();
    for (const l of lines) {
      let o; try { o = JSON.parse(l.slice(0, l.lastIndexOf('\t'))); } catch { continue; }
      if (o.kind === 'session' || o.kind === 'resume') v.lastSessionBoot = o.boot_id;
      if (o.kind === 'session-end' && o.reason === 'complete') v.complete = true;
      if (TERMINAL.has(o.kind)) v.terminal = v.terminal ?? o.kind;
      if (o.kind === 'session' || o.kind === 'resume') v.operatorStopped = false;
      if (o.kind === 'operator-stop-ack' || (o.kind === 'session-end' && o.reason === 'stopped-parts')) v.operatorStopped = true;
      if (o.kind === 'hold-for-review-lift' && v.terminal === 'hold-for-review') v.terminal = null;
      if (typeof o.t_wall_ms === 'number') v.lastWallMs = o.t_wall_ms; // M-1: last wall stamp (hb/session/resume)
      v.lastKind = o.kind;
    }
  }
  // L-R4-1: a keyless HOLD (run CLI pre-read check: key missing, TKL-5 close-out, invalid close-out) is terminal too.
  if (existsSync(join(localDir, 'keyless-hold.json'))) v.terminal = v.terminal ?? 'keyless-hold';
  return v;
}

// Pure decision. lock: { pid, boot_id } | null; pidAlive(pid) -> bool; marker: { boots: [boot_id...] }.
export function decide({ bootNow, btimeS = null, view, lock, pidAlive, marker }) {
  if (view.sessions === 0) return { act: false, why: 'no-run' };
  if (view.complete) return { act: false, why: 'complete' };
  if (view.terminal) return { act: false, why: `terminal-${view.terminal}` }; // a HOLD/FINDING/HFR is for HoQ, never auto-resumed
  if (view.operatorStopped) return { act: false, why: 'operator-stopped' }; // an operator stop is resumed by the operator, never automatically
  if (lock && lock.boot_id === bootNow && pidAlive(lock.pid)) return { act: false, why: 'supervisor-alive' };
  if (view.lastSessionBoot === bootNow) return { act: false, why: 'same-boot' }; // a same-boot death is not a reboot: no auto-resume
  // M-1 (B-20): the last heartbeat must be newer than this boot's btime minus the margin, else HOLD (no launch): a
  // supervisor that died long before the reboot is not a reboot death. A missing btime or stamp is refused (fail closed).
  if (typeof btimeS !== 'number' || typeof view.lastWallMs !== 'number' || view.lastWallMs < btimeS * 1000 - M1_MARGIN_S * 1000) return { act: false, why: 'hold-death-before-reboot' };
  const boots = marker?.boots ?? [];
  if (boots.includes(bootNow)) return { act: false, why: 'already-resumed-this-boot' };
  if (boots.length >= AUTO_RESUME_CAP) return { act: false, why: 'auto-resume-cap' };
  return { act: true, why: 'boot-id-change' };
}

// The resume command at the lowest priority (C-NPM-4 exception t1849u: node for RNG runs, box-only, no paid compute).
export function resumeCommand({ node, cli, runDir, cpus }) {
  if (!/^[0-9]+(-[0-9]+)?(,[0-9]+(-[0-9]+)?)*$/.test(String(cpus))) throw new Error(`watchdog: bad --cpus ${cpus}`);
  return ['taskset', '-c', String(cpus), 'nice', '-n', '19', 'ionice', '-c', '3', 'chrt', '-i', '0', node, '--import', join(fileURLToPath(new URL('../..', import.meta.url)), 'tools/ci/entropy-backstop.mjs'), cli, 'resume', '--run-dir', runDir];
}

// L-2: kill(pid, 0) EPERM means the pid exists under another uid: alive. Only ESRCH (or a bad pid) is dead.
export function pidAlive(pid) { if (!Number.isSafeInteger(pid) || pid <= 0) return false; try { process.kill(pid, 0); return true; } catch (e) { return e.code === 'EPERM'; } }

function writeAtomic(path, text) {
  const tmp = `${path}.tmp`; writeFileSync(tmp, text, { mode: 0o600 });
  const fd = openSync(tmp, 'r'); fsyncSync(fd); closeSync(fd); renameSync(tmp, path);
}

// One wake. seams: { readBootId, pidAlive, spawnDetached(argv) }. The marker is written BEFORE the launch, so a
// launch that dies cannot be retried on the same boot (one automatic resume per boot).
export function wake({ runDir, cpus, node = process.execPath, cli, seams, dryRun = false }) {
  const local = join(runDir, 'run');
  const view = eventsView(local);
  let lock = null; try { lock = JSON.parse(readFileSync(join(local, 'LOCK'), 'utf8')); } catch { lock = null; }
  const mpath = join(runDir, MARKER);
  let marker = { boots: [] }; try { marker = JSON.parse(readFileSync(mpath, 'utf8')); } catch { /* none yet */ }
  const bootNow = seams.readBootId();
  const d = decide({ bootNow, btimeS: seams.readBtime ? seams.readBtime() : null, view, lock, pidAlive: seams.pidAlive, marker });
  if (!d.act || dryRun) return { ...d, dryRun, argv: d.act ? resumeCommand({ node, cli, runDir, cpus }) : null };
  const argv = resumeCommand({ node, cli, runDir, cpus });
  mkdirSync(runDir, { recursive: true, mode: 0o700 });
  writeAtomic(mpath, JSON.stringify({ boots: [...(marker.boots ?? []), bootNow] }));
  seams.spawnDetached(argv);
  return { ...d, argv };
}

export function parseArgs(argv) {
  const o = { runDir: null, cpus: null, dryRun: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--run-dir') o.runDir = argv[++i];
    else if (a === '--cpus') o.cpus = argv[++i];
    else if (a === '--dry-run') o.dryRun = true;
    else throw new Error(`watchdog: unknown argument ${a}`);
  }
  if (!o.runDir || !o.runDir.startsWith('/') || !o.cpus) throw new Error('watchdog: --run-dir (absolute) and --cpus are required');
  return o;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const o = parseArgs(process.argv.slice(2));
  const seams = {
    readBootId: () => readFileSync('/proc/sys/kernel/random/boot_id', 'utf8').trim(),
    readBtime: () => { const m = /^btime (\d+)$/m.exec(readFileSync('/proc/stat', 'utf8')); return m ? Number(m[1]) : null; },
    pidAlive,
    spawnDetached: (argv) => { const c = spawn(argv[0], argv.slice(1), { detached: true, stdio: 'ignore' }); c.unref(); },
  };
  const r = wake({ ...o, cli: fileURLToPath(new URL('./a25-8-run.mjs', import.meta.url)), seams });
  process.stdout.write(`${JSON.stringify(r)}\n`);
}
