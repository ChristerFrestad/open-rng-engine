// A25-8 T-K disk budget (TK-DISK, 2026-12-16). Fixes the 2026-12-04 ENOSPC stop: the supervisor keeps every WAL file
// of a one-segment execution after finalize (commitSegment deletes only segment segsDone-2), so a full T-K run needed
// about 1.4 TiB per copy. This module adds, at the launcher level only (no change to the supervisor, the statistics,
// the sampling, the plan math or the frozen sizing):
//   - walBytesForPlan: the exact WAL size an execution will write (per part, per segment: outcomes x outcome_bytes plus
//     one 84-byte record frame per batch of at most B outcomes, as in a25-8-wal.mjs);
//   - checkBudget: the pre-start guard (run-dir + mirror-dir under one byte budget, and free space on each filesystem);
//   - retireWal: after an execution is complete AND finalized (key destroyed), its WAL files in RUN and MIRROR are
//     listed in <root>/wal-retired.jsonl (fsynced first) and then removed. After key-destroyed the WAL MAC chain can no
//     longer be verified by anyone; the WAL size that the metrics use is already in the MACed EVENTS (wal_bytes);
//   - monitorTick: the in-flight emergency check (budget exceeded or free space under the floor).
// Keyless. No clock, no entropy, no network. Nothing here starts or resumes an execution.
import { readdirSync, lstatSync, statSync, statfsSync, existsSync, unlinkSync, openSync, closeSync, fsyncSync, writeSync } from 'node:fs';
import { join, resolve, sep } from 'node:path';
import { HDR_BYTES, TAG_BYTES } from '../harness/a25-8-wal.mjs';

export const GB = 1e9; // decimal gigabytes (a 180 GB budget is 167.6 GiB), the conservative reading of "under 200 GB"
export const DEFAULT_BUDGET_BYTES = 180 * GB;
export const DEFAULT_RESERVE_BYTES = 2 * GB; // events, checkpoints, journals, logs and slack per execution (a finished execution keeps < 2 MB)
export const DEFAULT_FLOOR_BYTES = 1 * GB; // in-flight emergency floor of free space on either filesystem
export const WAL_FRAME_BYTES = HDR_BYTES + TAG_BYTES;
export const RETIRED_FILE = 'wal-retired.jsonl';

export class DiskGuardStop extends Error {
  constructor(why, detail) { super(`DISK-GUARD: ${why}`); this.code = 'DISK-GUARD'; this.why = why; this.detail = detail ?? null; }
}
const bad = (m) => { throw new TypeError(`a25-8-disk: ${m}`); };
const nonNegInt = (v, m) => { if (!Number.isSafeInteger(v) || v < 0) bad(m); return v; };

// Exact WAL bytes an execution writes in ONE copy (RUN or MIRROR). 0 for a WAL-off plan.
export function walBytesForPlan(plan) {
  if (!plan || typeof plan !== 'object') bad('plan required');
  if (plan.wal !== true) return 0;
  if (!Array.isArray(plan.streams) || plan.streams.length === 0) bad('a WAL-on plan needs streams');
  let total = 0;
  for (const s of plan.streams) {
    const B = nonNegInt(plan.wal_batch_outcomes?.[s.id], `wal_batch_outcomes[${s.id}]`);
    if (B === 0) bad('batch size 0');
    const ob = nonNegInt(s.outcome_bytes, 'outcome_bytes');
    if (!Array.isArray(s.segs)) bad('stream segs');
    for (const part of s.segs) for (const n of part) { nonNegInt(n, 'segment length'); total += n * ob + Math.ceil(n / B) * WAL_FRAME_BYTES; }
  }
  if (!Number.isSafeInteger(total)) bad('wal size overflow');
  return total;
}

// Apparent bytes of regular files under dir (symlinks are not followed and count 0). A missing dir is 0.
export function dirBytes(dir) {
  if (!existsSync(dir)) return 0;
  let total = 0; const stack = [dir];
  while (stack.length) {
    const d = stack.pop();
    let names; try { names = readdirSync(d); } catch (e) { if (e && e.code === 'ENOENT') continue; throw e; }
    for (const n of names) {
      const p = join(d, n); let st;
      try { st = lstatSync(p); } catch (e) { if (e && e.code === 'ENOENT') continue; throw e; }
      if (st.isDirectory()) stack.push(p); else if (st.isFile()) total += st.size;
    }
  }
  return total;
}
export function freeBytes(dir, statfs = statfsSync) { const s = statfs(dir); return Number(s.bavail) * Number(s.bsize); }
const inside = (child, parent) => { const c = resolve(child), p = resolve(parent); return c === p || c.startsWith(p + sep); };

// The WAL dirs of execution <ord>: RUN = <exDir>/run/wal (supervisor layout L.wal), MIRROR = <mirExDir>/wal (L.mwal).
export const walDirs = (exDir, mirExDir) => ({ local: join(exDir, 'run', 'wal'), mirror: join(mirExDir, 'wal') });

// Pre-start guard. The budget covers run-dir + mirror-dir together (the mirror is counted even on another drive).
export function checkBudget({ runDir, mirrorDir, plan, exDir, mirExDir, budgetBytes = DEFAULT_BUDGET_BYTES, reserveBytes = DEFAULT_RESERVE_BYTES,
  du = dirBytes, free = (d) => freeBytes(d), dev = (d) => statSync(d).dev }) {
  nonNegInt(budgetBytes, 'budgetBytes'); nonNegInt(reserveBytes, 'reserveBytes');
  const projected = walBytesForPlan(plan);
  const w = walDirs(exDir, mirExDir);
  const needLocal = Math.max(0, projected - du(w.local)), needMirror = Math.max(0, projected - du(w.mirror));
  const used = du(runDir) + (inside(mirrorDir, runDir) ? 0 : du(mirrorDir));
  const sameFs = dev(runDir) === dev(mirrorDir);
  const freeLocal = free(runDir), freeMirror = sameFs ? freeLocal : free(mirrorDir);
  const out = { projected_wal_bytes: projected, need_local: needLocal, need_mirror: needMirror, used_bytes: used, budget_bytes: budgetBytes, reserve_bytes: reserveBytes,
    free_local: freeLocal, free_mirror: freeMirror, same_fs: sameFs };
  if (used + needLocal + needMirror + reserveBytes > budgetBytes) return { ok: false, why: 'budget', ...out };
  if (sameFs ? freeLocal < needLocal + needMirror + reserveBytes : (freeLocal < needLocal + reserveBytes || freeMirror < needMirror + reserveBytes)) return { ok: false, why: 'free-space', ...out };
  return { ok: true, why: null, ...out };
}

// In-flight emergency check (the pre-start guard makes it fire only when something else fills the disk).
export function monitorTick({ runDir, mirrorDir, budgetBytes = DEFAULT_BUDGET_BYTES, floorBytes = DEFAULT_FLOOR_BYTES, du = dirBytes, free = (d) => freeBytes(d) }) {
  const used = du(runDir) + (inside(mirrorDir, runDir) ? 0 : du(mirrorDir));
  const fl = free(runDir), fm = free(mirrorDir);
  const why = used > budgetBytes ? 'budget' : fl < floorBytes ? 'free-space-local' : fm < floorBytes ? 'free-space-mirror' : null;
  return { stop: why !== null, why, used_bytes: used, free_local: fl, free_mirror: fm, budget_bytes: budgetBytes, floor_bytes: floorBytes };
}

function appendSynced(path, line) {
  const fd = openSync(path, 'a', 0o600);
  try { const b = Buffer.from(line, 'utf8'); let o = 0; while (o < b.length) o += writeSync(fd, b, o, b.length - o); fsyncSync(fd); } finally { closeSync(fd); }
}
function syncDir(dir) { const fd = openSync(dir, 'r'); try { fsyncSync(fd); } finally { closeSync(fd); } }

// Retire the WAL of ONE execution that the run CLI reported complete + finalized + key destroyed. Idempotent: a second
// call (a resumed T-K replays finalized executions) finds no files and writes nothing.
export function retireWal({ root, ord, run_id, exDir, mirExDir, result }) {
  if (!(result && result.status === 'complete' && result.finalized === true && result.key_destroyed === true)) bad('retireWal only after complete + finalized + key destroyed');
  const w = walDirs(exDir, mirExDir);
  const files = [];
  for (const [where, d] of [['run', w.local], ['mirror', w.mirror]]) {
    if (!existsSync(d)) continue;
    for (const name of readdirSync(d).sort()) { const st = lstatSync(join(d, name)); if (st.isFile()) files.push({ where, name, bytes: st.size }); }
  }
  if (!files.length) return { retired: 0, bytes: 0 };
  const bytes = files.reduce((a, f) => a + f.bytes, 0);
  appendSynced(join(root, RETIRED_FILE), `${JSON.stringify({ ord, run_id, composition_sha256: result.composition_sha256 ?? null, files, bytes })}
`); // the record first
  for (const f of files) unlinkSync(join(f.where === 'run' ? w.local : w.mirror, f.name));
  for (const d of [w.local, w.mirror]) if (existsSync(d)) syncDir(d);
  return { retired: files.length, bytes };
}
