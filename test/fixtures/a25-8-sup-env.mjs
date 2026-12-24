// A25-8 build test support: a supervisor session over the deterministic r-g64 fake helper. Test-only (never evidence):
// seams are explicit test functions, the key is a fixed label hash, the grant is the r-g64 test grant view.
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { fdatasyncSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import * as P from '../../verification/harness/run-plan.mjs';
import * as L from '../../verification/harness/stream-launcher.mjs';
import { splitSegments, TIMING, a8PlanDigest } from '../../verification/harness/a25-8-supervisor.mjs';

export const ROOT = fileURLToPath(new URL('../..', import.meta.url));
export const FAKE = join(ROOT, 'test/fixtures/r-g64-fake-helper.mjs');
export const K = P.loadKTests(ROOT);
export const KEY = createHash('sha256').update('a25-8 test K_run, not a secret').digest(); // 32 B K_run; K_mac/K_enc/K_nonce by HKDF (K3)
export const BS_SHA = createHash('sha256').update(readFileSync(join(ROOT, 'tools/ci/entropy-backstop.mjs'))).digest('hex');
const MARKED = () => globalThis[Symbol.for('open-rng-engine/entropy-backstop/v1')]?.evidence ?? null;
const SPAWNED = new WeakMap();
let tokenSeq = 0;
export const grantView = (base = 'grant-1@test') => ({ base, live: () => true, next: () => `${base}#${process.pid}.${++tokenSeq}`,
  proof: (c) => (MARKED() ? MARKED().childProof(c) : { pid: c.pid, preload_sha256: BS_SHA, token: SPAWNED.get(c), mtime_ms: Date.now() }) });
export function fakeSpawnPart(run_id, { seed = 's', faults = {} } = {}) {
  let n = 0;
  return (stream, j, calls, token, info) => {
    n += 1;
    const fault = faults[n] ?? 'none';
    // L-R3-4: 'heap-oom' runs the fake helper under a 16 MB V8 old space (the helper's own heap limit, v8_old_space_mb_helper).
    const c = spawn(process.execPath, [...(fault === 'heap-oom' ? ['--max-old-space-size=16'] : []), FAKE, '--run', run_id, '--stream', stream.id, '--rep', stream.rep, '--j', String(j), '--calls', String(calls), '--off', String(info.from), '--seed', seed, '--fault', fault, '--grant', String(token)],
      { env: { ...process.env, ENTROPY_BACKSTOP_GRANT: String(token) }, stdio: ['ignore', 'ignore', 'inherit', 'pipe'] });
    SPAWNED.set(c, token); return c;
  };
}
// An A25-8 plan over buildPlan: one stream (rep), N parts, S segments per part, batch B.
export function a8Plan({ run_id = 'a8t', rep = 'randomInt/chi2/min-0-max-2', M = 4000, N = 2, S = 3, B = 64, wal = true, workers = 2, counted = false, extra = {} } = {}) {
  const base = P.buildPlan({ runId: run_id, M: { [rep]: M }, N });
  const s = base.streams[0];
  const stream = { ...s, segs: s.parts.map((n) => splitSegments(n, s.L, S)) };
  const p = { run_id, base_plan_digest: P.planDigest(base), counted, fault_injection: false, wal, workers, v8_old_space_mb_helper: 256, v8_old_space_mb_parent: 1024,
    heap_gate_frac: 0.9, rss_bound_bytes: 2 ** 40, operator_stop_window_s: 300, wal_batch_outcomes: { [s.id]: B }, ...TIMING, helper: P.HELPER_PLAN, streams: [stream], ...extra };
  return { ...p, plan_digest: a8PlanDigest(p) };
}
export function seams({ boot = () => 'boot-1', fsync = (fd) => fdatasyncSync(fd), spawnPart, oom = () => 0, oomCount = () => 0, mono = () => process.hrtime.bigint(), wall = () => Date.now(), hook, btime = 1700000000, pauseWitness = (a, b) => Number((BigInt(b) - BigInt(a)) / 1000000n) } = {}) {
  const o = { readBootId: boot, readBtime: () => btime, monoNs: mono, wallMs: wall, fsync, spawnPart, oomKillDelta: oom, oomKillCount: oomCount, rss: () => ({ vmrss_kb: 1000, vmhwm_kb: 1000 }), heap: () => ({ used_heap_size: 1, heap_size_limit: 100 }) };
  if (hook) o.hook = hook;
  // E-R18-3 (4): the fake clock jumps are VM pauses by construction, so the default witness confirms the whole gap; a test
  // passes pauseWitness: () => 0 (a stall) or null (no witness seam: fail-closed, every gap a stall).
  if (pauseWitness) o.pauseWitness = pauseWitness;
  return o;
}
export const helperExpect = () => ({ ...P.HELPER_PLAN, backstop_sha256: BS_SHA, manifest_sha256: null });
export const expect = () => ({ src: P.srcManifest(ROOT) });
export const consumersFor = (stream) => L.streamConsumers(stream);
export const binding = { head: 'test', tree: 'test', node_version: process.version };
