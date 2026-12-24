#!/usr/bin/env node
// A25-8 run CLI (t1849u build). Commands: start | resume | status | stop | lift.
//   start/resume: the ONLY production binding of the supervisor seams (SEC-PAUSE-3) and of the key and grant. They
//     run inside withEvidenceGrant (backstop preload + assertEvidenceRunReady + grant), so they refuse while the
//     harness is NOT-READY. The key is drawn by a25-8-key evidenceRunKey (round 2). Nothing here starts T-K.
//   status: keyless summary of the newest EVENTS file (advisory, no MAC check).
//   stop:   writes ctl/stop-<n>.json {target_role, reason, part}; the supervisor writes the MACed operator-stop line,
//           then signals (N2/N6). reason must be one of STOP_REASONS.
//   lift:   writes ctl/lift-<n>.json {ruling_path, ruling_sha256, clock_gap_seqs}; the supervisor checks F3.
import { readFileSync, writeFileSync, renameSync, existsSync, readdirSync, mkdirSync, openSync, writeSync, fsyncSync, closeSync, linkSync, unlinkSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { STOP_REASONS } from '../harness/a25-8-stop-decision.mjs';
import { eventsView } from './a25-8-resume-watchdog.mjs';
import { closeOutState, keyFileState, tmpName, cleanStaleTmp, recordKeylessHold } from './a25-8-closeout.mjs';
import { EventsError } from '../harness/a25-8-events.mjs';
import { writeMacVerifyReceipt } from './a25-8-events-read.mjs';
import { acquireRunLock, layout } from '../harness/a25-8-supervisor.mjs';
import { processWitness } from './a25-8-witness.mjs';
// E-R18-3 (4): one VM-pause witness thread per process (unref'd), started before the first session so it sees its pauses.
const WIT = () => processWitness();
// The K-b key path (same as a25-8-key.mjs keyPath; that module is loaded lazily with the grant).
export const keyPathOf = (runDir, run_id) => join(runDir, 'keys', `${run_id}.key`);

export function parseArgs(argv) {
  const [cmd, ...rest] = argv;
  if (!['start', 'resume', 'status', 'stop', 'lift'].includes(cmd)) throw new Error(`a25-8-run: unknown command ${cmd}`);
  const o = { cmd, runDir: null, mirrorDir: null, plan: null, role: null, reason: null, part: null, ruling: null, seqs: null };
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i], v = () => { const x = rest[++i]; if (x === undefined) throw new Error(`a25-8-run: ${a} needs a value`); return x; };
    if (a === '--run-dir') o.runDir = v(); else if (a === '--mirror-dir') o.mirrorDir = v(); else if (a === '--plan') o.plan = v(); else if (a === '--role') o.role = v(); else if (a === '--reason') o.reason = v();
    else if (a === '--part') o.part = v(); else if (a === '--ruling') o.ruling = v(); else if (a === '--seqs') o.seqs = v().split(',').map(Number);
    else throw new Error(`a25-8-run: unknown argument ${a}`);
  }
  if (!o.runDir || !o.runDir.startsWith('/')) throw new Error('a25-8-run: --run-dir must be absolute');
  if (cmd === 'stop' && (!['supervisor', 'helper'].includes(o.role) || !STOP_REASONS.includes(o.reason) || (o.role === 'helper' && !o.part))) throw new Error(`a25-8-run: stop needs --role supervisor|helper, --reason ${STOP_REASONS.join('|')} and --part for a helper`);
  if (cmd === 'lift' && (!o.ruling || !o.ruling.startsWith('/') || !Array.isArray(o.seqs) || o.seqs.some((x) => !Number.isSafeInteger(x)))) throw new Error('a25-8-run: lift needs --ruling /abs/path and --seqs n,n');
  if (cmd === 'start' && (!o.plan || !o.mirrorDir)) throw new Error('a25-8-run: start needs --plan and --mirror-dir');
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

// ---- production binding (round 2, O-2; CoS ruling 20:53) ----
// start: guard (preload + assertEvidenceRunReady, refused while NOT-READY) -> grant -> evidenceRunKey(g) (the ONLY
// draw, single-shot) -> K-b file -> run config -> prodSeams(realSpawnPart, cgroup oom counter) -> runSession.
// resume: same guard and grant, reads the K-b file (never draws). complete: final verify (readFinalState), the
// composition record, then the key file is destroyed (K1/K2). The key is never printed, logged or put in env/argv.
const MARK = Symbol.for('open-rng-engine/entropy-backstop/v1');
export async function withEvidenceGrant(fn) {
  const desc = Object.getOwnPropertyDescriptor(globalThis, MARK);
  const ev = desc && !desc.writable && !desc.configurable && desc.value && desc.value.evidence;
  if (!ev || typeof ev.open !== 'function' || typeof ev.close !== 'function') throw new Error('a25-8-run: refused without the entropy-backstop preload (G-45)');
  const { assertEvidenceRunReady } = await import('../harness/evidence-entry.mjs');
  assertEvidenceRunReady(); // refused while the harness is NOT-READY (rule 18)
  const g = await ev.open(); // the backstop re-runs the guard itself
  try { return await fn(g); } finally { ev.close(g); }
}
export const runConfigPath = (runDir) => join(runDir, 'a25-8-run.json');

export async function prodDeps() {
  const K = await import('../harness/a25-8-key.mjs');
  const SL = await import('../harness/stream-launcher.mjs');
  const RP = await import('../harness/run-plan.mjs');
  const SP = await import('../harness/a25-8-seams-prod.mjs');
  const SUP = await import('../harness/a25-8-supervisor.mjs');
  return {
    withGrant: withEvidenceGrant, bootId: SP.readBootId, drawKey: K.evidenceRunKey, writeKey: K.writeKeyFile, readKey: K.readKeyFile, destroyKey: K.destroyKeyFile,
    grantView: SL.liveGrant, runSession: SUP.runSession, readFinalState: SUP.readFinalState, supervisorSigterm: SUP.supervisorSigterm,
    bind: (plan, runDir) => {
      const clone = SL.pinnedCloneState(RP.ROOT, plan.pinned ?? null);
      if (!clone.ok) throw new Error(`a25-8-run: evidence refused (D22-5): ${clone.why.join('; ')}`);
      const b = RP.bindings(RP.ROOT); const manifest = SL.writeHelperManifest(join(runDir, 'run'));
      const bsha = b.files['tools/ci/entropy-backstop.mjs'];
      return { binding: { head: clone.head, tree: clone.tree, node_version: b.node_version, node_binary_sha256: b.node_binary_sha256, src_digest: b.src_digest, preload_sha256: bsha, manifest_sha256: manifest.sha256 },
        expect: { src: RP.srcManifest(RP.ROOT) }, helperExpect: { ...RP.HELPER_PLAN, backstop_sha256: bsha, manifest_sha256: manifest.sha256 },
        kTests: RP.loadKTests(RP.ROOT), consumersFor: (st) => SL.streamConsumers(st), seams: SP.prodSeams({ spawnPart: SL.realSpawnPart(plan, manifest), oomKillDelta: SP.oomKillCounter(), pauseWitness: WIT().witness }) };
    },
  };
}

export async function startOrResume(o, deps = null) {
  const d = deps ?? await prodDeps();
  return d.withGrant(async (g) => {
    let cfg;
    if (o.cmd === 'start') {
      if (existsSync(runConfigPath(o.runDir))) throw new Error('a25-8-run: run exists; use resume');
      if (!o.mirrorDir || !o.mirrorDir.startsWith('/') || o.mirrorDir === o.runDir || o.mirrorDir.startsWith(`${o.runDir}/`)) throw new Error('a25-8-run: --mirror-dir must be absolute and outside --run-dir');
      // CoS 16:52 (refuse-only seam accepted on this condition): the launch record logs that OPEN_RNG_FORCE_NOT_READY is unset.
      // Any defined value (even a harmless '0') is refused at start, so a recorded run never had the seam present.
      if (process.env.OPEN_RNG_FORCE_NOT_READY !== undefined) throw new Error('a25-8-run: OPEN_RNG_FORCE_NOT_READY must be unset at start (refuse-only test seam)');
      const bytes = readFileSync(o.plan); cfg = { plan_path: o.plan, plan_sha256: createHash('sha256').update(bytes).digest('hex'), mirror_dir: o.mirrorDir, force_not_ready_env: 'unset' };
    } else cfg = JSON.parse(readFileSync(runConfigPath(o.runDir), 'utf8'));
    const pbytes = readFileSync(cfg.plan_path);
    if (createHash('sha256').update(pbytes).digest('hex') !== cfg.plan_sha256) throw new Error('a25-8-run: plan file changed since start');
    const plan = JSON.parse(pbytes.toString('utf8'));
    mkdirSync(join(o.runDir, 'run'), { recursive: true, mode: 0o700 });
    let key;
    if (o.cmd === 'start') { key = d.drawKey(g); d.writeKey(o.runDir, plan.run_id, key); writeFileSync(runConfigPath(o.runDir), JSON.stringify(cfg), { flag: 'wx', mode: 0o600 }); }
    else {
      // TKL-5 + L-R4-1 + M-R5-1: a keyless close-out check before any key read, under the T-RES run lock (L-R5-3). A
      // finalized run (keyless view: signed-not-reverified, or intent + unsigned marker, written here when due) has
      // nothing to do, and is never reported as "signed"; a named state is a keyless HOLD, never a raw ENOENT.
      const boot = d.bootId ? d.bootId() : readFileSync('/proc/sys/kernel/random/boot_id', 'utf8').trim();
      const lk = acquireRunLock(layout(o.runDir, cfg.mirror_dir).lock, boot);
      if (!lk.ok) return { status: 'refused', why: lk.why, keyless: true };
      let co;
      try { co = closeOutState(o.runDir, keyPathOf(o.runDir, plan.run_id), { mirrorDir: cfg.mirror_dir, run_id: plan.run_id }); } finally { lk.unlock(); }
      if (co.state === 'finalized') {
        const cp = join(o.runDir, 'run', 'composition.json');
        return { status: 'complete', finalized: true, key_destroyed: true, close_out: co.form, signoff: co.signoff, ...(co.observed ? { observed: co.observed } : {}), composition_sha256: createHash('sha256').update(readFileSync(cp)).digest('hex') };
      }
      if (co.state === 'hold') return { status: 'hold', why: co.why, detail: co.detail ?? null, keyless: true };
      key = d.readKey(o.runDir, plan.run_id); // resume never draws
    }
    try {
      const b = d.bind(plan, o.runDir);
      let ctxRef = null;
      // Do not process.exit here: that skips withEvidenceGrant's finally (G-60) and the caller's cleanup. Ack, set the
      // handled-SIGTERM exit code, and let runSession return so the grant closes and the launcher can record the stop.
      const onTerm = () => { const code = ctxRef ? d.supervisorSigterm(ctxRef) : null; if (code !== null) process.exitCode = code; };
      process.on('SIGTERM', onTerm);
      // K1/K2 + M-C (CoS 23:35): finalize is passed on EVERY session, so a run that completed (or whose finalize failed)
      // is finalized by the next resume. The composition write is idempotent: an existing composition.json must be
      // byte-identical to the recomputed one (else the finalize throws: HOLD finalize-failed); a new one is written to a
      // temp file, fsynced and linked into place (never overwritten).
      // TKL-5 (CoS 00:22): the finalize steps, run by the supervisor in order: compose -> (signed intent) -> destroy
      // -> (signed key-destroyed). d.finalizeStep is a test-only kill point (absent in prodDeps).
      const compPath = join(o.runDir, 'run', 'composition.json');
      const finalize = {
        compose: async () => {
          const st = await d.readFinalState({ plan, runDir: o.runDir, mirrorDir: cfg.mirror_dir, key, binding: b.binding, fsync: b.seams.fsync, consumersFor: b.consumersFor, kTests: b.kTests });
          // Pre-destroy MAC verification receipt: written and fsynced while the key is still intact, so the
          // MAC chain stays auditable after per-run keys are destroyed. Fail-closed on any MAC/format break.
          writeMacVerifyReceipt({ runDir: o.runDir, mirrorDir: cfg.mirror_dir, key, plan, replace: true });
          const comp = Buffer.from(JSON.stringify({ run_id: plan.run_id, plan_digest: plan.plan_digest, parts: Object.fromEntries(Object.entries(st).map(([k, v]) => [k, { k: v.k, d: v.d ?? null }])) }));
          writeCompositionOnce(compPath, comp);
          return { composition_sha256: createHash('sha256').update(comp).digest('hex') };
        },
        keyId: () => { const ks = keyFileState(keyPathOf(o.runDir, plan.run_id)); if (ks.state !== 'intact') throw new Error(`key file ${ks.state}${ks.nlink > 1 ? ` (${ks.nlink} hard links)` : ''} before the intent`); return { dev: ks.dev, ino: ks.ino }; },
        destroy: (onStep) => d.destroyKey(o.runDir, plan.run_id, onStep),
        step: (p) => d.finalizeStep?.(p),
      };
      // obs-1 (CONTROL-RESULT-6): a log that fails verification at session start (key intact) is a named HOLD, not a raw
      // throw: nothing was written by the session, the key is kept, run/keyless-hold.json makes it terminal.
      const named = (e) => {
        if (!(e instanceof EventsError) || !e.atRead) throw e;
        const why = /^mac/.test(e.why) ? 'events-mac-invalid' : 'events-invalid';
        recordKeylessHold(o.runDir, why, e.why, 'intact');
        return { status: 'hold', why, detail: e.why, keyless: true };
      };
      let r;
      try {
        r = await d.runSession({ plan, runDir: o.runDir, mirrorDir: cfg.mirror_dir, key, grant: d.grantView(g), ...b, finalize, onCtx: (c) => { ctxRef = c; } });
        if (r.status === 'finalized') {
          // Close-out lines are appended after the compose-time receipt; refresh it while the key is still in memory.
          writeMacVerifyReceipt({ runDir: o.runDir, mirrorDir: cfg.mirror_dir, key, plan, replace: true });
          return { status: 'complete', session: r.session, finalized: true, key_destroyed: true, composition_sha256: r.composition_sha256 };
        }
        if (r.status === 'complete') {
          const f = await d.runSession({ plan, runDir: o.runDir, mirrorDir: cfg.mirror_dir, key, grant: d.grantView(g), ...b, finalize, onCtx: (c) => { ctxRef = c; } });
          if (f.status === 'finalized') writeMacVerifyReceipt({ runDir: o.runDir, mirrorDir: cfg.mirror_dir, key, plan, replace: true });
          return { status: r.status, session: r.session, finalized: f.status === 'finalized', key_destroyed: f.status === 'finalized', composition_sha256: f.composition_sha256 ?? null, ...(f.status === 'finalized' ? {} : { why: f.why ?? null }) };
        }
        return { status: r.status, why: r.status === 'stopped' ? (r.why ?? 'operator-stop') : (r.why ?? null), session: r.session ?? null };
      } catch (e) { return named(e); }
      finally { process.removeListener('SIGTERM', onTerm); }
    } finally { key.fill(0); }
  });
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const o = parseArgs(process.argv.slice(2));
  const out = (x) => process.stdout.write(`${JSON.stringify(x)}\n`);
  if (o.cmd === 'status') out(status(o));
  else if (o.cmd === 'stop') out({ request: requestStop(o) });
  else if (o.cmd === 'lift') out({ request: requestLift(o) });
  else startOrResume(o).then((x) => { out(x); if (x && x.status === 'stopped' && (process.exitCode == null || process.exitCode === 0)) process.exitCode = 143; }, (e) => { process.stderr.write(`${e.message}\n`); process.exitCode = 1; });
}

// M-C: write once, or verify byte-identity of the existing file (a different file is refused, never overwritten).
export function writeCompositionOnce(path, bytes) {
  if (existsSync(path)) {
    if (!Buffer.from(readFileSync(path)).equals(bytes)) throw new Error('composition.json differs from the recomputed composition');
    return 'existing';
  }
  cleanStaleTmp(path); // L-R4-2: under the run lock (finalize runs inside the session)
  const tmp = tmpName(path);
  const fd = openSync(tmp, 'wx', 0o600);
  try { writeSync(fd, bytes); fsyncSync(fd); } finally { closeSync(fd); }
  try { linkSync(tmp, path); } finally { unlinkSync(tmp); }
  const dfd = openSync(dirname(path), 'r'); try { fsyncSync(dfd); } finally { closeSync(dfd); }
  return 'written';
}
