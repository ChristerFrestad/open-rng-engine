// A25-8 build test fixture: one supervisor session in its own process, so a test can kill -9 it at a hook point and
// "reboot" it by changing the boot_id file. Test-only; never evidence. Config: argv[2] = JSON file.
import { readFileSync, existsSync, writeFileSync } from 'node:fs';
import * as E from './a25-8-sup-env.mjs';
const cfg = JSON.parse(readFileSync(process.argv[2], 'utf8'));
const { runSession, supervisorSigterm } = await import(cfg.supPath ?? '../../verification/harness/a25-8-supervisor.mjs'); // supPath: a kill-mutant copy
const plan = E.a8Plan({ ...(cfg.plan ?? {}), extra: { fault_injection: true } });
const inj = cfg.inject ? (await import('../hooks/a25-8-inject.mjs')).injectCase(cfg.inject) : null; // O-7 (T-PATH: fault_injection plan only)
const SP = cfg.realRss ? await import('../../verification/harness/a25-8-seams-prod.mjs') : null; // the driver always loads the injection hook (T-PATH)
let hits = 0; let ctxRef = null;
const kill = cfg.kill ?? null;
const hook = (point, info) => {
  if (kill && point === kill.point && (kill.part == null || info.part === kill.part)) { hits += 1; if (hits === kill.n) process.kill(process.pid, kill.signal ?? 'SIGKILL'); }
  if (inj) inj.hook(point, info);
  if (cfg.ctlAt && point === cfg.ctlAt.point) { hits += 1; if (hits === cfg.ctlAt.n && !existsSync(cfg.ctlAt.file)) writeFileSync(cfg.ctlAt.file, JSON.stringify(cfg.ctlAt.req)); }
};
const oomFile = cfg.oomFile ?? null;
// M-B: cfg.oomCountFile holds the absolute cgroup oom_kill count ("unknown" or absent file = null).
const oomCount = () => { if (!cfg.oomCountFile) return 0; if (!existsSync(cfg.oomCountFile)) return null; const t = readFileSync(cfg.oomCountFile, 'utf8').trim(); return /^\d+$/.test(t) ? Number(t) : null; };
process.on('SIGTERM', () => { const code = ctxRef ? supervisorSigterm(ctxRef) : null; if (code === null) { process.removeAllListeners('SIGTERM'); process.kill(process.pid, 'SIGTERM'); } else process.exit(code); });
const patchSeams = (x) => { let y = inj ? inj.patch(x, { runDir: cfg.runDir }) : x; if (SP) y = { ...y, rss: SP.rss, heap: SP.heap }; return y; };
const r = await runSession({ plan, runDir: cfg.runDir, mirrorDir: `${cfg.runDir}/mirror`, key: E.KEY, grant: E.grantView(), expect: E.expect(), helperExpect: E.helperExpect(), consumersFor: E.consumersFor, kTests: E.K, binding: cfg.binding ?? E.binding, tickMs: cfg.tickMs ?? 20,
  onCtx: (c) => { ctxRef = c; },
  seams: patchSeams(E.seams({ boot: () => readFileSync(cfg.bootFile, 'utf8').trim(), spawnPart: E.fakeSpawnPart(plan.run_id, { seed: cfg.seed ?? 's', faults: { ...(cfg.faults ?? {}), ...(inj ? inj.faults : {}) } }), hook, ...(cfg.btime ? { btime: cfg.btime } : {}), oom: () => (oomFile && existsSync(oomFile) ? 1 : 0), oomCount })) });
process.stdout.write(JSON.stringify({ status: r.status, why: r.why ?? null, session: r.session, ...(SP ? { vmhwm_kb: SP.rss().vmhwm_kb } : {}) }));
