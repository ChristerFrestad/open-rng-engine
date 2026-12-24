// INJ smoke driver: one fake-helper supervisor session, optional kill at a hook point, optional inject case.
import { readFileSync } from 'node:fs';
import * as E from './a25-8-sup-env.mjs';
const cfg = JSON.parse(readFileSync(process.argv[2], 'utf8'));
const { runSession } = await import('../../verification/harness/a25-8-supervisor.mjs');
const plan = cfg.plan ?? E.a8Plan({ ...(cfg.planShape ?? { M: 3000, N: 2, S: 3, B: 32 }), extra: { fault_injection: true } });
const inj = cfg.inject ? (await import('../hooks/a25-8-inject.mjs')).injectCase(cfg.inject) : null;
let hits = 0;
const kill = cfg.kill ?? null;
if (Number.isInteger(cfg.killAfterMs) && cfg.killAfterMs >= 0) {
  setTimeout(() => { process.kill(process.pid, 'SIGKILL'); }, cfg.killAfterMs);
}
const hook = (point, info) => {
  if (kill && point === kill.point && (kill.part == null || info.part === kill.part)) { hits += 1; if (hits === kill.n) process.kill(process.pid, kill.signal ?? 'SIGKILL'); }
  if (inj) inj.hook(point, info);
};
const patchSeams = (x) => (inj ? inj.patch(x, { runDir: cfg.runDir }) : x);
const r = await runSession({
  plan, runDir: cfg.runDir, mirrorDir: cfg.mirrorDir ?? `${cfg.runDir}/mirror`, key: E.KEY, grant: E.grantView(),
  expect: E.expect(), helperExpect: E.helperExpect(), consumersFor: E.consumersFor, kTests: E.K, binding: E.binding, tickMs: cfg.tickMs ?? 20,
  seams: patchSeams(E.seams({ boot: () => readFileSync(cfg.bootFile, 'utf8').trim(), spawnPart: E.fakeSpawnPart(plan.run_id, { seed: cfg.seed ?? 's', faults: { ...(cfg.faults ?? {}), ...(inj ? inj.faults : {}) } }), hook })),
});
process.stdout.write(JSON.stringify({ status: r.status, why: r.why ?? null, session: r.session }));
