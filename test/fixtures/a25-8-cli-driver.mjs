// A25-8 TKL-5 test fixture: one run CLI invocation (startOrResume, fake helper, injected grant) in its own process, so a
// test can SIGKILL it at a finalize step (cfg.killAt in FINALIZE_STEPS). Test-only; prodDeps has no finalizeStep.
import { readFileSync } from 'node:fs';
import * as E from './a25-8-sup-env.mjs';
import { evidenceRunKey, writeKeyFile, readKeyFile, destroyKeyFile } from '../../verification/harness/a25-8-key.mjs';
import * as SUP from '../../verification/harness/a25-8-supervisor.mjs';
import { startOrResume } from '../../verification/ops/a25-8-run.mjs';

const cfg = JSON.parse(process.argv[2]);
const plan = JSON.parse(readFileSync(cfg.planPath, 'utf8'));
const deps = {
  withGrant: async (fn) => fn({ open: true, n: 1 }),
  drawKey: (g) => Buffer.from(evidenceRunKey(g, { env: {}, ev: { token: () => `tok-cli-${cfg.tag}` } })),
  writeKey: writeKeyFile, readKey: readKeyFile, destroyKey: destroyKeyFile,
  grantView: () => E.grantView(), runSession: async (o) => SUP.runSession({ ...o, ...(cfg.noFinalize ? { finalize: undefined } : {}), tickMs: 20 }),
  readFinalState: SUP.readFinalState, supervisorSigterm: SUP.supervisorSigterm, bootId: () => 'boot-1',
  bind: () => ({ binding: E.binding, expect: E.expect(), helperExpect: E.helperExpect(), kTests: E.K, consumersFor: E.consumersFor, seams: E.seams({ spawnPart: E.fakeSpawnPart(plan.run_id) }) }),
  finalizeStep: (p) => { if (p === cfg.killAt) process.kill(process.pid, 'SIGKILL'); },
};
const r = await startOrResume({ cmd: cfg.cmd, runDir: cfg.runDir, mirrorDir: cfg.mirrorDir, plan: cfg.planPath }, deps);
process.stdout.write(JSON.stringify(r));
