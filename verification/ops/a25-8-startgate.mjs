#!/usr/bin/env node
// A25-8 kRefH / startGate runner. Reads a frozen COUNT root and an INJ root, builds the Rev 2
// reference list under HoQ P4, and prints k_ref, H_ref and the start-gate decision. Keyless
// finalized COUNT history is accepted with an explicit UKJENT disclosure when no MAC receipt is present.
import { readFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFileSync } from 'node:child_process';
import { kRefH, startGate, PREREG_SHA256, SIZING_SHA256, SEGS_SHA256 } from '../harness/a25-8-tk.mjs';
import { buildReferenceList, injectedCause } from '../harness/a25-8-inj.mjs';
import { readEventsFailClosed } from './a25-8-events-read.mjs';

const ROOT = join(fileURLToPath(new URL('.', import.meta.url)), '..', '..');

function gitHead() {
  try { return execFileSync('git', ['rev-parse', 'HEAD'], { cwd: ROOT, encoding: 'utf8' }).trim(); } catch { return null; }
}

function loadClass(root, injFlag) {
  const listPath = join(root, 'reference-list.json');
  if (!existsSync(listPath)) throw new Error(`startgate: missing ${listPath}`);
  const doc = JSON.parse(readFileSync(listPath, 'utf8'));
  const entries = doc.entries ?? [];
  return entries.map((e) => {
    const dir = join(root, e.dir ?? `ex/${String(e.ord).padStart(4, '0')}`);
    const planPath = join(dir, 'plan.json');
    const plan = existsSync(planPath) ? JSON.parse(readFileSync(planPath, 'utf8')) : null;
    const rd = readEventsFailClosed(dir, { key: null, plan });
    if (e.events_sha256 && e.events_sha256 !== rd.events_sha256) throw new Error(`startgate: events_sha256 mismatch ord ${e.ord}`);
    const exec = { kind: e.kind ?? (injFlag ? 'fixture' : 'count'), case: e.case, kill: e.kill };
    const injected = (o) => injectedCause(o, exec);
    const foreign_findings = injFlag ? rd.events.filter((o) => o.kind === 'finding' && !injected(o)).length : 0;
    return {
      run_id: e.run_id, ord: e.ord, events_sha256: rd.events_sha256, events: rd.events,
      mac_chain: rd.mac_chain, disclosure: rd.disclosure,
      injectedCause: injected, foreign_findings,
    };
  });
}

export function runStartGate({ countRoot, injRoot = null, headSha = null } = {}) {
  if (!countRoot) throw new Error('startgate: countRoot required');
  const count = loadClass(countRoot, false);
  if (injRoot && !existsSync(injRoot)) throw new Error(`startgate: --inj-root does not exist: ${injRoot}`);
  const inj = injRoot ? loadClass(injRoot, true) : [];
  const built = buildReferenceList({ count, inj });
  if (built.status !== 'ok') return { status: built.status, why: built.why, finding: true, reference_list: built.reference_list };
  const counted = kRefH({ count, inj });
  const gate = startGate({ k_ref: counted.k_ref, H_ref: counted.H_ref });
  const countMac = count.every((x) => x.mac_chain === 'verified' || x.mac_chain === 'receipt') ? (count.every((x) => x.mac_chain === 'verified') ? 'verified' : 'receipt') : 'UKJENT';
  return {
    status: 'ok',
    k_ref: counted.k_ref, H_ref: counted.H_ref, gate,
    reference_list: built.reference_list,
    disclosure: { count_mac_chain: countMac, inj_mac_chain: inj.length ? (inj.every((x) => x.mac_chain === 'receipt' || x.mac_chain === 'verified') ? 'receipt-or-verified' : 'UKJENT') : null },
    head_sha: headSha ?? gitHead(),
    prereg_sha256: PREREG_SHA256, sizing_sha256: SIZING_SHA256, segs_sha256: SEGS_SHA256,
  };
}

function parseArgs(argv) {
  const o = { countRoot: null, injRoot: null };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i], v = () => { const x = argv[++i]; if (x === undefined) throw new Error(`startgate: ${a} needs a value`); return x; };
    if (a === '--count-root') o.countRoot = v();
    else if (a === '--inj-root') o.injRoot = v();
    else throw new Error(`startgate: unknown argument ${a}`);
  }
  if (!o.countRoot) throw new Error('startgate: --count-root ABS is required');
  return o;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  try {
    const o = parseArgs(process.argv.slice(2));
    const r = runStartGate(o);
    process.stdout.write(`${JSON.stringify(r)}\n`);
    if (r.status !== 'ok') process.exitCode = 2;
  } catch (e) { process.stderr.write(`${e.message}\n`); process.exitCode = 1; }
}
