#!/usr/bin/env node
// A25-8 T-K wall-time PROJECTION (TK-DISK, 2026-12-16). NOT EVIDENCE, NOT COUNTED, NOT T-K. Reads the JSON lines that
// a25-8-tk-smoke.mjs printed on the machine at hand and projects the frozen T-K plan (255 executions, W = 8 parts) on
// that machine: wall time, exposure H (part-hours) against the stop target H_REF_TARGET, and how many extra fill
// rounds the stop rule would need. Every number is an estimate (ANTATT) until the real run reports it.
//
// Model (per entry key, from the smoke rows):
//   wall_ms = a + b * outcomes   (a: fixed cost per execution: spawn, key, finalize; b: wall per outcome with 8 parts)
//   With rows at two or more scales for an entry, a and b are a least-squares fit. With one scale, a = 0 and b =
//   wall/outcomes (an upper bound on b, so wall is over-estimated and fit = 'one-scale').
//   Execution wall = a + b * outcomes(execution). Exposure H of an execution ~ W * b * outcomes / 3.6e6 part-hours
//   (part running time only; the fixed cost is not counted, so H is a lower estimate).
//   The stop rule is exposure-only (H >= H_REF_TARGET and every n_min row met). After the planned queue, a short H
//   is made up with whole fill rounds (same mix), at most MAX_EXTRA_ROUNDS; beyond that the run would end in HOLD.
// W is frozen at 8 (W_PARTS): more CPU threads than 8 + overhead do not shorten T-K; they keep the parts on own cores.
//
//   node verification/ops/a25-8-tk-project.mjs --smoke ABS_FILE.jsonl
import { readFileSync } from 'node:fs';
import { isAbsolute } from 'node:path';
import { fileURLToPath } from 'node:url';
import { W_PARTS, H_REF_TARGET } from '../harness/a25-8-tk.mjs';
import { materialize, loadKTests } from './a25-8-tk-launch.mjs';

export const PROJECTION_LABEL = 'PROJECTION (estimate, not evidence, not counted, not T-K)';
export const MAX_EXTRA_ROUNDS = 3;
const fail = (m) => { throw new Error(`a25-8-tk-project: ${m}`); };
const outcomesOf = (plan) => { let n = 0; for (const s of plan.streams) for (const part of s.segs) for (const k of part) n += k; return n; };

export function fitEntries(rows) {
  const by = new Map();
  for (const r of rows) {
    if (r.label !== 'SMOKE (not evidence, not counted, not T-K)') fail(`row without the smoke label: ${r.entry}`);
    if (r.finalized !== true) fail(`smoke row not finalized: ${r.entry}`);
    if (!(r.outcomes > 0) || !(r.wall_ms > 0)) fail(`bad smoke row: ${r.entry}`);
    if (!by.has(r.entry)) by.set(r.entry, []);
    by.get(r.entry).push(r);
  }
  const fit = {};
  for (const [k, rs] of by) {
    const xs = rs.map((r) => r.outcomes), ys = rs.map((r) => r.wall_ms);
    const distinct = new Set(xs).size;
    if (distinct >= 2) {
      const n = xs.length, mx = xs.reduce((a, b) => a + b, 0) / n, my = ys.reduce((a, b) => a + b, 0) / n;
      let sxy = 0, sxx = 0; for (let i = 0; i < n; i++) { sxy += (xs[i] - mx) * (ys[i] - my); sxx += (xs[i] - mx) ** 2; }
      let b = sxy / sxx, a = my - b * mx;
      if (!(b > 0)) { b = Math.max(...ys.map((y, i) => y / xs[i])); a = 0; fit[k] = { a, b, fit: 'fallback-upper' }; continue; }
      if (a < 0) a = 0;
      fit[k] = { a, b, fit: 'two-scale' };
    } else fit[k] = { a: 0, b: Math.max(...ys.map((y, i) => y / xs[i])), fit: 'one-scale' };
  }
  return fit;
}

export function projectTk({ fit, executions, w = W_PARTS, hTarget = H_REF_TARGET, maxExtra = MAX_EXTRA_ROUNDS }) {
  const missing = [...new Set(executions.map((x) => x.entry).filter((k) => !fit[k]))];
  if (missing.length) fail(`no smoke rows for: ${missing.join(', ')}`);
  const one = (x) => { const f = fit[x.entry], n = outcomesOf(x.plan); return { wall_ms: f.a + f.b * n, h: (w * f.b * n) / 3.6e6 }; };
  const sum = (xs) => xs.reduce((acc, x) => { const o = one(x); return { wall_ms: acc.wall_ms + o.wall_ms, h: acc.h + o.h }; }, { wall_ms: 0, h: 0 });
  const planned = sum(executions);
  const fillRound = sum(executions.filter((x) => x.kind === 'fill'));
  let wall_ms = planned.wall_ms, h = planned.h, extra = 0;
  while (h < hTarget && extra < maxExtra && fillRound.h > 0) { extra += 1; wall_ms += fillRound.wall_ms; h += fillRound.h; }
  return {
    label: PROJECTION_LABEL, w_parts: w, executions: executions.length, h_target: hTarget,
    planned: { wall_h: planned.wall_ms / 3.6e6, h_part_hours: planned.h },
    fill_round: { wall_h: fillRound.wall_ms / 3.6e6, h_part_hours: fillRound.h },
    extra_fill_rounds: extra, total_wall_h: wall_ms / 3.6e6, total_h_part_hours: h,
    stop_h_met: h >= hTarget, hold_risk: h < hTarget,
    fits: Object.fromEntries(Object.entries(fit).map(([k, f]) => [k, f.fit])),
    note: 'Excludes pauses, reboots, resumes, n_min shortfalls and pair re-runs; the n_min rows are not projected.',
  };
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  try {
    const i = process.argv.indexOf('--smoke'); const f = i > 0 ? process.argv[i + 1] : null;
    if (!f || !isAbsolute(f) || process.argv.length !== 4) fail('usage: --smoke ABS_FILE.jsonl');
    const rows = readFileSync(f, 'utf8').split('\n').filter((l) => l.trim().startsWith('{')).map((l) => JSON.parse(l));
    const m = materialize(loadKTests());
    process.stdout.write(`${JSON.stringify(projectTk({ fit: fitEntries(rows), executions: m.tk.executions }), null, 2)}\n`);
  } catch (e) { process.stderr.write(`${e.message}\n`); process.exitCode = 1; }
}
