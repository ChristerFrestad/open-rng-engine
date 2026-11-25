// A25-8 T-L / T-STRIKE / T-NP checks on the prereg text, the report template and a rendered report
// (r8 §1 T-STRIKE; e5 J3 T-L and T-NP; e5 J4 placeholders and L-TQ-POWER; e5.1 K2 prereg value).
// Pure: no imports, no I/O. Returns a list of failures; an empty list is a pass.
export const VERBATIM = Object.freeze({
  'R123(1)': "A stream that is not counted or ends in HOLD is reported as NOT-PASSED for each of its entries. It is never dropped and never shown as a pass. It is not a rule-9 flag, because it carries no statistic, but it blocks any RC or G-PH1 claim that relies on that entry until a re-run under a new pre-registration, with no best-of (R118-CONCUR a).",
  'R123b-clarification': "'re-run under a new prereg' means a separate, freshly pre-registered experiment with fresh streams and its own multiple-testing accounting. It is never pooled with or substituted for the voided result (no best-of), and the original NOT-PASSED or VOID stays in the record.",
  'L-TQ-POWER': "The consistency trigger has low power when T-K/dry-run exposure is small relative to a counted run (Quant §6, fa805e3d); every HOLD is nevertheless NOT-PASSED, blocks RC for its entry and receives an S-3 cause finding (CPO DECISIONS a42d4440).",
});
// e5 J3: the pinned conditional-rate list. M-A8-150 anchor.
export const CONDITIONAL = Object.freeze([/conditional on counted/i, /among counted/i, /of counted streams/i, /P\(\s*flag\s*\|\s*counted\s*\)/i]);
const RATE_LINE = /\b(rate|fraction|proportion|share|%)\b/i;
// e5 J3: no q threshold rule in any form.
export const Q_RULE = Object.freeze([/1\/64/, /\bq\s*(>=|<=|>|<|≥|≤)\s*\d/]);
// r8 §1 T-STRIKE: redraw words are allowed only inside a quoted superseded-text block.
// e1: "zero discards" too (the phrase is "zero consumed-outcome discards").
export const STRIKE = Object.freeze([/redraw/i, /re-draw/i, /restart-0/i, /restart from 0/i, /re-run/i, /zero discards/i]);
export const PLACEHOLDERS = Object.freeze(['TQ-REF (pending T-K)', 'HoQ-LAMBDA-MAX (pending T-K)']);

// A quoted superseded-text block is a run of lines starting with '>' directly after a line '> SUPERSEDED TEXT (quoted):'.
function splitQuoted(text) {
  const out = []; let inQ = false;
  for (const line of text.split('\n')) {
    if (/^> SUPERSEDED TEXT \(quoted\):/.test(line)) { inQ = true; continue; }
    if (inQ && line.startsWith('>')) continue;
    inQ = false; out.push(line);
  }
  return out;
}

// kind: 'prereg' | 'template'. atGo: true at the GO check (placeholders must be gone; reference shas must match).
// refs: at GO, [{ path, sha_pinned, sha_actual }] for the frozen T-Q reference EVENTS list.
export function lintText(text, { kind, atGo = false, refs = [] } = {}) {
  const f = [];
  const lines = splitQuoted(String(text));
  const live = lines.join('\n');
  for (const [i, l] of lines.entries()) {
    for (const re of CONDITIONAL) if (re.test(l)) f.push(`T-L conditional-rate line ${i + 1}`);
    if (/\/\s*counted/i.test(l) && RATE_LINE.test(l)) f.push(`T-L '/ counted' rate line ${i + 1}`);
    for (const re of Q_RULE) if (re.test(l)) f.push(`T-L q-threshold line ${i + 1}`);
    // OPEN (raised with HoQ/Sec): R123(1) and the R123b clarification, which T-L requires verbatim, contain 're-run',
    // which r8 §1 T-STRIKE allows only inside a quoted superseded block. Provisionally, only those exact quotes are
    // exempt; any other 're-run' still fails. Pending a ruling.
    const stripped = Object.values(VERBATIM).reduce((s, v) => s.split(v).join(''), l);
    for (const re of STRIKE) if (re.test(stripped)) f.push(`T-STRIKE line ${i + 1}`);
  }
  for (const [k, v] of Object.entries(VERBATIM)) if (!live.includes(v)) f.push(`T-L verbatim missing: ${k}`);
  if (kind === 'prereg' && !/operator_stop_window_s\s*=\s*300\b/.test(live)) f.push('T-L prereg value missing: operator_stop_window_s = 300');
  if (atGo) {
    for (const p of PLACEHOLDERS) if (live.includes(p)) f.push(`T-L placeholder at GO: ${p}`);
    if (!refs.length) f.push('T-L at GO: empty T-Q reference list');
    for (const r of refs) if (!r.sha_pinned || r.sha_pinned !== r.sha_actual) f.push(`T-L reference sha mismatch: ${r.path}`);
  }
  return f;
}

// T-NP on a rendered report (e5 J3).
// prereg  = { plan_digest, streams: [{ id, entries: [..] }] }
// truth   = Map stream id -> { counted: bool, hold: bool }   (from the supervisor journal, not from the report)
// report  = { plan_digest, streams: [{ id, status: 'FLAG'|'PASS'|'NOT-PASSED'|'VOID', entries }],
//             claims: [{ entry, rc: 'OK'|'BLOCKED', runs: [{ run_id, plan_digest }] }],
//             history: [{ stream, status }] }   (lines recorded before this render)
export function checkReport(prereg, truth, report) {
  const f = [];
  const byId = new Map(report.streams.map((s) => [s.id, s]));
  for (const s of prereg.streams) if (!byId.has(s.id)) f.push(`T-NP stream missing: ${s.id}`);
  const blocked = new Set();
  for (const s of prereg.streams) {
    const t = truth.get(s.id); const r = byId.get(s.id);
    if (!t) { f.push(`T-NP no journal truth: ${s.id}`); continue; }
    if (!r) continue;
    if (!['FLAG', 'PASS', 'NOT-PASSED', 'VOID'].includes(r.status)) f.push(`T-NP bad status: ${s.id}`);
    const np = !t.counted || t.hold; // M-A8-138 anchor
    if (np && r.status !== 'NOT-PASSED' && r.status !== 'VOID') f.push(`T-NP HOLD/not-counted stream shown as ${r.status}: ${s.id}`);
    if (np || r.status === 'NOT-PASSED' || r.status === 'VOID') for (const e of s.entries) blocked.add(e);
    if (np && JSON.stringify([...r.entries].sort()) !== JSON.stringify([...s.entries].sort())) f.push(`T-NP NOT-PASSED not in every entry: ${s.id}`);
  }
  for (const c of report.claims) {
    if (blocked.has(c.entry) && c.rc !== 'BLOCKED') f.push(`T-NP RC claim not BLOCKED: ${c.entry}`);
    const runsByDigest = new Map();
    for (const r of c.runs) { if (!runsByDigest.has(r.plan_digest)) runsByDigest.set(r.plan_digest, new Set()); runsByDigest.get(r.plan_digest).add(r.run_id); }
    for (const [d, ids] of runsByDigest) if (ids.size > 1) f.push(`T-NP best-of: claim ${c.entry} fed by ${ids.size} runs under ${d}`); // M-A8-142 anchor
    if (c.runs.some((r) => r.plan_digest !== prereg.plan_digest)) f.push(`T-NP claim ${c.entry} pools another prereg into this one`);
  }
  if (report.plan_digest !== prereg.plan_digest) f.push('T-NP report digest mismatch');
  for (const h of report.history || []) {
    if (h.status !== 'NOT-PASSED' && h.status !== 'VOID') continue;
    const now = byId.get(h.stream); if (!now || now.status !== h.status) f.push(`T-NP original ${h.status} replaced: ${h.stream}`);
  }
  return f;
}
