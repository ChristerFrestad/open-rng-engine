// A25-8 T-L / T-STRIKE / T-NP checks on the prereg text, the report template and a rendered report
// (r8 §1 T-STRIKE; e5 J3 T-L and T-NP; e5 J4 placeholders and L-TQ-POWER; e5.1 K2 prereg value).
// Pure: no imports, no I/O. Returns a list of failures; an empty list is a pass.
// Quoted texts, byte for byte from their pinned source line (e5.2 S2, HoQ-R-STRIKE-QUOTE; e5.3 T1, HoQ S3 C2).
// Each source line is prefix + text (+ suffix); the quote carries only the text. The R123b clarification keeps the
// double quotes of the DECISIONS line (e5.2 S3 C1, confirmed by HoQ).
export const SOURCES = Object.freeze({
  'DECISIONS.md': 'a42d44405fa8439ae99cd0a85dc594e2dde3d611359a61ac12398f730030cfe8',
  'A25-8-DESIGN-v2.2-r8-e5-erratum.md': '94f364269315e836fea1b381db8be18bb63a6f2ae15e9ef2efb187e438d44a22',
});
export const DECISIONS_SHA = SOURCES['DECISIONS.md'];
export const QUOTES = Object.freeze({
  'CPO-R123 (1)': { src: 'DECISIONS.md', line: 289, prefix: '  - (1) ', suffix: '' },
  'CPO-R123b clarification': { src: 'DECISIONS.md', line: 302, prefix: '  - Clarification of R123(1): ', suffix: '' },
  'L-TQ-POWER': { src: 'A25-8-DESIGN-v2.2-r8-e5-erratum.md', line: 106, prefix: '- **Limitation L-TQ-POWER, verbatim in the prereg and the report:** "', suffix: '"' },
});
// Quote block: a header line, then exactly one text line.
//   > QUOTE <id> | <source file> sha256 <64 hex> | line <n>
//   > <text>
const QUOTE_HDR = /^> QUOTE (.+?) \| (\S+) sha256 ([0-9a-f]{64}) \| line (\d+)$/;
// HoQ note required directly after the L-TQ-POWER quote, outside it (e5.3 T1). It is the only other line that may
// carry fa805e3d (e5.3 T2).
export const HOQ_NOTE = 'HoQ note: Quant §6 is cited at 17b73331, an append-only superset of fa805e3d; §6.7 corrects the §6.5 boundary row only.';
export const NEVER_CITE_QUANT = /fa805e3d/i;

// sources = { 'DECISIONS.md': { text, sha }, 'A25-8-DESIGN-v2.2-r8-e5-erratum.md': { text, sha } } as read and hashed by the caller.
export function expectedQuotes(sources) {
  const out = {};
  for (const [id, q] of Object.entries(QUOTES)) {
    const src = sources && sources[q.src];
    if (!src || src.sha !== SOURCES[q.src]) throw new Error(`T-L: ${q.src} is not at the pinned sha`);
    const l = String(src.text).split('\n')[q.line - 1];
    if (typeof l !== 'string' || !l.startsWith(q.prefix) || !l.endsWith(q.suffix)) throw new Error(`T-L: ${q.src} line ${q.line} is not ${id}`);
    out[id] = l.slice(q.prefix.length, l.length - q.suffix.length);
  }
  return out;
}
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

// kind: 'prereg' | 'template'. sources: see expectedQuotes. atGo: placeholders must be gone; reference shas must match.
// refs: at GO, [{ path, sha_pinned, sha_actual }] for the frozen T-Q reference EVENTS list.
export function lintText(text, { kind, sources, atGo = false, refs = [] } = {}) {
  const f = [];
  let want; try { want = expectedQuotes(sources); } catch (e) { return [e.message]; }
  const lines = splitQuoted(String(text));
  // HoQ-R-STRIKE-QUOTE: a text line is exempt from T-STRIKE only if it is the text line of a valid quote block.
  const exempt = new Set(); const noteOk = new Set(); const seen = Object.fromEntries(Object.keys(QUOTES).map((k) => [k, 0]));
  for (let i = 0; i < lines.length; i++) {
    const m = QUOTE_HDR.exec(lines[i]); if (!m) continue;
    const [, id, file, sha, ln] = m; const q = QUOTES[id]; const body = lines[i + 1];
    const ok = !!q && file === q.src && sha === SOURCES[q.src] && Number(ln) === q.line && typeof body === 'string' && body === `> ${want[id]}`; // M-A8-159 anchor
    if (!ok) { f.push(`T-L quote block invalid at line ${i + 1}`); continue; }
    seen[id]++; exempt.add(i + 1);
    if (id === 'L-TQ-POWER') { if (lines[i + 2] === HOQ_NOTE) noteOk.add(i + 2); else f.push('T-L HoQ note missing directly after L-TQ-POWER'); }
  }
  for (const [id, n] of Object.entries(seen)) if (n !== 1) f.push(`T-L ${id} quoted ${n} times (must be exactly 1)`); // M-A8-161 anchor
  for (const [i, l] of lines.entries()) {
    for (const re of CONDITIONAL) if (re.test(l)) f.push(`T-L conditional-rate line ${i + 1}`);
    if (/\/\s*counted/i.test(l) && RATE_LINE.test(l)) f.push(`T-L '/ counted' rate line ${i + 1}`);
    for (const re of Q_RULE) if (re.test(l)) f.push(`T-L q-threshold line ${i + 1}`);
    // e5.3 T2: fa805e3d only inside the valid L-TQ-POWER quote text line or the HoQ note directly after it.
    if (NEVER_CITE_QUANT.test(l) && !(exempt.has(i) && l.includes(want['L-TQ-POWER'])) && !noteOk.has(i)) f.push(`T-L never-cite fa805e3d line ${i + 1}`); // M-A8-162 anchor
    if (exempt.has(i)) continue; // M-A8-160 anchor: only the exact quote line, nothing else on any other line
    for (const re of STRIKE) if (re.test(l)) f.push(`T-STRIKE line ${i + 1}`);
  }
  const live = lines.join('\n');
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
