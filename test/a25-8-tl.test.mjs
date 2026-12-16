// A25-8 T-L, T-STRIKE and T-NP (r8 §1; e1; e5 J3/J4; e5.2 S2 HoQ-R-STRIKE-QUOTE). Kills M-A8-120, 138, 142, 150, 159, 160, 161, 162 (e5.3). NOT RUN until the HoQ T-K slot.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, readFileSync, rmSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { pathToFileURL } from 'node:url';
import { createHash } from 'node:crypto';
import * as L from '../verification/harness/a25-8-tl.mjs';

const SRC = readFileSync(new URL('../verification/harness/a25-8-tl.mjs', import.meta.url), 'utf8');
const dir = mkdtempSync(join(tmpdir(), 'a25-8-tl-'));
test.after(() => { rmSync(dir, { recursive: true, force: true }); assert.equal(existsSync(dir), false); });

// Build note B-11: the vendored DECISIONS a42d4440 bytes are stored hex-encoded so the tracked tree carries no
// QIU-05 factor text (the same pattern as the \u-escaped known-bad fixtures); the decoded text is sha-checked below.
const DTEXT = Buffer.from(readFileSync(new URL('./fixtures/a25-8/DECISIONS-a42d4440.md.hex', import.meta.url), 'utf8').replace(/\s+/g, ''), 'hex').toString('utf8');
const E5TEXT = readFileSync(new URL('./fixtures/a25-8/e5-94f36426.md', import.meta.url), 'utf8');
const h = (t) => createHash('sha256').update(t).digest('hex');
const DEC = { 'DECISIONS.md': { text: DTEXT, sha: h(DTEXT) }, 'A25-8-DESIGN-v2.2-r8-e5-erratum.md': { text: E5TEXT, sha: h(E5TEXT) } };
const W = L.expectedQuotes(DEC);

// Sec I-N1 / J-N1: the vendored quote sources are sha-checked at test time against the pins in the module AND the
// fixture manifest test/fixtures/a25-8/SHA256SUMS; any mismatch fails (the exemption cannot be widened by editing them).
test('I-N1/J-N1: vendored quote sources match their pinned sha', () => {
  const man = readFileSync(new URL('./fixtures/a25-8/SHA256SUMS', import.meta.url), 'utf8').trim().split('\n').map((l) => l.split(/\s+/));
  const pins = { 'DECISIONS-a42d4440.md': ['DECISIONS.md', DTEXT], 'e5-94f36426.md': ['A25-8-DESIGN-v2.2-r8-e5-erratum.md', E5TEXT] };
  assert.deepEqual(man.map((m) => m[1]).sort(), Object.keys(pins).sort());
  for (const [sha, name] of man) { const [src, text] = pins[name]; assert.equal(h(text), sha, name); assert.equal(sha, L.SOURCES[src], name); }
});
const QB = (id) => `> QUOTE ${id} | ${L.QUOTES[id].src} sha256 ${L.SOURCES[L.QUOTES[id].src]} | line ${L.QUOTES[id].line}\n> ${W[id]}`;
const V = `${QB('CPO-R123 (1)')}\n\n${QB('CPO-R123b clarification')}\n\n${QB('L-TQ-POWER')}\n${L.HOQ_NOTE}`;
const PREREG = `# A25-8 prereg (fixture)\noperator_stop_window_s = 300\nT-Q reference: TQ-REF (pending T-K)\nCeiling: HoQ-LAMBDA-MAX (pending T-K)\n\n${V}\n\nFlag guarantee is stated over all pre-registered streams.\n`;
const GO = PREREG.replace('TQ-REF (pending T-K)', 'k_ref=0 H_ref=12.5').replace('HoQ-LAMBDA-MAX (pending T-K)', 'lambda_max=0.2');
const REFS = [{ path: 'ref/EVENTS', sha_pinned: 'aa', sha_actual: 'aa' }];

const T = { prereg: { plan_digest: 'D1', streams: [{ id: 's1', entries: ['a', 'b'] }, { id: 's2', entries: ['a'] }, { id: 's3', entries: ['c'] }] },
  truth: new Map([['s1', { counted: true, hold: false }], ['s2', { counted: true, hold: true }], ['s3', { counted: false, hold: false }]]) };
const GOOD = () => ({ plan_digest: 'D1', streams: [{ id: 's1', status: 'PASS', entries: ['a', 'b'] }, { id: 's2', status: 'NOT-PASSED', entries: ['a'] }, { id: 's3', status: 'NOT-PASSED', entries: ['c'] }],
  claims: [{ entry: 'a', rc: 'BLOCKED', runs: [{ run_id: 'r1', plan_digest: 'D1' }] }, { entry: 'b', rc: 'OK', runs: [{ run_id: 'r1', plan_digest: 'D1' }] }, { entry: 'c', rc: 'BLOCKED', runs: [{ run_id: 'r1', plan_digest: 'D1' }] }],
  history: [{ stream: 's2', status: 'NOT-PASSED' }] });

const probes = (M) => [
  () => assert.deepEqual(M.lintText(PREREG, { kind: 'prereg', sources: DEC }), []),
  () => assert.deepEqual(M.lintText(GO, { kind: 'prereg', sources: DEC, atGo: true, refs: REFS }), []),
  () => { const f = M.lintText(PREREG, { kind: 'prereg', sources: DEC, atGo: true, refs: REFS }); assert.equal(f.filter((x) => x.startsWith('T-L placeholder')).length, 2); },
  () => assert.ok(M.lintText(GO, { kind: 'prereg', sources: DEC, atGo: true, refs: [{ path: 'x', sha_pinned: 'aa', sha_actual: 'ab' }] }).length > 0),
  // M-A8-150: each pinned conditional form fails.
  () => { for (const l of ['Flag rate conditional on counted streams is 1%.', 'Among counted streams, 2 flagged.', 'Pass fraction of counted streams: 0.9', 'P(flag | counted) = 0.01', 'flag rate = flags / counted'])
    assert.ok(M.lintText(`${PREREG}${l}\n`, { kind: 'prereg', sources: DEC }).some((x) => x.startsWith('T-L conditional') || x.startsWith("T-L '/ counted'")), l); },
  () => { for (const l of ['HOLD if q > 0.1', 'require q ≤ 1/64', 'q >= 3']) assert.ok(M.lintText(`${PREREG}${l}\n`, { kind: 'template', sources: DEC }).some((x) => x.startsWith('T-L q-threshold')), l); },
  // HoQ-R-STRIKE-QUOTE. M-A8-159: an altered quote is not exempt (and the block is invalid).
  () => { const alt = PREREG.replace('with no best-of (R118-CONCUR a)', 'with no best-of'); const f = M.lintText(alt, { kind: 'prereg', sources: DEC });
    assert.ok(f.some((x) => x.startsWith('T-L quote block invalid'))); assert.ok(f.some((x) => x.startsWith('T-STRIKE'))); },
  () => { const alt = PREREG.replace(`| line 289`, `| line 290`); assert.ok(M.lintText(alt, { kind: 'prereg', sources: DEC }).some((x) => x.startsWith('T-STRIKE'))); },
  () => { const alt = PREREG.replace(`> QUOTE CPO-R123 (1) | DECISIONS.md sha256 ${L.DECISIONS_SHA}`, `> QUOTE CPO-R123 (1) | DECISIONS.md sha256 ${'0'.repeat(64)}`); assert.ok(M.lintText(alt, { kind: 'prereg', sources: DEC }).some((x) => x.startsWith('T-STRIKE'))); },
  // The e5 J3 single-quote rendering of R123b is not the DECISIONS bytes.
  () => { const alt = PREREG.replace('> "re-run under a new prereg" means', "> 're-run under a new prereg' means"); assert.ok(M.lintText(alt, { kind: 'prereg', sources: DEC }).some((x) => x.startsWith('T-STRIKE'))); },
  // M-A8-160: a 're-run' next to the quote (same paragraph, outside the quote line) fails.
  () => { const alt = PREREG.replace(`${W['CPO-R123 (1)']}\n`, `${W['CPO-R123 (1)']}\nWe re-run it if needed.\n`); assert.ok(M.lintText(alt, { kind: 'prereg', sources: DEC }).some((x) => x.startsWith('T-STRIKE'))); },
  () => { const alt = PREREG.replace(`> ${W['CPO-R123 (1)']}`, `> ${W['CPO-R123 (1)']} We re-run on HOLD.`); assert.ok(M.lintText(alt, { kind: 'prereg', sources: DEC }).some((x) => x.startsWith('T-STRIKE'))); },
  // M-A8-161: a duplicated quote fails; a missing one fails.
  () => { const alt = `${PREREG}\n${QB('CPO-R123 (1)')}\n`; assert.ok(M.lintText(alt, { kind: 'prereg', sources: DEC }).some((x) => x.includes('quoted 2 times'))); },
  () => { const alt = PREREG.replace(QB('CPO-R123b clarification'), ''); assert.ok(M.lintText(alt, { kind: 'prereg', sources: DEC }).some((x) => x.includes('quoted 0 times'))); },
  () => assert.ok(M.lintText(PREREG.replace(QB('L-TQ-POWER'), ''), { kind: 'prereg', sources: DEC }).some((x) => x.includes('L-TQ-POWER quoted 0 times'))),
  () => assert.ok(M.lintText(PREREG, { kind: 'prereg', sources: { ...DEC, 'DECISIONS.md': { text: DTEXT, sha: 'x' } } }).length > 0),
  // e5.3: the L-TQ-POWER quote is byte-exact against e5 94f36426 line 106, with the HoQ note directly after it.
  () => assert.ok(M.lintText(PREREG.replace(`${W['L-TQ-POWER']}\n`, `${W['L-TQ-POWER']}\n\n`), { kind: 'prereg', sources: DEC }).includes('T-L HoQ note missing directly after L-TQ-POWER')),
  // M-A8-162: fa805e3d outside the L-TQ-POWER quote (and its HoQ note) fails, including on the next line and in an altered quote.
  () => { for (const l of ['Quant r5 is cited at fa805e3d.', 'See research/quant-a25-8-select-r5.md (FA805E3D).']) assert.ok(M.lintText(`${PREREG}${l}\n`, { kind: 'prereg', sources: DEC }).some((x) => x.startsWith('T-L never-cite fa805e3d')), l); },
  () => { const alt = PREREG.replace(L.HOQ_NOTE, `${L.HOQ_NOTE}\nAlso fa805e3d §5.`); assert.ok(M.lintText(alt, { kind: 'prereg', sources: DEC }).some((x) => x.startsWith('T-L never-cite fa805e3d'))); },
  () => { const alt = PREREG.replace(`> ${W['L-TQ-POWER']}`, `> ${W['L-TQ-POWER'].replace('has low power', 'has weak power')}`); assert.ok(M.lintText(alt, { kind: 'prereg', sources: DEC }).some((x) => x.startsWith('T-L never-cite fa805e3d'))); },
  () => assert.ok(M.lintText(PREREG.replace('operator_stop_window_s = 300', 'operator_stop_window_s = 600'), { kind: 'prereg', sources: DEC }).length > 0),
  // M-A8-120: a redraw sentence fails; the same sentence inside a quoted superseded block passes.
  () => { for (const l of ['On a crash the runner may redraw the batch.', 'Restart from 0 on ENOSPC.', 'We re-run the stream.', 'The run had zero discards.'])
    assert.ok(M.lintText(`${PREREG}${l}\n`, { kind: 'prereg', sources: DEC }).some((x) => x.startsWith('T-STRIKE')), l);
    assert.deepEqual(M.lintText(`${PREREG}> SUPERSEDED TEXT (quoted):\n> On a crash the runner may redraw the batch.\n`, { kind: 'prereg', sources: DEC }), []); },
  () => assert.deepEqual(M.checkReport(T.prereg, T.truth, GOOD()), []),
  // M-A8-138: dropped or shown as a pass.
  () => { const r = GOOD(); r.streams = r.streams.filter((s) => s.id !== 's3'); assert.ok(M.checkReport(T.prereg, T.truth, r).length > 0); },
  () => { const r = GOOD(); r.streams[1].status = 'PASS'; r.history = []; assert.ok(M.checkReport(T.prereg, T.truth, r).length > 0); },
  () => { const r = GOOD(); r.streams[2].status = 'PASS'; assert.ok(M.checkReport(T.prereg, T.truth, r).length > 0); },
  () => { const r = GOOD(); r.claims[0].rc = 'OK'; assert.ok(M.checkReport(T.prereg, T.truth, r).length > 0); },
  // M-A8-142: best-of, same-digest re-run pooled, or original NOT-PASSED replaced.
  () => { const r = GOOD(); r.claims[1].runs.push({ run_id: 'r2', plan_digest: 'D1' }); assert.ok(M.checkReport(T.prereg, T.truth, r).some((x) => x.includes('best-of'))); },
  () => { const r = GOOD(); r.claims[1].runs.push({ run_id: 'r9', plan_digest: 'D2' }); assert.ok(M.checkReport(T.prereg, T.truth, r).length > 0); },
  () => { const r = GOOD(); r.streams[1].status = 'VOID'; assert.ok(M.checkReport(T.prereg, T.truth, r).some((x) => x.includes('replaced'))); },
];
test('T-L, T-STRIKE and T-NP', () => { for (const t of probes(L)) t(); });
// e5.3 T2 positive control (HoQ precision): a correct prereg carries fa805e3d on exactly two lines, the bound
// L-TQ-POWER quote line and the HoQ note directly after it, and passes T-L.
test('e5.3 T2 positive control: fa805e3d on the quote line and the note line passes', () => {
  const hits = PREREG.split('\n').filter((l) => /fa805e3d/i.test(l));
  assert.deepEqual(hits, [`> ${W['L-TQ-POWER']}`, L.HOQ_NOTE]);
  assert.deepEqual(L.lintText(PREREG, { kind: 'prereg', sources: DEC }), []);
  assert.deepEqual(L.lintText(GO, { kind: 'prereg', sources: DEC, atGo: true, refs: REFS }), []);
});

const MUTANTS = [
  ['M-A8-150', "export const CONDITIONAL = Object.freeze([/conditional on counted/i, /among counted/i, /of counted streams/i, /P\\(\\s*flag\\s*\\|\\s*counted\\s*\\)/i]);", "export const CONDITIONAL = Object.freeze([/conditional on counted/i]);"],
  ['M-A8-120', "    for (const re of STRIKE) if (re.test(l)) f.push(`T-STRIKE line ${i + 1}`);", "    void STRIKE;"],
  ['M-A8-159', "typeof body === 'string' && body === `> ${want[id]}`; // M-A8-159 anchor", "typeof body === 'string' && body.startsWith('> '); // M-A8-159 anchor"],
  ['M-A8-160', "    if (exempt.has(i)) continue; // M-A8-160 anchor", "    if (exempt.has(i) || exempt.has(i - 1) || exempt.has(i + 1)) continue; // M-A8-160 anchor"],
  ['M-A8-161', "if (n !== 1) f.push(", "if (n < 1) f.push("],
  ['M-A8-162', "    if (NEVER_CITE_QUANT.test(l) && !(exempt.has(i)", "    if (false && NEVER_CITE_QUANT.test(l) && !(exempt.has(i)"],
  ['M-A8-138', "    const np = !t.counted || t.hold; // M-A8-138 anchor", "    const np = t.hold; // M-A8-138 anchor"],
  ['M-A8-142', "if (ids.size > 1) f.push(", "if (ids.size > 99) f.push("],
];
for (const [id, find, repl] of MUTANTS) test(`${id} is killed`, async () => {
  assert.equal(SRC.split(find).length - 1, 1, `${id}: anchor must occur exactly once`);
  const f = join(dir, `${id}.mjs`); writeFileSync(f, SRC.replace(find, repl));
  const M = await import(pathToFileURL(f).href); let killed = false;
  for (const t of probes(M)) { try { t(); } catch { killed = true; } }
  assert.equal(killed, true, `${id} survived`);
});
