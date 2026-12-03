// R11 proof-dir lifecycle (r11-postclean-1 e5d45df4; CoS rulings 2026-12-02 10:53, 11:08, 11:13, 11:23). Each test here
// fails on a4a76d6 (one shared ebs-proof-XXXXXX dir per process, removed only at that process's exit, no sweep).
//   keep-list: only the three readers call keep/release (the supervisor through the collector accessor); static (11:23).
//   async kill: a SIGKILLed async child leaves nothing, even when the parent is then SIGKILLed itself.
//   supervisor: a supervisor session (pass and HOLD) leaves no proof dir of its parts behind (11:13 item 1).
//   readers that throw: stream-launcher (uncaught in 'close') and a25-2-launcher-shape (rejects) still release.
//   N-PV-1: launcherShape's bare view is read from the real kept file, which is released after the check.
//   sweep: a dead owner's dir is removed at the next backstop start; a live owner's never; symlinks never followed.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, relative } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { createRequire } from 'node:module';
import * as E from './fixtures/a25-8-sup-env.mjs';
import { runSession } from '../verification/harness/a25-8-supervisor.mjs';
import { launcherShape } from '../tools/ci/a25-2-launcher-shape.mjs';

const ROOT = fileURLToPath(new URL('..', import.meta.url)).replace(/\/$/, '');
const BACKSTOP = join(ROOT, 'tools/ci/entropy-backstop.mjs');
const FAKE = join(ROOT, 'test/fixtures/r-g64-fake-helper.mjs');
// L-R12-2: the marker key is joined from parts, so this file holds no literal of it (it is listed in MARKER_READERS)
const MARKER_KEY = ['open-rng-engine', 'entropy-backstop', 'v1'].join('/');
const MARKED = () => globalThis[Symbol.for(MARKER_KEY)]?.evidence ?? null;
const SCR = mkdtempSync(join(tmpdir(), 'r11-pd-'));
process.on('exit', () => { try { rmSync(SCR, { recursive: true, force: true }); } catch { /* best effort */ } });
const tmp = (p) => mkdtempSync(join(SCR, `${p}-`));
// a preloaded child env with its own TMPDIR (under npm test NODE_OPTIONS already carries the backstop)
const penv = (T, extra = {}) => {
  const env = { ...process.env, TMPDIR: T, ...extra };
  if (!/entropy-backstop/.test(env.NODE_OPTIONS ?? '')) env.NODE_OPTIONS = `--import ${pathToFileURL(BACKSTOP).href} ${env.NODE_OPTIONS ?? ''}`.trim();
  return env;
};
const proofDirsIn = (T) => readdirSync(T).filter((n) => n.startsWith('ebs-proof-'));
const ownDirs = () => readdirSync(tmpdir()).filter((n) => n.startsWith(`ebs-proof-${process.pid}-`));
const startTime = (pid) => { const s = readFileSync(`/proc/${pid}/stat`, 'utf8'); return s.slice(s.lastIndexOf(')') + 2).split(' ')[19]; };
const OWNER_RE = (pid) => new RegExp(`^ebs-proof-${pid}-\\d+-[A-Za-z0-9]{6}$`);

// ---------------- keep-list (CoS 11:23, option A: static, not runtime) ----------------
// Exact call counts per allowed file; any other code file naming keepChildProof / releaseChildProof / proofDirs is red.
export const KEEP_LIST = Object.freeze({
  'verification/harness/stream-launcher.mjs': { 'keepChildProof(': 1, 'releaseChildProof(': 1, 'typeof ev.keepChildProof': 1 },
  'tools/ci/a25-2-launcher-shape.mjs': { 'keepChildProof(': 1, 'releaseChildProof(': 1, 'typeof ev0.keepChildProof': 1 },
  'verification/harness/a25-8-supervisor.mjs': { 'proofDirs(': 1, 'PD?.keep(': 1, 'PD?.release(': 1, 'proofDirs }': 1 },
});
// the definers (backstop, collector accessor), this file and the wiring-mutant table (M88's planted text) may name them
const KEEP_DEFINERS = ['tools/ci/entropy-backstop.mjs', 'verification/harness/collector.mjs', 'test/r11-proof-dirs.test.mjs', 'tools/ci/a25-2-wiring-mutants.mjs'];
const CODE = /\.(mjs|cjs|js|ts|mts|cts|jsx|tsx)$/;
const NAMES = /\b(keepChildProof|releaseChildProof|proofDirs)\b/;
const KEY_RE = new RegExp(MARKER_KEY.replace(/[/]/g, '\\/'));
// L-R11-2 (CONTROL-RESULT-11 d95da112; CoS 12:37): the scan is the WHOLE repo minus node_modules (and .git): every text
// file gets the name check, every code file (by extension or a node shebang) is also parsed (typescript 5.9.3, already
// a dev dependency) and refused on any COMPUTED or ESCAPED access: an escaped identifier, a string (folded across + and
// templates, escapes decoded) naming keep/releaseChildProof / proofDirs / *ChildProof, and on the backstop marker
// (globalThis[<symbol>], getMarker()) or its evidence holder (marker.evidence, proofDirs()) a computed member access,
// Object.* / Reflect.* reflection, for-in, spread or rest/computed destructuring.
// NAMED LIMIT (L-R13-1; CONTROL-RESULT-13 33f64156; CoS 16:27 ruling: no further detection code, no whack-a-mole). This
// scan is static and best effort. Three routes to the global object are NOT detected, and the key rule only counts strings
// that fold without identifiers, so a keep call built through any of them stays green:
//   (1) globalThis.globalThis (and .global / .self): a property read that returns the global object,
//   (2) Object.getOwnPropertyDescriptor(globalThis, <symbol>).value: the singular descriptor call is not in the G-reflection list,
//   (3) Function('return this')(): the global object from a constructed function,
// combined with a key or name split over same-file const bindings (p + '/entropy-backstop/v1'). At runtime all three
// resolve to the same marker object. Impact is bounded: keepChildProof only DELAYS deletion of a proof dir; the binding
// backstops are the exit cleanup (removeAtExit) and tools/ci/post-suite-clean.mjs. Recorded as TKL-8 in
// verification/a25-8-tk-limitations.md. Does not block T-K.
const SKIP_DIRS = new Set(['node_modules', '.git']);
function walk(abs) {
  const out = [];
  let es; try { es = readdirSync(abs, { withFileTypes: true }); } catch (e) { if (e.code === 'ENOENT') return out; throw e; }
  for (const e of es) { if (SKIP_DIRS.has(e.name)) continue; const p = join(abs, e.name); if (e.isDirectory()) out.push(...walk(p)); else if (e.isFile()) out.push(p); }
  return out;
}
const count = (s, t) => s.split(t).length - 1;
const isCode = (rel, src) => CODE.test(rel) || /^#!.*\bnode\b/.test(src);
let TS = null; const ts = () => (TS ??= createRequire(import.meta.url)('typescript'));
function astFindings(ts, rel, src) {
  const kind = /\.(ts|mts|cts)$/.test(rel) ? ts.ScriptKind.TS : ts.ScriptKind.JS;
  const sf = ts.createSourceFile(rel, src, ts.ScriptTarget.Latest, true, kind);
  const out = [];
  const NAME_RE = /keepChildProof|releaseChildProof|proofDirs|ChildProof|keepChild|releaseChild/;
  const line = (n) => sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1;
  // constant folding of strings: literal, no-substitution template, (a) + (b), parenthesised
  const fold = (n) => {
    if (!n) return null;
    if (ts.isStringLiteralLike(n)) return n.text;
    if (ts.isParenthesizedExpression(n)) return fold(n.expression);
    if (ts.isBinaryExpression(n) && n.operatorToken.kind === ts.SyntaxKind.PlusToken) { const a = fold(n.left), b = fold(n.right); return a !== null && b !== null ? a + b : null; }
    if (ts.isTemplateExpression(n)) { let s = n.head.text; for (const sp of n.templateSpans) { const v = fold(sp.expression); if (v === null) return null; s += v + sp.literal.text; } return s; }
    // L-R12-2: ['a', 'b'].join(sep) and String.fromCharCode(<numeric literals>) fold too
    if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression)) {
      const c = n.expression;
      if (c.name.text === 'join' && ts.isArrayLiteralExpression(c.expression) && n.arguments.length <= 1) {
        const parts = c.expression.elements.map(fold); const sep = n.arguments.length ? fold(n.arguments[0]) : ',';
        return parts.every((x) => x !== null) && sep !== null ? parts.join(sep) : null;
      }
      if (c.name.text === 'fromCharCode' && ts.isIdentifier(c.expression) && c.expression.text === 'String' && n.arguments.every((a) => ts.isNumericLiteral(a))) return String.fromCharCode(...n.arguments.map((a) => Number(a.text)));
    }
    return null;
  };
  const isFoldNode = (n) => ts.isStringLiteralLike(n) || ts.isTemplateExpression(n) || ts.isParenthesizedExpression(n) || (ts.isBinaryExpression(n) && n.operatorToken.kind === ts.SyntaxKind.PlusToken) || (ts.isCallExpression(n) && fold(n) !== null);
  let keyComputed = 0;
  // two taint levels: 'M' = the backstop marker (globalThis[<symbol>], getMarker()), 'E' = the evidence holder
  // (M.evidence, proofDirs()). Only identifiers / functions bound to them carry the level; members and call results don't.
  const lvl = new Map(); const fnLvl = new Map();
  const isEvidenceKey = (n) => ts.isPropertyAccessExpression(n) ? n.name.text === 'evidence' : ts.isElementAccessExpression(n) ? fold(n.argumentExpression) === 'evidence' : false;
  const level = (n) => {
    if (!n) return null;
    if (ts.isParenthesizedExpression(n) || ts.isAwaitExpression(n) || ts.isNonNullExpression?.(n) || ts.isAsExpression?.(n) || ts.isSatisfiesExpression?.(n)) return level(n.expression);
    // L-R12-2 (CoS 13:47, option A): 'G' = the global object itself (globalThis, global, self, any alias of them); an element
    // access on it, or Reflect.get(<G>, ...), is the marker holder 'M'.
    if (ts.isIdentifier(n)) return lvl.get(n.text) ?? (['globalThis', 'global', 'self'].includes(n.text) ? 'G' : null);
    if (ts.isElementAccessExpression(n) && level(n.expression) === 'G') return 'M';
    if (ts.isPropertyAccessExpression(n) || ts.isElementAccessExpression(n)) return isEvidenceKey(n) && level(n.expression) === 'M' ? 'E' : null;
    if (ts.isCallExpression(n)) {
      const c = n.expression; const nm = ts.isIdentifier(c) ? c.text : ts.isPropertyAccessExpression(c) ? c.name.text : null;
      if (nm === 'getMarker') return 'M'; if (nm === 'proofDirs') return 'E';
      if (ts.isPropertyAccessExpression(c) && ts.isIdentifier(c.expression) && c.expression.text === 'Reflect' && nm === 'get' && level(n.arguments[0]) === 'G') return 'M';
      return ts.isIdentifier(c) ? fnLvl.get(c.text) ?? null : null;
    }
    if (ts.isBinaryExpression(n) && [ts.SyntaxKind.QuestionQuestionToken, ts.SyntaxKind.BarBarToken, ts.SyntaxKind.AmpersandAmpersandToken, ts.SyntaxKind.CommaToken].includes(n.operatorToken.kind)) return level(n.right) ?? level(n.left);
    if (ts.isConditionalExpression(n)) return level(n.whenTrue) ?? level(n.whenFalse);
    return null;
  };
  const fnReturns = (f) => {
    if (!f.body) return null;
    if (!ts.isBlock(f.body)) return level(f.body);
    let hit = null; const v = (n) => { if (hit) return; if (ts.isReturnStatement(n) && level(n.expression)) hit = level(n.expression); else if (!ts.isFunctionLike(n)) ts.forEachChild(n, v); }; ts.forEachChild(f.body, v); return hit;
  };
  const isTainted = (n) => { const l = level(n); return l === 'M' || l === 'E'; };
  for (let pass = 0, grew = true; grew && pass < 8; pass++) {
    grew = false;
    const set = (m, k, v) => { if (v && m.get(k) !== v) { m.set(k, v); grew = true; } };
    const v = (n) => {
      let name = null, init = null;
      if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name)) { name = n.name.text; init = n.initializer; }
      else if (ts.isVariableDeclaration(n) && ts.isObjectBindingPattern(n.name) && level(n.initializer) === 'M') {
        for (const e of n.name.elements) if (ts.isIdentifier(e.name) && (e.propertyName ? e.propertyName.getText(sf) : e.name.text) === 'evidence') set(lvl, e.name.text, 'E');
      }
      else if (ts.isBinaryExpression(n) && n.operatorToken.kind === ts.SyntaxKind.EqualsToken && ts.isIdentifier(n.left)) { name = n.left.text; init = n.right; }
      else if (ts.isFunctionDeclaration(n) && n.name) set(fnLvl, n.name.text, fnReturns(n));
      if (name && init) {
        if (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) set(fnLvl, name, fnReturns(init));
        else set(lvl, name, level(init));
      }
      ts.forEachChild(n, v);
    };
    v(sf);
  }
  const REFLECT = new Set(['keys', 'values', 'entries', 'getOwnPropertyNames', 'getOwnPropertyDescriptors', 'getOwnPropertyDescriptor', 'getOwnPropertySymbols', 'assign', 'ownKeys', 'get', 'has']);
  const visit = (n) => {
    if (ts.isIdentifier(n) || ts.isPrivateIdentifier?.(n)) {
      const raw = n.getText(sf);
      if (raw.includes('\\')) out.push(`KEEP-LIST: ${rel}:${line(n)} escaped identifier ${raw} (= ${n.text})`);
    } else if (isFoldNode(n)) {
      let p = n.parent; if (p && ts.isTemplateSpan(p)) p = p.parent;
      const parentFolds = p && isFoldNode(p) && fold(p) !== null;
      const val = parentFolds ? null : fold(n);
      if (val !== null && KEY_RE.test(val) && !n.getText(sf).includes(MARKER_KEY)) keyComputed += 1;
      if (val !== null && NAME_RE.test(val) && !NAME_RE.test(n.getText(sf).replace(/\s+/g, ''))) out.push(`KEEP-LIST: ${rel}:${line(n)} computed or escaped name ${JSON.stringify(val.match(NAME_RE)[0])} from ${n.getText(sf).slice(0, 60)}`);
      else if (val !== null && NAME_RE.test(val)) out.push(`KEEP-LIST: ${rel}:${line(n)} string names ${val.match(NAME_RE)[0]}`);
    }
    if (ts.isElementAccessExpression(n) && isTainted(n.expression)) {
      const a = n.argumentExpression; const lit = fold(a);
      if (lit === null && !ts.isNumericLiteral(a)) out.push(`KEEP-LIST: ${rel}:${line(n)} computed access on the evidence marker ${n.getText(sf).slice(0, 60)}`);
    }
    if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression) && ts.isIdentifier(n.expression.expression) && ['Object', 'Reflect'].includes(n.expression.expression.text) && REFLECT.has(n.expression.name.text) && n.arguments.some(isTainted))
      out.push(`KEEP-LIST: ${rel}:${line(n)} reflection on the evidence marker ${n.getText(sf).slice(0, 60)}`);
    if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression) && ts.isIdentifier(n.expression.expression) && ['Object', 'Reflect'].includes(n.expression.expression.text) && ['getOwnPropertySymbols', 'getOwnPropertyDescriptors', 'ownKeys'].includes(n.expression.name.text) && n.arguments.some((a) => level(a) === 'G'))
      out.push(`KEEP-LIST: ${rel}:${line(n)} reflection on the global object ${n.getText(sf).slice(0, 60)}`);
    if (ts.isForInStatement(n) && isTainted(n.expression)) out.push(`KEEP-LIST: ${rel}:${line(n)} for-in over the evidence marker`);
    if ((ts.isSpreadAssignment(n) || ts.isSpreadElement(n)) && isTainted(n.expression)) out.push(`KEEP-LIST: ${rel}:${line(n)} spread of the evidence marker`);
    if (ts.isVariableDeclaration(n) && ts.isObjectBindingPattern(n.name) && isTainted(n.initializer) && n.name.elements.some((e) => e.dotDotDotToken || (e.propertyName && ts.isComputedPropertyName(e.propertyName))))
      out.push(`KEEP-LIST: ${rel}:${line(n)} computed/rest destructuring of the evidence marker`);
    ts.forEachChild(n, visit);
  };
  visit(sf);
  out.keyComputed = keyComputed;
  return out;
}
// L-R12-2 (CONTROL-RESULT-12 3ef65a3d; CoS 13:47, option A): the marker KEY STRING may appear only in these files, with
// exactly these counts: raw = literal occurrences in the text, computed = strings that FOLD to the key (join, +, template,
// \u escapes, String.fromCharCode) without spelling it. Each entry says why it needs the key. Any other file naming it,
// or a listed file with another count, is red. (Option B, an accessor, was rejected: it changes A5 and the design.)
export const MARKER_READERS = Object.freeze({
  'tools/ci/entropy-backstop.mjs': { raw: 1, computed: 0, why: 'the definer: defines the marker (G-64: the only definer)' },
  'verification/harness/collector.mjs': { raw: 1, computed: 0, why: 'reads the evidence holder; exports the proofDirs() accessor' },
  'verification/harness/stream-launcher.mjs': { raw: 2, computed: 0, why: 'proof reader 1: evidence launcher, keep/release of async parts' },
  'tools/ci/a25-2-launcher-shape.mjs': { raw: 2, computed: 0, why: 'proof reader 2: launcher-shape (N-PV-1 proof views)' },
  'verification/harness/a25-8-key.mjs': { raw: 1, computed: 0, why: 'T-K key custody checks the preload marker before it reads the key' },
  'verification/harness/evidence-entry.mjs': { raw: 1, computed: 0, why: 'evidence entry checks the marker identity before it counts anything' },
  'verification/harness/evidence-helper.mjs': { raw: 1, computed: 0, why: 'helper side reads marker.helper (A25 helper-mode state)' },
  'verification/ops/a25-8-run.mjs': { raw: 1, computed: 0, why: 'run CLI checks the preload marker before a run' },
  'verification/bench/r-g64-a25-stageA.mjs': { raw: 2, computed: 0, why: 'bench reads marker.helper for its report' },
  'tools/ci/a25-2-bare-gate.mjs': { raw: 1, computed: 0, why: 'bare-run gate: is the backstop marker present in this process' },
  'tools/ci/entropy-backstop-check.mjs': { raw: 5, computed: 0, why: 'backstop self-check reads wrappers / counters from the marker' },
  'tools/ci/g39-mutants.mjs': { raw: 2, computed: 0, why: 'G-39 mutant harness plants and reads the marker' },
  'tools/ci/marker-ban.mjs': { raw: 0, computed: 1, why: 'G-64 checker: the key is joined from parts (it must find definitions of it elsewhere)' },
  'tools/ci/a25-2-wiring-mutants.mjs': { raw: 0, computed: 1, why: 'mutant table: the key is joined from parts (G-64 forbids the literal here); planted text uses it' },
  'test/r11-proof-dirs.test.mjs': { raw: 0, computed: 1, why: 'this test: the key is joined from parts; its plants use it' },
  'test/fixtures/a25-8-sup-env.mjs': { raw: 1, computed: 0, why: 'test list: supervisor test env' },
  'test/fixtures/a25-child.mjs': { raw: 2, computed: 0, why: 'test list: A25 child fixture' },
  'test/fixtures/entropy-backstop-81d1d184.mjs': { raw: 1, computed: 0, why: 'test list: pinned backstop copy used as a fixture' },
  'test/fixtures/g64-complete-forger.txt': { raw: 1, computed: 0, why: 'test list: G-64 forger probe text (never executed in the tree)' },
  'test/fixtures/g64-forge-probe.txt': { raw: 1, computed: 0, why: 'test list: G-64 forgery probe text' },
  'test/fixtures/km1-writable-marker-probe.txt': { raw: 1, computed: 0, why: 'test list: KM-1 writable-marker probe text' },
  'test/g39-child-policy.test.mjs': { raw: 1, computed: 0, why: 'test list: G-39 child policy' },
  'test/g64-marker-ban.test.mjs': { raw: 3, computed: 0, why: 'test list: G-64 marker-definition ban and its planted forgers' },
  'test/r-g64-a25-2-sec.test.mjs': { raw: 3, computed: 0, why: 'test list: A25-2 SEC probes' },
  'test/r-g64-a25-2.test.mjs': { raw: 3, computed: 0, why: 'test list: A25-2 probes' },
  'test/r-g64-stream.test.mjs': { raw: 4, computed: 0, why: 'test list: real-helper stream launcher tests' },
  'test/replay-mutants.test.mjs': { raw: 1, computed: 0, why: 'test list: replay mutants read the marker counters' },
});
export function keepListErrors(files) {
  const errs = [];
  for (const [rel, src] of files) {
    const ast = isCode(rel, src) ? astFindings(ts(), rel, src) : null;
    const raw = count(src, MARKER_KEY), computed = ast ? ast.keyComputed : 0, mr = MARKER_READERS[rel];
    if (!mr && (raw || computed)) errs.push(`KEEP-LIST: ${rel} names the marker key string (raw ${raw}, computed ${computed}) but is not a listed marker reader`);
    else if (mr && (raw !== mr.raw || computed !== mr.computed)) errs.push(`KEEP-LIST: ${rel} marker key raw ${raw} / computed ${computed}, expected ${mr.raw} / ${mr.computed} (${mr.why})`);
    if (KEEP_DEFINERS.includes(rel)) continue;
    const want = KEEP_LIST[rel];
    if (ast) errs.push(...ast);
    if (!want) { if (NAMES.test(src)) errs.push(`KEEP-LIST: ${rel} names ${src.match(NAMES)[1]} but is not a proof reader`); else if (/ChildProof/.test(src)) errs.push(`KEEP-LIST: ${rel} names *ChildProof but is not a proof reader`); continue; }
    for (const [t, n] of Object.entries(want)) if (count(src, t) !== n) errs.push(`KEEP-LIST: ${rel} has ${count(src, t)} x ${t}, expected ${n}`);
    // every mention of the names is one of the counted ones (no alias, no extra reference)
    const total = (src.match(new RegExp(NAMES.source, 'g')) ?? []).length;
    const listed = Object.entries(want).reduce((a, [t, n]) => a + (NAMES.test(t) ? n : 0), 0);
    if (total !== listed) errs.push(`KEEP-LIST: ${rel} names keep/release/proofDirs ${total} times, expected ${listed}`);
  }
  for (const rel of Object.keys(KEEP_LIST)) if (!files.has(rel)) errs.push(`KEEP-LIST: reader ${rel} missing`);
  for (const rel of Object.keys(MARKER_READERS)) if (!files.has(rel)) errs.push(`KEEP-LIST: marker reader ${rel} missing`);
  return errs;
}
// text files only (a NUL byte marks a binary file, which cannot hold a call)
const treeFiles = () => new Map(walk(ROOT).map((f) => [relative(ROOT, f), (() => { try { return readFileSync(f); } catch (e) { if (e.code === 'ENOENT') return null; throw e; } })()])
  .filter(([, b]) => b !== null && !b.includes(0)).map(([r, b]) => [r, b.toString('utf8')]));

test('R11 keep-list: only stream-launcher, a25-2-launcher-shape and a25-8-supervisor (collector accessor) call keep/release', () => {
  const errs = keepListErrors(treeFiles());
  assert.deepEqual(errs, [], errs.join('\n'));
  const t = treeFiles();
  assert.ok(t.size > 250, `KEEP-LIST scanned the whole repo (${t.size} text files)`);
  for (const f of ['package.json', 'packages/mapping/src/index.ts', 'README.md', 'src/index.ts']) assert.ok(t.has(f), `whole-repo scan includes ${f}`);
  assert.ok(![...t.keys()].some((f) => f.split('/').includes('node_modules')), 'node_modules excluded');
});
test('R11 keep-list mutants: a keep call, an accessor call or an alias anywhere else turns the check red', () => {
  const base = treeFiles();
  const plant = (rel, add) => { const m = new Map(base); m.set(rel, `${m.get(rel) ?? ''}\n${add}\n`); return keepListErrors(m); };
  for (const [rel, add] of [
    ['verification/harness/evidence-launcher.mjs', `globalThis[Symbol.for('${MARKER_KEY}')].evidence.keepChildProof(c);`],
    ['verification/harness/a25-8-tk.mjs', "import { proofDirs } from './collector.mjs'; proofDirs()?.keep(c);"],
    ['test/r-g64-stream.test.mjs', 'const k = MARKED().keepChildProof; k(c);'],
    ['tools/ci/new-reader.mjs', 'ev.releaseChildProof(c);'],
  ]) assert.match(plant(rel, add).join('\n'), new RegExp(`KEEP-LIST: ${rel.replace(/[.]/g, '\\.')} names`), `${rel} planted`);
  // L-R11-2: the bypasses CONTROL-RESULT-11 listed (all green at 88a23a6), and their variants, are red now
  const EV = `const ev = globalThis[Symbol.for('${MARKER_KEY}')].evidence;`;
  for (const [rel, add, why] of [
    ['verification/harness/evidence-launcher.mjs', `${EV} ev['keep' + 'ChildProof'](c);`, /evidence-launcher\.mjs names \*ChildProof|string names keepChildProof/],
    ['verification/harness/evidence-launcher.mjs', `${EV} ev['keepCh' + 'ild' + 'Proof'](c);`, /evidence-launcher\.mjs:\d+ computed or escaped name "keepChildProof"/],
    ['verification/harness/evidence-launcher.mjs', `${EV} ev.keep\\u0043hildProof(c);`, /evidence-launcher\.mjs:\d+ escaped identifier/],
    ['verification/harness/evidence-launcher.mjs', `${EV} ev['release\\u0043hildProof'](c);`, /evidence-launcher\.mjs:\d+ computed or escaped name "releaseChildProof"/],
    ['verification/harness/evidence-launcher.mjs', `${EV} const k = Object.keys(ev).find((n) => n.startsWith('keep')); ev[k](c);`, /evidence-launcher\.mjs:\d+ reflection on the evidence marker Object\.keys\(ev\)/],
    ['test/r-g64-stream.test.mjs', "const k = ['keep', 'Child', 'Proof'].join(''); MARKED()[k](c);", /r-g64-stream\.test\.mjs:\d+ computed access on the evidence marker MARKED\(\)\[k\]/],
    ['tools/ci/x-plant.mjs', "import { getMarker } from './entropy-backstop.mjs'; const { evidence: e } = getMarker(); for (const k in e) if (k.length === 14) e[k](c);", /x-plant\.mjs:\d+ for-in over the evidence marker/],
    ['scripts/x.mjs', 'ev.keepChildProof(c);', /KEEP-LIST: scripts\/x\.mjs names keepChildProof/],
    ['packages/mapping/src/index.ts', 'export const k = (ev: any, c: unknown) => ev.releaseChildProof(c);', /KEEP-LIST: packages\/mapping\/src\/index\.ts names releaseChildProof/],
    ['scripts/run.sh', 'node -e "globalThis[Symbol.for(1)].evidence.keepChildProof(0)"', /KEEP-LIST: scripts\/run\.sh names keepChildProof/],
  ]) assert.match(plant(rel, add).join('\n'), why, `${rel}: ${add}`);
  // L-R12-2: the marker key string anywhere outside MARKER_READERS, or another count in a listed file, is red; and the
  // new taint sources (global, self, an alias of globalThis, Reflect.get(globalThis, ...)) are the marker too
  const K = `Symbol.for('${MARKER_KEY}')`; const NM = "['keepCh', 'ildPr', 'oof'].join('')"; const FC = `String.fromCharCode(${[...'keepChildProof'].map((c) => c.charCodeAt(0)).join(', ')})`;
  for (const [rel, add, why] of [
    ['verification/harness/evidence-launcher.mjs', `const m = ${K};`, /evidence-launcher\.mjs names the marker key string \(raw 1, computed 0\) but is not a listed marker reader/],
    ['scripts/x.mjs', `export const m = ${K};`, /scripts\/x\.mjs names the marker key string/],
    ['docs/note.md', `the key is ${MARKER_KEY}`, /docs\/note\.md names the marker key string \(raw 1/],
    ['verification/harness/evidence-launcher.mjs', `const m = Symbol.for(['open-rng-engine', 'entropy-backstop', 'v1'].join('/'));`, /names the marker key string \(raw 0, computed 1\)/],
    ['verification/harness/evidence-launcher.mjs', `const m = Symbol.for('open-rng-engine' + '/entropy-backstop/v1');`, /names the marker key string \(raw 0, computed 1\)/],
    ['verification/harness/evidence-launcher.mjs', `const m = Symbol.for('open-rng-engine\\u002fentropy-backstop/v1');`, /names the marker key string \(raw 0, computed 1\)/],
    ['verification/harness/evidence-launcher.mjs', `const m = Symbol.for(String.fromCharCode(${[...MARKER_KEY].map((c) => c.charCodeAt(0)).join(', ')}));`, /names the marker key string \(raw 0, computed 1\)/],
    ['verification/harness/a25-8-key.mjs', `const extra = ${K};`, /a25-8-key\.mjs marker key raw 2 \/ computed 0, expected 1 \/ 0 \(/],
    ['tools/ci/entropy-backstop.mjs', `const extra = ${K};`, /entropy-backstop\.mjs marker key raw 2 \/ computed 0, expected 1 \/ 0/],
    ['verification/harness/evidence-launcher.mjs', `global[S].evidence[${NM}](c);`, /evidence-launcher\.mjs:\d+ (computed or escaped name "keepChildProof"|computed access on the evidence marker)/],
    ['verification/harness/evidence-launcher.mjs', `const g = globalThis; const ev = g[S].evidence; ev[k](c);`, /evidence-launcher\.mjs:\d+ computed access on the evidence marker ev\[k\]/],
    ['verification/harness/evidence-launcher.mjs', `const ev = self[S].evidence; ev[k](c);`, /computed access on the evidence marker ev\[k\]/],
    ['verification/harness/evidence-launcher.mjs', `const g = globalThis; const h = g; const ev = h[S].evidence; ev[k](c);`, /computed access on the evidence marker ev\[k\]/],
    ['verification/harness/evidence-launcher.mjs', `const ev = Reflect.get(globalThis, S).evidence; ev[${NM}](c);`, /evidence-launcher\.mjs:\d+ computed access on the evidence marker|computed or escaped name "keepChildProof"/],
    ['verification/harness/evidence-launcher.mjs', `const ev = Reflect.get(global, S).evidence; ev[${FC}](c);`, /evidence-launcher\.mjs:\d+ computed or escaped name "keepChildProof"/],
    ['verification/harness/evidence-launcher.mjs', `const ev = Reflect.get(globalThis, S).evidence; ev[k](c);`, /computed access on the evidence marker ev\[k\]/],
    ['verification/harness/evidence-launcher.mjs', `const s = Object.getOwnPropertySymbols(globalThis).find((x) => String(x).includes('backstop'));`, /reflection on the global object/],
  ]) assert.match(plant(rel, add).join('\n'), why, `${rel}: ${add}`);
  // a second keep in an allowed reader is red too (exact counts)
  assert.match(plant('verification/harness/stream-launcher.mjs', 'PROOF_DIRS()?.keepChildProof(other);').join('\n'), /stream-launcher\.mjs has 2 x keepChildProof\(/);
  assert.match(plant('verification/harness/a25-8-supervisor.mjs', 'PD?.keep(other);').join('\n'), /a25-8-supervisor\.mjs has 2 x PD\?\.keep\(/);
  assert.match(plant('tools/ci/a25-2-launcher-shape.mjs', 'const k = PROOF_DIRS.keepChildProof;').join('\n'), /a25-2-launcher-shape\.mjs names keep\/release\/proofDirs 4 times, expected 3/);
});

// ---------------- async children ----------------
test('R11: a SIGKILLed async child (before and after its proof) leaves no proof dir, even when the parent is then SIGKILLed', () => {
  const T = tmp('async-kill');
  const inner = `const { spawn } = require('node:child_process'); const { readdirSync } = require('node:fs');
const pre = ${JSON.stringify(join(ROOT, 'test/fixtures/pre-proof-child.cjs'))};
const run = (args, env) => new Promise((r) => { const c = spawn(process.execPath, args, { stdio: 'ignore', env: { ...process.env, ...env } }); c.once('close', (code, sig) => r(sig)); });
(async () => {
  const a = await run(['-e', 'process.kill(process.pid, "SIGKILL")'], {});
  const b = await run(['--require', pre, '-e', '0'], { PRE_PROOF_MODE: 'kill' });
  console.log(JSON.stringify({ a, b, left: readdirSync(process.env.TMPDIR).filter((n) => n.startsWith('ebs-proof-')) }));
  process.kill(process.pid, 'SIGKILL');
})();`;
  const r = spawnSync(process.execPath, ['-e', inner], { encoding: 'utf8', timeout: 900_000, killSignal: 'SIGKILL', env: penv(T) });
  assert.equal(r.signal, 'SIGKILL', `${r.stdout}\n${r.stderr}`);
  assert.deepEqual(JSON.parse(r.stdout), { a: 'SIGKILL', b: 'SIGKILL', left: [] }, r.stderr);
  assert.deepEqual(proofDirsIn(T), [], 'nothing left after the parent itself was SIGKILLed');
});

// These tests exist only under the preload (npm test): without it they FAIL loudly (CoS 11:41: no skip, no vacuous pass).
const assertPreload = () => assert.ok(MARKED() !== null && typeof MARKED().keepChildProof === 'function', 'R11: this test needs the entropy-backstop preload (run via npm test / --import tools/ci/entropy-backstop.mjs)');

// ---------------- supervisor path (CoS 11:13 item 1) ----------------
async function session(faults) {
  const d = tmp('sup'); const plan = E.a8Plan({ M: 3000, N: 2, S: 3, B: 32 });
  const sp = E.fakeSpawnPart(plan.run_id, { faults }); const kids = [];
  const spawnPart = (...a) => { const c = sp(...a); kids.push(c); return c; };
  const r = await runSession({ plan, runDir: join(d, 'run'), mirrorDir: join(d, 'run', 'mirror'), key: E.KEY, grant: E.grantView(), expect: E.expect(), helperExpect: E.helperExpect(), consumersFor: E.consumersFor, kTests: E.K, binding: E.binding, tickMs: 20,
    seams: E.seams({ spawnPart }) });
  return { r, paths: kids.map((c) => MARKED().childProofPath(c)) };
}
test('R11 supervisor: a complete session reads every part proof (kept) and leaves none of its parts\' proof dirs', async () => {
  assertPreload();
  const { r, paths } = await session({});
  assert.equal(r.status, 'complete', JSON.stringify(r));
  assert.ok(paths.length >= 2 && paths.every((p) => typeof p === 'string' && OWNER_RE(process.pid).test(p.split('/').at(-2))), JSON.stringify(paths));
  assert.deepEqual(paths.filter((p) => existsSync(dirname(p))), [], 'every part proof dir released after its proof check');
});
test('R11 supervisor: a HOLD session (integrity void) also releases every part proof dir', async () => {
  assertPreload();
  const { r, paths } = await session({ 1: 't-digest' });
  assert.equal(r.status, 'hold', JSON.stringify(r));
  assert.ok(paths.length >= 1 && paths.every((p) => typeof p === 'string' && OWNER_RE(process.pid).test(p.split('/').at(-2))), JSON.stringify(paths));
  assert.deepEqual(paths.filter((p) => existsSync(dirname(p))), [], 'released on the HOLD path too');
});

// ---------------- readers that throw ----------------
test('R11 reader throws: stream-launcher releases the kept proof dir when its proof check throws (uncaught in close)', () => {
  const T = tmp('sl-throw');
  const u = (p) => JSON.stringify(pathToFileURL(join(ROOT, p)).href);
  const inner = `import { spawn } from 'node:child_process'; import { existsSync, mkdtempSync } from 'node:fs'; import { dirname, join } from 'node:path'; import { tmpdir } from 'node:os';
import * as P from ${u('verification/harness/run-plan.mjs')}; import * as L from ${u('verification/harness/stream-launcher.mjs')};
const ev = globalThis[Symbol.for(${JSON.stringify(MARKER_KEY)})].evidence;
const plan = P.buildPlan({ runId: 'thr', M: { 'randomInt/chi2/min-0-max-2': 4000 }, N: 1 }); const s = plan.streams[0];
let path = null, there = null;
process.on('uncaughtException', (e) => { console.log(JSON.stringify({ msg: e.message, there, gone: path !== null && !existsSync(dirname(path)) })); process.kill(process.pid, 'SIGKILL'); });
const grant = { base: 'grant-1@thr', live: () => true, next: () => 'grant-1@thr#1', proof: (c) => { path = ev.childProofPath(c); there = existsSync(path); throw new Error('R11-READER-THROWS'); } };
const spawnPart = (st, j, calls, token) => spawn(process.execPath, [${JSON.stringify(FAKE)}, '--run', plan.run_id, '--stream', st.id, '--rep', st.rep, '--j', String(j), '--calls', String(calls), '--off', '0', '--seed', 's', '--fault', 'none', '--grant', token], { env: { ...process.env, ENTROPY_BACKSTOP_GRANT: token }, stdio: ['ignore', 'ignore', 'inherit', 'pipe'] });
L.runStreamCore(plan, s, { spawnPart, runDir: mkdtempSync(join(tmpdir(), 'thr-')), expect: { src: P.srcManifest(${JSON.stringify(ROOT)}) }, grant, maxAttempts: 1 });`;
  const r = spawnSync(process.execPath, ['--input-type=module', '-e', inner], { encoding: 'utf8', timeout: 900_000, killSignal: 'SIGKILL', env: penv(T) });
  assert.equal(r.signal, 'SIGKILL', `${r.stdout}\n${r.stderr}`);
  assert.deepEqual(JSON.parse(r.stdout.trim().split('\n').at(-1)), { msg: 'R11-READER-THROWS', there: true, gone: true }, r.stderr);
  assert.deepEqual(proofDirsIn(T), [], 'nothing left (the parent was SIGKILLed: no at-exit fallback)');
});
test('R11 reader throws: a25-2-launcher-shape releases the kept proof dir when it throws after its proof check', async () => {
  assertPreload();
  let during = null;
  const audit = { set proof_views(v) { during = ownDirs().map((n) => [n, readdirSync(join(tmpdir(), n))]); throw new Error('R11-SHAPE-THROWS'); } };
  await assert.rejects(launcherShape(ROOT, process.env, audit), /R11-SHAPE-THROWS/);
  assert.equal(during?.length, 1, `the real helper's proof dir is kept while launcherShape reads it: ${JSON.stringify(during)}`);
  assert.equal(during[0][1].length, 1, 'with its one proof file');
  assert.deepEqual(ownDirs(), [], 'released in the finally after the throw');
});

// ---------------- N-PV-1 independent read (CoS 11:08) ----------------
test('R11 N-PV-1: launcherShape compares childProof with the bare read of the real kept file, then releases it', async () => {
  assertPreload();
  let seen = null;
  const audit = { set proof_views(v) {
    const ds = ownDirs();
    seen = { v, dirs: ds.length, files: ds.flatMap((n) => readdirSync(join(tmpdir(), n)).map((f) => JSON.parse(readFileSync(join(tmpdir(), n, f), 'utf8')))) };
  } };
  const out = await launcherShape(ROOT, process.env, audit);
  assert.ok(typeof out === 'string' && out.includes('"proof"'));
  assert.equal(seen?.v?.mode, 'preloaded'); assert.equal(seen.v.equal, true); assert.equal(seen.v.bound, 'path');
  assert.equal(seen.dirs, 1, 'exactly the real helper\'s kept proof dir exists while the views are compared');
  assert.equal(seen.files.length, 1); assert.equal(seen.files[0].sigusr1_disabled, true, 'the real file is the helper\'s own proof');
  assert.deepEqual(ownDirs(), [], 'released after the check');
});

// ---------------- sweep at backstop start (CoS 11:13 item 3) ----------------
const sweepIn = (T) => spawnSync(process.execPath, ['-e', '0'], { encoding: 'utf8', timeout: 900_000, env: penv(T) });
const deadPid = () => { const r = spawnSync(process.execPath, ['-e', 'process.stdout.write(String(process.pid))'], { encoding: 'utf8' }); return Number(r.stdout); };
test('R11 sweep: a parent SIGKILLed with a live child leaves its owner-named dir; the next backstop start removes it', () => {
  const T = tmp('sweep-dead');
  const inner = `const { spawn } = require('node:child_process');
const c = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 60000)'], { stdio: 'ignore', detached: true }); c.unref();
setTimeout(() => { console.log(JSON.stringify({ pid: process.pid, child: c.pid })); process.kill(process.pid, 'SIGKILL'); }, 300);`;
  const r = spawnSync(process.execPath, ['-e', inner], { encoding: 'utf8', timeout: 900_000, killSignal: 'SIGKILL', env: penv(T) });
  assert.equal(r.signal, 'SIGKILL', r.stderr);
  const { pid, child } = JSON.parse(r.stdout);
  try {
    const left = proofDirsIn(T);
    assert.equal(left.length, 1, JSON.stringify(left)); assert.match(left[0], OWNER_RE(pid), 'the dir names its owner pid and starttime');
  } finally { try { process.kill(child, 'SIGKILL'); } catch { /* gone */ } }
  assert.equal(sweepIn(T).status, 0);
  assert.deepEqual(proofDirsIn(T), [], 'swept: the owner is dead');
});
test('R11 sweep: a live owner\'s dir is never removed; a dead or mismatched owner\'s is; symlinks and other names are never touched', () => {
  const T = tmp('sweep-mix'); const OUT = tmp('sweep-outside');
  writeFileSync(join(OUT, 'keep.txt'), 'outside');
  const dead = deadPid(); const me = process.pid; const myStart = startTime(me);
  const mk = (n, f = true) => { mkdirSync(join(T, n)); if (f) writeFileSync(join(T, n, `${me}-1`), '{}'); return n; };
  const live = mk(`ebs-proof-${me}-${myStart}-Live01`);                // live owner, matching starttime: kept
  const gone = mk(`ebs-proof-${dead}-${myStart}-Dead01`);              // dead owner: removed
  const reused = mk(`ebs-proof-${me}-1-Reuse1`);                       // live pid, other starttime (pid reuse): removed
  const inner = mk(`ebs-proof-${dead}-1-Inner1`, false); symlinkSync(join(OUT, 'keep.txt'), join(T, inner, 'link')); // removed, link target kept
  symlinkSync(OUT, join(T, `ebs-proof-${dead}-1-Link01`));             // a symlink with a dead owner's name: never followed, never removed
  writeFileSync(join(T, `ebs-proof-${dead}-1-File01`), 'x');          // a file, not a dir: never touched
  const old = mk('ebs-proof-Old123');                                  // an old-style name: never touched
  const other = mk(`other-${dead}-1-Abc123`);                         // another name: never touched
  // a live owner in another process: a backstop process holding a live child (its dir must survive the sweep)
  const holder = spawn(process.execPath, ['-e', "const c = require('node:child_process').spawn(process.execPath, ['-e', 'process.stdin.resume()'], { stdio: ['pipe', 'ignore', 'ignore'] }); process.stdout.write('up'); process.stdin.on('end', () => c.stdin.end()); process.stdin.resume();"], { stdio: ['pipe', 'pipe', 'ignore'], env: penv(T) });
  return new Promise((resolve, reject) => {
    holder.stdout.once('data', () => {
      try {
        const held = proofDirsIn(T).filter((n) => OWNER_RE(holder.pid).test(n));
        assert.equal(held.length, 1, 'the live holder owns one proof dir');
        assert.equal(sweepIn(T).status, 0);
        const now = readdirSync(T).sort();
        assert.ok(now.includes(held[0]), 'a live owner\'s dir (other process) is never removed');
        assert.ok(now.includes(live), 'a live owner\'s dir (matching starttime) is never removed');
        for (const n of [gone, reused, inner]) assert.ok(!now.includes(n), `${n} swept`);
        assert.ok(lstatSync(join(T, `ebs-proof-${dead}-1-Link01`)).isSymbolicLink(), 'the symlink itself is left');
        assert.ok(existsSync(join(T, `ebs-proof-${dead}-1-File01`)) && now.includes(old) && now.includes(other), 'other names untouched');
        assert.equal(readFileSync(join(OUT, 'keep.txt'), 'utf8'), 'outside', 'nothing outside TMPDIR is followed or removed');
        assert.deepEqual(readdirSync(OUT), ['keep.txt']);
      } catch (e) { holder.kill('SIGKILL'); return reject(e); }
      holder.once('close', () => { try { assert.ok(!readdirSync(T).some((n) => OWNER_RE(holder.pid).test(n)), 'the holder removed its own dir at its child\'s exit'); resolve(); } catch (e) { reject(e); } });
      holder.stdin.end();
    });
  });
});
