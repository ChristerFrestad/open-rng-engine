#!/usr/bin/env node
// A25-2 wiring mutants M39–M55 (Backend). Each mutant is one exact, single-occurrence text edit in a copy of the
// tracked tree; it is KILLED when its named test(s) fail on the copy. HEAVY (one process tree per mutant): run only in a
// HoQ slot (Addendum A). `--dry` is light: it only checks that every edit applies exactly once on this tree.
// Usage: node tools/ci/a25-2-wiring-mutants.mjs [--dry] [--only M39,M40]
import { spawnSync } from 'node:child_process';
import { appendFileSync, copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('../..', import.meta.url)).replace(/\/$/, '');
const BS = 'tools/ci/entropy-backstop.mjs', SL = 'verification/harness/stream-launcher.mjs';
const W = 'test/r-g64-a25-2-wiring.test.mjs', ST = 'test/r-g64-stream.test.mjs';
const BARE = 'test/r-g64-a25-bare.mjs', LD = 'tools/ci/a25-lockdown.mjs';
const SEC = 'test/r-g64-a25-2-sec.test.mjs', LDT = 'test/a25-lockdown.test.mjs';
const R11 = 'test/r11-proof-dirs.test.mjs';
// L-R12-2: the marker key is joined from parts (G-64 forbids the literal in this file); the planted keep calls below name
// keepChildProof only through join / String.fromCharCode, so they are caught by the key rule and the new taint sources.
const MKEY = ['open-rng-engine', 'entropy-backstop', 'v1'].join('/');
const FCC = [...'keepChildProof'].map((c) => c.charCodeAt(0)).join(', ');
// killOn: the kill counts only if the test output shows that exact assertion failing (HoQ 22:22: "killed on its exit code").
const onCode = (c) => new RegExp(`expected: ${c}\\b`);
export const MUTANTS = Object.freeze([
  { id: 'M40', what: 'mainIsHelper always true (v1.5: now gates helper.loaded(), D22-4 in the preload)', file: BS, from: "const mainIsHelper = MAIN_URL !== null && VIEW.entries.has(HELPER_MAIN_REL) && MAIN_URL === pathToFileURL(join(VIEW.root, HELPER_MAIN_REL)).href;", to: 'const mainIsHelper = true;', test: [SEC, 'helper\\.loaded\\(\\) lists'], killOn: /LOADED-OTHER/ },
  { id: 'M43', what: 'module.register left unguarded (v1.5: call-time refusal, both modes)', edits: [[BS, "    Object.defineProperty(nodeModule, 'register', { value: refuseRegister, writable: false, configurable: false, enumerable: true });\n", ''], [BS, ' || nodeModule.register !== refuseRegister) helperAbort(EXIT_A25_IMPORT, \'hook guard not in place\');', ") helperAbort(EXIT_A25_IMPORT, 'hook guard not in place');"]], test: [W, 'W-late\\(c\\)'], killOn: onCode(94) },
  { id: 'M44', what: 'advisory manifest sha not compared with the grant digest', file: BS, from: 'if (HELPER_MODE && ADVISORY_SHA256 !== null && ADVISORY_SHA256 !== MANIFEST_SHA256) earlyExit(', to: 'if (false) earlyExit(', test: [ST, 'advisory'], killOn: onCode(90) },
  { id: 'M45', what: 'proof manifest_sha256 not compared in the launcher', file: SL, from: 'else if (ctx.helperExpect.manifest_sha256 !== null && pr.manifest_sha256 !== ctx.helperExpect.manifest_sha256)', to: 'else if (false)', test: [ST, '^W6'], killOn: /expected: false/ },
  { id: 'M46', what: 'registerRefuseHook not one-shot', file: BS, from: "  if (REFUSE_HOOK !== null || typeof fn !== 'function') {", to: "  if (typeof fn !== 'function') {", test: [W, '^W2:'], killOn: onCode(87) },
  { id: 'M47', what: 'manifest file digest not compared with the grant digest (swapped manifest passes)', file: 'tools/ci/a25-manifest.mjs', from: "  if (sha(bytes) !== expectedSha) return { ok: false, code: EXIT_A25_MANIFEST_DIGEST, why: 'manifest file digest differs from the bound digest' };\n", to: '', test: [W, '^W4:'], killOn: onCode(90) },
  { id: 'M48', what: 'lockdown not installed in helper mode', file: BS, from: '  installLockdown({ isManifestUrl: makeIsManifestUrl(VIEW, A25_DYNAMIC_BUILTINS), abort: helperAbort, registerRefuseHook });\n', to: '', test: [W, 'W1c'], killOn: onCode(94) },
  { id: 'M49', what: 'scheme check skips data: (CTO ruling c)', file: BS, from: "const SCHEME_OK = (u) => u === HELPER_GATE_URL || u.startsWith('file:')", to: "const SCHEME_OK = (u) => u === HELPER_GATE_URL || u.startsWith('data:') || u.startsWith('file:')", test: [W, 'W-scheme'], killOn: /resolve: scheme not allowed in helper mode: data:/ }, // slot 1: the static data: case is now the first to fail (load's file-URL check still exits 89, so the kill is on the scheme-check message assertion)
  { id: 'M55', what: 'positional consumer window unwrap removed (F-MI-1)', file: SL, from: 'add: (win) => a.add(win[0])', to: 'add: (win) => a.add(win)', test: [ST, '^F-MI-1'], killOn: /positional: outcome is not a permutation of 52/ },
  // A25-M11 retirement: one kill per refusal on the parentless-code paths (HoQ 22:22 (2)).
  { id: 'M50', what: 'eval refusal removed (M11 replacement)', file: LD, from: "    [globalThis, 'eval', codegenStub('eval')],\n", to: '', test: [BARE, 'M50\\)'], killOn: onCode(91) },
  { id: 'M51', what: 'new Function refusal removed (M11 replacement)', file: LD, from: '  locks[1][2] = FnStub;\n  locks.push([Function.prototype, \'constructor\', FnStub]);\n', to: "  locks[1][2] = Function;\n", test: [BARE, 'M51\\)'], killOn: onCode(91) },
  { id: 'M52', what: "getBuiltinModule('vm') refusal removed (M11 replacement)", file: LD, from: "      if (b !== null && apply(setHas, FORBIDDEN, [b])) die(EXIT_A25_FORBIDDEN_MODULE, `process.getBuiltinModule('${String(id)}')`);\n", to: '', test: [BARE, 'M52\\)'], killOn: onCode(92) },
  { id: 'M53', what: 'helper node:vm refusal removed (lockdown resolve + backstop load re-check; M11 replacement)', edits: [[LD, "      if (b !== null && apply(setHas, FORBIDDEN, [b])) die(EXIT_A25_FORBIDDEN_MODULE, `module ${url}", "      if (false) die(EXIT_A25_FORBIDDEN_MODULE, `module ${url}"], [BS, "        builtinLoadCheck(url, 'load');\n", '']], test: [W, 'W1b'], killOn: onCode(92) },
  // R-A25-2-SEC (design v1.5): M39, M41, M42 and M54 are RETIRED, their code is gone with the late-hook allowance
  // (registerHooks/register now refuse at call time, 94). One kill per ruling item, each on its exact exit code.
  { id: 'M56', what: 'item 1: hook guard not installed (late registerHooks/register allowed again)', file: BS, from: '  installHookGuard();\n', to: '', test: [SEC, 'item 1, normal mode'], killOn: onCode(94) },
  { id: 'M57', what: 'item 2: binding allowlist not enforced in helper mode', file: BS, from: '    if (BINDING_ALLOWLIST_ON && !HELPER_BINDING_ALLOW.includes(String(name))) {', to: '    if (false) {', test: [SEC, 'p5/p5b'], killOn: onCode(92) },
  { id: 'M58', what: 'item 3: process._debugProcess/_debugEnd not locked', file: BS, from: "  for (const k of ['_debugProcess', '_debugEnd', '_startProfilerIdleNotifier', '_stopProfilerIdleNotifier']) {", to: '  for (const k of []) {', test: [SEC, 'p9/p9b'], killOn: /process\\._debugProcess refused in helper mode/ }, // slot 1: the L-SEC-2 SIGUSR1 listener still exits 92, so the kill is on the _debugProcess message assertion
  { id: 'M59', what: 'item 3: node:test allowed AND the helper-mode child_process refusal removed (spawn through node:test)', edits: [[LD, "'repl', 'test', 'test/reporters']);", "'repl']);"], [BS, '      if (HELPER_MODE) helperAbort(EXIT_A25_FORBIDDEN_MODULE, `child_process.${name} refused in helper mode`);', '      if (false) helperAbort(EXIT_A25_FORBIDDEN_MODULE, `child_process.${name} refused in helper mode`);']], test: [SEC, 'p6/p6b'], killOn: onCode(92) },
  { id: 'M60', what: 'item 3: node:test and node:test/reporters not forbidden', file: LD, from: "'repl', 'test', 'test/reporters']);", to: "'repl']);", test: [SEC, 'node:test is a forbidden builtin'], killOn: onCode(92) },
  { id: 'M61', what: 'item 4: node: load result not checked (source or non-builtin format passes)', file: BS, from: "        if (!rb || rb.format !== 'builtin' || rb.source != null) helperAbort(", to: '        if (false) helperAbort(', test: [SEC, 'item 4'], killOn: onCode(89) },
  { id: 'M62', what: 'item 5: WebAssembly not locked', file: BS, from: "  if (WA && typeof WA === 'object') {", to: '  if (false) {', test: [SEC, 'p4 \\(item 5\\)'], killOn: onCode(91) },
  { id: 'M63', what: 'item 7: helper mode env var not cleared after reading', file: BS, from: 'if (HELPER_MODE) delete process.env[HELPER_MODE_ENV];', to: '', test: [SEC, 'p11'], killOn: /ENV-LIVE/ },
  { id: 'M64', what: 'item 2: lockdown accepts a foreign non-configurable process.binding guard (one-guard check removed)', file: LD, from: "  } else if (!(typeof process.binding === 'function' && process.binding._backstopBinding === true)) {", to: '  } else if (false) {', test: [SEC, 'one guard'], killOn: onCode(92) },
  { id: 'M65', what: 'item 1 (D22-4 in the preload): helper.loaded() records nothing', file: BS, from: "  const recordLoaded = (rel) => { if (mainIsHelper && rel.startsWith('src/'))", to: "  const recordLoaded = (rel) => { if (false)", test: [SEC, 'helper\\.loaded\\(\\) lists'], killOn: /LOADED-HELPER/ },
  { id: 'M66', what: 'L-SEC-2: SIGUSR1 listener not installed (an outside SIGUSR1 starts the inspector)', file: BS, from: "  process.on('SIGUSR1', function backstopSigusr1()", to: "  if (false) process.on('SIGUSR1', function backstopSigusr1()", test: [SEC, 'L-SEC-2 \\(found'], killOn: onCode(92) },
  // int-v8 (CTO rulings (a), (c); AI Eng review note 1; HoQ/CTO test-33 condition).
  { id: 'M67', what: 'CTO (c): node:test allowed AND the helper-mode child_process refusal falls through (catchable throw, not 92 at the spawn)', edits: [[LD, "'repl', 'test', 'test/reporters']);", "'repl']);"], [BS, '      if (HELPER_MODE) helperAbort(EXIT_A25_FORBIDDEN_MODULE, `child_process.${name} refused in helper mode`);', '      if (HELPER_MODE) throw new NativeError(`child_process.${name} refused in helper mode`);']], test: [SEC, 'p6/p6b'], killOn: onCode(92) },
  { id: 'M68', what: 'CTO (a): --disable-sigusr1 dropped from the launcher helper argv', file: SL, from: "  return ['--disable-sigusr1', ...heap, '--import', BACKSTOP, HELPER,", to: "  return [...heap, '--import', BACKSTOP, HELPER,", test: [SEC, 'L-SEC-2b'], killOn: /SIGUSR1-SPAWN/ },
  { id: 'M69', what: 'CTO (a): launcher does not check the proof\'s sigusr1_disabled', file: SL, from: "    else if (ctx.helperExpect.manifest_sha256 !== null && pr.sigusr1_disabled !== true)", to: '    else if (false)', test: [ST, 'L-SEC-2 \\(int-v8\\)'], killOn: /PROOF-SIGUSR1/ },
  { id: 'M70', what: 'AI Eng note 1: lockdown registers its hooks through the live (guarded) registerHooks instead of the evaluation-time capture', file: LD, from: '  REGISTER_HOOKS({', to: '  registerHooks({', test: [LDT, 'evaluation-time registerHooks capture'], killOn: /LD-CAPTURE/, modes: { bare: /LD-CAPTURE: exit 7\b/, preloaded: /LD-CAPTURE: exit 94\b/ } }, // slot 1: survived on the SEC test (bare runner; helper mode installs the lockdown before the guard)
  { id: 'M71', what: 'test 33 cause: the stub-hook direct cases run in a child that carries the backstop preload', file: LDT, from: '    else expectAbort(code, body, { bare: true });', to: '    else expectAbort(code, body, { bare: true, preload: true });', test: [LDT, 'direct native/spawn entry points abort'], killOn: /NOT-BARE/ },
  { id: 'M72', what: 'int-v8 (found in the allowlist work): the backstop\'s childProof drops sigusr1_disabled, so the launcher reads none', file: BS, from: ', sigusr1_disabled: body.sigusr1_disabled ?? null } : { invalid: true }', to: ' } : { invalid: true }', test: [SEC, 'L-SEC-2c'], killOn: /CHILDPROOF-SIGUSR1/ },
  { id: 'M73', what: 'CTO int-v8 (1)(iii): one non-allowlisted launcher-facing field changes (T gains a field)', file: 'verification/harness/evidence-helper.mjs', from: 'out(jsonFrame(FRAME.T, { count, payload_sha256:', to: 'out(jsonFrame(FRAME.T, { count, extra: 0, payload_sha256:', test: [ST, 'CTO \\(1\\) on helper'], killOn: /SHAPE-9B7A1D8/ },
  { id: 'M74', what: 'CTO int-v8 r2: allowlist A4 accepts the parent pid', file: 'tools/ci/a25-2-launcher-shape.mjs', from: ' && pid !== parentPid && ', to: ' && ', test: [ST, 'allowlist A4/A5 are typed'], killOn: /A4-CHECK parent pid/ },
  { id: 'M75', what: 'CTO int-v8 r2: allowlist A4 accepts a non-integer pid', file: 'tools/ci/a25-2-launcher-shape.mjs', from: 'return Number.isInteger(pid) && pid > 1', to: 'return pid > 1', test: [ST, 'allowlist A4/A5 are typed'], killOn: /A4-CHECK non-integer/ },
  { id: 'M76', what: 'CTO int-v8 r2: allowlist A5 accepts a digest that does not match the recomputed manifest', file: 'tools/ci/a25-2-launcher-shape.mjs', from: ' && v === recomputed; }', to: '; }', test: [ST, 'allowlist A4/A5 are typed'], killOn: /A5-CHECK recompute mismatch/ },
  { id: 'M78', what: 'slot-1 A8: allowlist A8 accepts walks != gate_calls', file: 'tools/ci/a25-2-launcher-shape.mjs', from: ' && a25.walks === a25.gate_calls && ', to: ' && ', test: [ST, 'allowlist A4/A5 are typed'], killOn: /A8-CHECK walks differ/ },
  { id: 'M79', what: 'CTO A8 (2): allowlist A8 accepts gate_calls < calls (lower bound removed)', file: 'tools/ci/a25-2-launcher-shape.mjs', from: ' && a25.gate_calls >= A8_LOWER; }', to: '; }', test: [ST, 'allowlist A4/A5 are typed'], killOn: /A8-CHECK below calls/ },
  { id: 'M81', what: 'CTO r5 (Sec N-A8-UB): the A8 upper bound is removed, so gate_calls > U is no FINDING+HOLD', file: 'tools/ci/a25-2-launcher-shape.mjs', from: '{ if (a25.gate_calls > A8_UPPER) throw new Error(', to: '{ if (false) throw new Error(', test: [ST, 'allowlist A4/A5 are typed'], killOn: /A8-UB above U is a FINDING\+HOLD/ },
  { id: 'M82', what: 'CTO r5: the A8 lower bound goes back to >= calls instead of the exact minimum 2040', file: 'tools/ci/a25-2-launcher-shape.mjs', from: ' && a25.gate_calls >= A8_LOWER; }', to: ' && a25.gate_calls >= calls; }', test: [ST, 'allowlist A4/A5 are typed'], killOn: /A8-CHECK below the minimum 2040/ },
  { id: 'M83', what: 'HoQ r5 (Quant): checkA8 applies the A8 bounds without asserting the pinned configuration (shuffle n=52, calls 40)', file: 'tools/ci/a25-2-launcher-shape.mjs', from: ' && rep === A8_CONFIG.rep && calls === A8_CONFIG.calls && ', to: ' && ', test: [ST, 'allowlist A4/A5 are typed'], killOn: /A8-CHECK unpinned config calls/ },
  { id: 'M84', what: 'CTO/HoQ r5 M3b ruling (b): a CommonJS route appears under src/ or verification/harness, or a .node under any manifest root (CTO r6 (i)); Sec N-CJS-1 (r7): .cts, process.dlopen, Module._load, module.require (one plant per run, 11 plants: + ci-dlopen, exempt-grow (HoQ r7))', test: [ST, 'no CommonJS route under src'], plants: {
    cjs: { path: 'src/a25-plant.cjs', content: 'module.exports = 1;\n', killOn: /CJS-GUARD \.cjs/ },
    node: { path: 'verification/harness/a25-plant.node', content: '', killOn: /CJS-GUARD \.node in src\/verification/ },
    'node-toolsci': { path: 'tools/ci/a25-plant.node', content: '', killOn: /CJS-GUARD \.node in tools\/ci/ },
    cts: { path: 'src/a25-plant.cts', content: 'export const x = 1;\n', killOn: /CJS-GUARD \.cts/ },
    dlopen: { path: 'verification/harness/a25-plant-dl.mjs', content: "export const f = (m) => process.dlopen(m, 'a25-plant.node');\n", killOn: /CJS-GUARD process\.dlopen/ },
    'module-load': { path: 'tools/ci/a25-plant-ml.mjs', content: "import Module from 'node:module';\nexport const f = () => Module._load('node:fs');\n", killOn: /CJS-GUARD Module\._load/ },
    'module-require': { path: 'src/a25-plant-mr.ts', content: "export const f = () => module.require('node:fs');\n", killOn: /CJS-GUARD module\.require/ },
    require: { path: 'verification/harness/a25-plant-req.mjs', content: "export const x = require('node:fs');\n", killOn: /CJS-GUARD require\(/ },
    createRequire: { path: 'src/a25-plant-cr.ts', content: "import { createRequire } from 'node:module';\nexport const r = createRequire(import.meta.url);\n", killOn: /CJS-GUARD createRequire/ },
    'ci-dlopen': { path: 'tools/ci/a25-plant-ci.mjs', content: "export const f = (m) => process.dlopen(m, 'a25-plant-ci.node');\n", killOn: /CJS-GUARD process\.dlopen/ },
    'exempt-grow': { path: 'tools/ci/g39-mutants.mjs', append: true, content: "\n// a25 exempt-grow plant\nexport const g = (m) => process.dlopen(m, 'a25-plant-grow.node');\n", killOn: /CJS-GUARD exemption count tools\/ci\/g39-mutants\.mjs process\.dlopen/ } } },
  { id: 'M85', what: 'Sec N-PV-1 (int-v8 r7): PROOF-VIEWS-EQUAL no longer compares the path-bound bare view with childProof', file: 'tools/ci/a25-2-launcher-shape.mjs', from: '  if (JSON.stringify(bare) !== JSON.stringify(pr)) throw new Error(`PROOF-VIEWS-EQUAL: preloaded', to: '  if (false) throw new Error(`PROOF-VIEWS-EQUAL: preloaded', test: [ST, 'N-PV-1: PROOF-VIEWS-EQUAL binds'], killOn: /PV-PATH mismatch refused/ },
  { id: 'M86', what: 'CTO int-v8 r8: src/entropy/index.ts re-exports the raw CSPRNG import again', file: 'src/entropy/index.ts', from: "import { randomFillSync } from 'node:crypto';\n", to: "import { randomFillSync } from 'node:crypto';\nexport { randomFillSync };\n", test: ['test/entropy-exports.test.mjs', 'r8 ENTROPY-EXPORTS'], killOn: /ENTROPY-EXPORTS static exactly \{fillBuffer\}/ },
  { id: 'M87', what: 'CTO int-v8 r8 A9(c): one byte of src/entropy/index.ts changes (a comment); the recompute agrees, the pin must not', file: 'src/entropy/index.ts', from: '// PH1 skeleton: module boundary', to: '// PH1 skeleton; module boundary', test: [ST, 'CTO \\(1\\) on helper'], killOn: /A9\(c\) H\.src_before equals the pinned r8 literal/ },
  { id: 'M88', what: 'HoQ int-v8 r8 A9(d): A9 widens to a 4th value (the src/index.ts sha in H.loaded)', file: ST, from: "(p === A9_ENTROPY ? [p, gold.H.loaded", to: "(p === A9_ENTROPY || p === 'src/index.ts' ? [p, gold.H.loaded", test: [ST, 'A9 \\(int-v8 r8\\)'], killOn: /A9 closed: src\/index\.ts sha is never substituted/ },
  { id: 'M89', what: 'HoQ int-v8 r8 A9(d): A9 drops the recompute and pin equality (any 64-hex accepted)', file: ST, from: "  assert.equal(v, recomputed, `A9(b) ${label} equals the independent recompute`);\n  assert.equal(v, pin, `A9(c) ${label} equals the pinned r8 literal`);\n", to: '', test: [ST, 'A9 \\(int-v8 r8\\)'], killOn: /A9 tampered 64-hex value refused/ },
  { id: 'M90', what: 'CoS 2026-12-16 A10: A10 widens to another value (the src/errors.ts sha in H.loaded)', file: ST, from: "(p === A10_MAPPING ? [p, gold.H.loaded", to: "(p === A10_MAPPING || p === 'src/errors.ts' ? [p, gold.H.loaded", test: [ST, 'A10 \\(F-002'], killOn: /A10 closed: src\/errors\.ts sha is never substituted/ },
  { id: 'M91', what: 'CoS 2026-12-16 A10: A10 widens to another value (the src/index.ts sha in H.loaded)', file: ST, from: "(p === A10_MAPPING ? [p, gold.H.loaded", to: "(p === A10_MAPPING || p === 'src/index.ts' ? [p, gold.H.loaded", test: [ST, 'A10 \\(F-002'], killOn: /A10 closed: src\/index\.ts sha is never substituted/ },
  { id: 'M92', what: 'CoS 2026-12-16 A10: A10 drops the recompute and pin check of the mapping entry (any 64-hex accepted)', file: ST, from: "  a9Check(h.loaded[2][1], rc.mapping, R8_MAPPING_SHA, 'H.loaded[src/mapping/index.ts]');\n", to: '', test: [ST, 'A10 \\(F-002'], killOn: /A10 tampered 64-hex mapping sha refused/ },
  { id: 'M80', what: 'CTO A8 (4b): the raw frame split reads the length big-endian', file: 'tools/ci/a25-2-launcher-shape.mjs', from: 'len = raw.readUInt32LE(o + 1)', to: 'len = raw.readUInt32BE(o + 1)', test: [ST, 'CTO \\(1\\) on helper'], killOn: /FRAME-SPLIT/ },
  // R11 proof-dir lifecycle (CoS 11:08 / 11:13 / 11:23). M90: N-PV-1's bare view becomes a snapshot of the preloaded
  // view (option (b), rejected): the independent-read unit test must refuse it. M91: kept proofs are removed at the child's
  // exit anyway (the keep is ignored): a real-helper / launcher-shape / supervisor read finds no proof. M92: a keep call
  // outside the three readers: the static keep-list must turn red.
  { id: 'M90', what: 'R11 (CoS 11:08): PROOF-VIEWS-EQUAL compares childProof with a snapshot of itself, not the bare read of the real file', file: 'tools/ci/a25-2-launcher-shape.mjs', from: "  const bare = exact(readFileSync(path, 'utf8'), 'proof');", to: '  const bare = JSON.parse(JSON.stringify(pr)); // snapshot', test: [ST, 'N-PV-1: PROOF-VIEWS-EQUAL binds'], killOn: /PV-PATH mismatch refused/ },
  { id: 'M91', what: 'R11 (CoS 11:08): a kept async proof dir is removed at the child exit anyway (keep ignored)', file: BS, from: '          if (!keptProofs.has(child)) removeProofDir(proof);', to: '          removeProofDir(proof);', test: [R11, 'R11 N-PV-1'], killOn: /no valid hook-recorded proof/, modes: { preloaded: /no valid hook-recorded proof/ } },
  { id: 'M92', what: 'R11 (CoS 11:23): a keep call outside the three proof readers', file: 'verification/harness/evidence-launcher.mjs', from: 'export function contentDigest(result) {', to: "export const r11Plant = (ev, c) => ev.keepChildProof(c);\nexport function contentDigest(result) {", test: [R11, 'R11 keep-list: only'], killOn: /KEEP-LIST: verification\/harness\/evidence-launcher\.mjs names keepChildProof/, modules: true },
  { id: 'M77', what: 'AI Eng note 1: the lockdown test re-types a stale backstop marker key instead of reading it', file: LDT, from: '  return m[0][1];\n})();', to: "  return 'open-rng-engine/entropy-backstop/v0';\n})();", test: [LDT, 'marker key'], killOn: /MARK-KEY/ },
  // L-R11-2 (CONTROL-RESULT-11 d95da112; CoS 12:37): one mutant per bypass the control listed (all green at 88a23a6).
  // modules: the keep-list test parses with typescript, so the copy gets a node_modules symlink (read-only use).
  { id: 'M93', what: 'L-R11-2: keep call by string concatenation outside the readers', file: 'verification/harness/evidence-launcher.mjs', from: 'export function contentDigest(result) {', to: "export const r11Concat = (ev, c) => ev['keepCh' + 'ildProof'](c);\nexport function contentDigest(result) {", test: [R11, 'R11 keep-list: only'], killOn: /KEEP-LIST: verification\/harness\/evidence-launcher\.mjs:\d+ computed or escaped name "keepChildProof"/, modules: true },
  { id: 'M94', what: 'L-R11-2: keep call through a \\u escape in the identifier outside the readers', file: 'verification/harness/evidence-launcher.mjs', from: 'export function contentDigest(result) {', to: 'export const r11Esc = (ev, c) => ev.keep\\u0043hildProof(c);\nexport function contentDigest(result) {', test: [R11, 'R11 keep-list: only'], killOn: /KEEP-LIST: verification\/harness\/evidence-launcher\.mjs:\d+ escaped identifier keep\\u0043hildProof/, modules: true },
  { id: 'M95', what: 'L-R11-2: keep call found by an Object.keys lookup on the evidence marker outside the readers', file: 'verification/harness/evidence-launcher.mjs', from: 'export function contentDigest(result) {', to: "export const r11Keys = (c) => { const ev = globalThis[Symbol.for(process.env.R11_M)].evidence; const k = Object.keys(ev).find((n) => n.startsWith('keep')); return ev[k](c); };\nexport function contentDigest(result) {", test: [R11, 'R11 keep-list: only'], killOn: /KEEP-LIST: verification\/harness\/evidence-launcher\.mjs:\d+ reflection on the evidence marker Object\.keys\(ev\)/, modules: true },
  { id: 'M96', what: 'L-R11-2: keep call in a file outside src/ verification/ tools/ test/ (scripts/)', test: [R11, 'R11 keep-list: only'], modules: true,
    plants: { outside: { path: 'scripts/r11-plant.mjs', content: 'export const r11Out = (ev, c) => ev.keepChildProof(c);\n', killOn: /KEEP-LIST: scripts\/r11-plant\.mjs names keepChildProof/ } } },
  // L-R12-2 (CONTROL-RESULT-12 3ef65a3d; CoS 13:47, option A): the marker-key rule and the global / self / alias / Reflect.get
  // taint sources. Each planted keep call is green on b8a6007 / 33360ee (no literal key-name, no globalThis[...] source).
  { id: 'M97', what: 'L-R12-2: keep call through global[<marker key>] with a joined name outside the readers', file: 'verification/harness/evidence-launcher.mjs', from: 'export function contentDigest(result) {', to: `export const r12Global = (c) => global[Symbol.for('${MKEY}')].evidence[['keepCh', 'ildPr', 'oof'].join('')](c);\nexport function contentDigest(result) {`, test: [R11, 'R11 keep-list: only'], killOn: /KEEP-LIST: verification\/harness\/evidence-launcher\.mjs names the marker key string \(raw 1, computed 0\)/, modules: true },
  { id: 'M98', what: 'L-R12-2: keep call through an alias of globalThis with a joined name outside the readers', file: 'verification/harness/evidence-launcher.mjs', from: 'export function contentDigest(result) {', to: `const r12G = globalThis;\nexport const r12Alias = (c) => r12G[Symbol.for('${MKEY}')].evidence[['keepCh', 'ildPr', 'oof'].join('')](c);\nexport function contentDigest(result) {`, test: [R11, 'R11 keep-list: only'], killOn: /KEEP-LIST: verification\/harness\/evidence-launcher\.mjs names the marker key string \(raw 1, computed 0\)/, modules: true },
  { id: 'M99', what: 'L-R12-2: keep call through Reflect.get(globalThis, ...) with a String.fromCharCode name outside the readers', file: 'verification/harness/evidence-launcher.mjs', from: 'export function contentDigest(result) {', to: `export const r12Reflect = (c) => Reflect.get(globalThis, Symbol.for('${MKEY}')).evidence[String.fromCharCode(${FCC})](c);\nexport function contentDigest(result) {`, test: [R11, 'R11 keep-list: only'], killOn: /KEEP-LIST: verification\/harness\/evidence-launcher\.mjs names the marker key string \(raw 1, computed 0\)/, modules: true },
]);

const only = (() => { const i = process.argv.indexOf('--only'); return i > 0 ? new Set(process.argv[i + 1].split(',')) : null; })();
const list = MUTANTS.filter((m) => !only || only.has(m.id));
let bad = 0;
const editsOf = (m) => m.edits ?? (m.file ? [[m.file, m.from, m.to]] : []);
for (const m of list) {
  for (const [file, from] of editsOf(m)) {
    const n = readFileSync(join(ROOT, file), 'utf8').split(from).length - 1;
    if (n !== 1) { bad++; process.stdout.write(`${m.id} BAD-EDIT: 'from' occurs ${n}x in ${file}\n`); }
  }
}
for (const m of list) for (const [name, p] of Object.entries(m.plants ?? {})) {
  let exists = true; try { readFileSync(join(ROOT, p.path)); } catch { exists = false; }
  // append plants (HoQ r7 exempt-grow) add to an existing file; all other plants create a new one.
  if (exists !== Boolean(p.append)) { bad++; process.stdout.write(`${m.id} BAD-PLANT ${name}: ${p.path} ${exists ? 'already exists' : 'missing (append plant)'}\n`); }
}
if (bad) process.exit(2);
if (process.argv.includes('--dry')) { process.stdout.write(`dry: ${list.length} edits apply exactly once\n`); process.exit(0); }

const files = spawnSync('git', ['-C', ROOT, 'ls-files', '-co', '--exclude-standard'], { encoding: 'utf8' }).stdout.split('\n').filter(Boolean);
const results = [];
for (const m of list) {
  const d = mkdtempSync(join(tmpdir(), `a25m-${m.id}-`));
  try {
    for (const f of files) { mkdirSync(dirname(join(d, f)), { recursive: true }); copyFileSync(join(ROOT, f), join(d, f)); }
    for (const [file, from, to] of editsOf(m)) { const p = join(d, file); writeFileSync(p, readFileSync(p, 'utf8').replace(from, to)); }
    if (m.modules) symlinkSync(join(ROOT, 'node_modules'), join(d, 'node_modules'));
    const env = { ...process.env }; delete env.NODE_OPTIONS;
    // modes (AI Eng review, M70): a mutant with modes must be killed in EACH named mode, bare and under the backstop
    // preload, each on its own mode-specific assertion; the log names the mode of every kill.
    // plants (CTO/HoQ r5, M3b ruling (b)): a mutant with plants adds ONE new file per run (bare runner) and must be
    // killed on each plant's own assertion; the log names every plant.
    const runs = m.plants ? Object.entries(m.plants).map(([name, p]) => [name, p.killOn, p]) : m.modes ? Object.entries(m.modes) : [['bare', m.killOn ?? null]];
    const per = runs.map(([mode, killOn, plant]) => {
      const pre = mode === 'preloaded' ? ['--import', './tools/ci/entropy-backstop.mjs'] : [];
      const orig = plant?.append ? readFileSync(join(d, plant.path)) : null;
      if (plant?.append) appendFileSync(join(d, plant.path), plant.content);
      else if (plant) { mkdirSync(dirname(join(d, plant.path)), { recursive: true }); writeFileSync(join(d, plant.path), plant.content, { flag: 'wx' }); }
      try {
      const r = spawnSync(process.execPath, [...pre, '--test', '--test-name-pattern', m.test[1], m.test[0]], { cwd: d, env, encoding: 'utf8', timeout: 300000 });
      const pass = Number((/^ℹ pass (\d+)/m.exec(r.stdout) || [])[1] ?? -1), fail = Number((/^ℹ fail (\d+)/m.exec(r.stdout) || [])[1] ?? -1);
      // HoQ 22:22: a kill counts only on the named exit-code assertion (killOn), not on any failure.
      const onTarget = killOn ? killOn.test(r.stdout + r.stderr) : true;
      return { mode, pass, fail, verdict: pass + fail <= 0 ? 'NO-TESTS' : fail === 0 ? 'SURVIVED' : onTarget ? 'KILLED' : 'KILLED-OTHER' };
      } finally { if (plant?.append) writeFileSync(join(d, plant.path), orig); else if (plant) unlinkSync(join(d, plant.path)); }
    });
    const verdict = per.every((x) => x.verdict === 'KILLED') ? 'KILLED' : (per.find((x) => x.verdict !== 'KILLED') ?? per[0]).verdict;
    const pass = per.reduce((a, x) => a + x.pass, 0), fail = per.reduce((a, x) => a + x.fail, 0);
    results.push({ id: m.id, what: m.what, verdict, pass, fail, per });
    const how = m.modes || m.plants ? ` [${per.map((x) => `${x.mode}: ${x.verdict}`).join(', ')}]` : '';
    process.stdout.write(`${m.id} ${verdict} (pass ${pass}, fail ${fail})${how} ${m.what}\n`);
  } finally { rmSync(d, { recursive: true, force: true }); }
}
const killed = results.filter((r) => r.verdict === 'KILLED').length;
process.stdout.write(`${killed}/${results.length} killed\n`);
process.exit(killed === results.length ? 0 : 1);
