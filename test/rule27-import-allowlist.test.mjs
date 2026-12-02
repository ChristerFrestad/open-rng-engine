// CI rule 27 (quality.md v5.5.7 L596; QR-25 L228; PLAN R-44 L152): real import-allowlist check, escaped scratch fixtures.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { spawnSync, execFileSync } from 'node:child_process';
import { mkdirSync, writeFileSync, existsSync, readFileSync, lstatSync, readdirSync } from 'node:fs';
import { runChecked as runCheckedLib } from './run-checked-lib.mjs';
import { toolsCiCopy } from './fixtures/tools-ci-copy.mjs';
import { N19_OPT_OUT_ENV } from '../tools/ci/import-allowlist.mjs';
import { scanTree, scanFile, writeFixture, BAD, BAD_PATH, BAD_EXTRA, GUARD_OK, selfTest, strip, entropyTriggers, READ_NAME_ALLOW, BAD_REASON, SELF_TEST_EXTRA_CASES, GLOBALTHIS_MEMBERS_ALLOWED, PROCESS_MEMBERS_ALLOWED, COMPUTED_LITERAL_KEYS_ALLOWED, REFLECTIVE_BASES } from '../tools/ci/import-allowlist.mjs';

const ROOT = new URL('..', import.meta.url).pathname;
// L-R8-2 (CoS 05:52): M-167 mutants are written into a temp copy of tools/ci, not the repo tree (created on first use)
let CI_COPY = null; const ciCopy = () => (CI_COPY ??= toolsCiCopy(ROOT, 'm167')).ci;
const EXPECT = {
  'namespace-import': 'namespace-import', 'default-import': 'default-import', 'require-crypto': 'require-crypto',
  'dynamic-import': 'dynamic-import', 'process-binding': 'process-binding', 'process-getBuiltinModule': 'process-binding',
  'globalThis-crypto': 'globalThis-crypto', 'globalThis-computed': 'globalThis-computed', 'bare-global-crypto': 'bare-global-crypto',
  'global-crypto': 'global-self', 'self-crypto': 'global-self', 'node-module': 'node-module', 'createRequire': 'createRequire',
  'setFips': 'fips', 'fips-member': 'fips', 'extra-pair': 'extra-pair', 'createHash-outside-evidence': 'extra-pair',
  'audited-import': 'audited-import', 'defineProperty-globalThis': 'defineProperty-globalThis',
  'capability-crypto': 'extra-pair', 'mapping-namespace': 'namespace-import', 'verify-drbg': 'verify-drbg-binding',
  'verify-drbg-relative': 'verify-drbg-binding', 'verify-binding-wrong-path': 'verify-drbg-binding', 'entropy-alias': 'crypto-alias', 'entropy-other-path': 'randomFillSync-other-path', 'randomFillSync-outside-entropy': 'randomFillSync-outside-entropy',
};
const withTmp = (fn) => { const d = mkdtempSync(join(tmpdir(), 'r27-')); try { return fn(d); } finally { rmSync(d, { recursive: true, force: true }); } };
const put = (d, p, s) => { mkdirSync(join(d, p, '..'), { recursive: true }); writeFileSync(join(d, p), s); };

test('rule 27: the compliant fixture (exact pair set, audited -> evidence) is green', () => {
  const d = mkdtempSync(join(tmpdir(), 'r27-')); try { writeFixture(d); assert.deepEqual(scanTree(d).hits, []); } finally { rmSync(d, { recursive: true, force: true }); }
});

for (const [name, src] of Object.entries(BAD)) {
  test(`rule 27 known-bad fixture is red for its own reason: ${name}`, () => {
    const d = mkdtempSync(join(tmpdir(), 'r27-'));
    try {
      const file = BAD_PATH[name] ?? 'src/mapping/bad.ts';
      writeFixture(d, { [file]: src, ...(BAD_EXTRA[name] ?? {}) });
      const hits = scanTree(d).hits;
      if (BAD_REASON[name]) assert.ok(hits.some((h) => BAD_REASON[name].test(h)), hits.join('\n'));
      else assert.ok(hits.some((h) => h.startsWith(file) && h.includes(`rule27-${EXPECT[name]} `)), hits.join('\n'));
    } finally { rmSync(d, { recursive: true, force: true }); }
  });
}

test('rule 27: a missing pair is red (no fewer)', () => {
  const d = mkdtempSync(join(tmpdir(), 'r27-'));
  try { writeFixture(d, { 'src/identity/a.ts': 'export const g = 1;\n' }); assert.deepEqual(scanTree(d).hits, ['src/identity/:0: rule27-missing-pair (getFips, identity/) required by L596 is absent']); }
  finally { rmSync(d, { recursive: true, force: true }); }
});

test('rule 27: comments and string contents are not code', () => {
  const src = "// import * as c from 'node:crypto'; crypto.fips\n/* global.crypto self createRequire */\nexport const s = 'crypto global self fips setFips import(x)';\n";
  assert.deepEqual(scanFile('src/mapping/x.ts', src).hits, []);
});

test('rule 27: --self-test passes', () => { assert.deepEqual(selfTest(), []); });

test('Q1 no-fewer: a missing pair whose directory does not exist is report-only, red under --phase-exit', () => withTmp((d) => {
  writeFixture(d); rmSync(join(d, 'src/identity'), { recursive: true });
  const r = scanTree(d); assert.deepEqual(r.hits, []); assert.equal(r.reports.length, 1); assert.match(r.reports[0], /getFips, identity\/\).*report-only/);
  assert.deepEqual(scanTree(d, { phaseExit: true }).hits, ['src/identity/:0: rule27-missing-pair (getFips, identity/) required by L596 is absent']);
}));
test('Q1 no-fewer: an existing directory without its pair blocks', () => withTmp((d) => {
  writeFixture(d, { 'src/evidence/a.ts': 'export const h = 1;\n' });
  assert.deepEqual(scanTree(d).hits, ['src/evidence/:0: rule27-missing-pair (createHash, evidence/) required by L596 is absent']);
}));
test('Q1 no-more blocks even when no required directory exists', () => withTmp((d) => {
  put(d, 'src/mapping/x.ts', "import { randomBytes } from 'node:crypto';\n");
  const r = scanTree(d); assert.equal(r.hits.length, 1); assert.match(r.hits[0], /rule27-extra-pair \(randomBytes, mapping\/\)/); assert.equal(r.reports.length, 3);
}));
test('Q3: coreGuard.ts exact-path defineProperty form is green; wrong forms are red', () => withTmp((d) => {
  writeFixture(d, { 'packages/capability/src/coreGuard.ts': GUARD_OK }); assert.deepEqual(scanTree(d).hits, []);
  for (const bad of [GUARD_OK.replace("'__oreCoreGuard', {", 'KEY, {'), GUARD_OK.replace("throw new Error('GUARD_PRESENT')", 'return'),
    GUARD_OK.replace('writable: false', 'writable: true'), GUARD_OK + "Object.defineProperty(globalThis, 'b', { value: 1, writable: false, configurable: false, enumerable: false });\n",
    GUARD_OK + 'const s = Symbol.for(KEY);\n']) {
    writeFixture(d, { 'packages/capability/src/coreGuard.ts': bad });
    assert.ok(scanTree(d).hits.some((h) => h.includes('rule27-defineProperty-globalThis')), bad);
  }
  rmSync(join(d, 'packages/capability/src/coreGuard.ts')); put(d, 'packages/capability/src/other.ts', GUARD_OK);
  assert.ok(scanTree(d).hits.some((h) => h.startsWith('packages/capability/src/other.ts') && h.includes('outside packages/capability/src/coreGuard.ts')));
}));
test('Q3: only verify/src/testingBinding.ts (PLAN L535) may bind packages/drbg; the scan reaches verify/ and packages/mapping', () => withTmp((d) => {
  writeFixture(d, { 'verify/src/testingBinding.ts': "import { d } from '@open-rng-engine/drbg';\nexport const b = d;\n" });
  assert.deepEqual(scanTree(d).hits, []);
  put(d, 'verify/src/other.ts', "import { d } from '@open-rng-engine/drbg';\n");
  put(d, 'packages/mapping/src/m.ts', "import { createHash } from 'node:crypto';\n");
  const h = scanTree(d).hits;
  assert.ok(h.some((x) => x.startsWith('verify/src/other.ts:1: rule27-verify-drbg-binding')), h.join('\n'));
  assert.ok(h.some((x) => x.startsWith('packages/mapping/src/m.ts:1: rule27-extra-pair')), h.join('\n'));
}));
test('Q2 all-import ban: no false red on current legit code (every scanned file, pair findings aside)', () => {
  const r = scanTree(ROOT);
  assert.deepEqual(r.hits.filter((h) => !h.includes('rule27-missing-pair')), []);
  assert.ok(existsSync(join(ROOT, 'src/verify/replayRandomBytes.ts')) && existsSync(join(ROOT, 'packages/capability/src/index.ts')) && existsSync(join(ROOT, 'packages/mapping/src/index.ts')));
});
const run = (args) => spawnSync(process.execPath, [join(ROOT, 'tools/ci/import-allowlist.mjs'), ROOT, ...args], { encoding: 'utf8' });
test('rule 27 on this repo: 0 findings, exit 0 (check:ph0 green); evidence/ and identity/ placeholders removed', () => {
  const r = run([]); assert.equal(r.status, 0, r.stdout); assert.match(r.stdout, /0 finding\(s\)/);
  // entropy/ now holds the exact L596 pair so rule 22 can ship a live exports map (trigger (ii) holds, no-fewer is satisfied).
  assert.match(r.stdout, /\(createHash, evidence\/\).*report-only: src\/evidence\/ does not exist yet/);
  assert.ok(!existsSync(join(ROOT, 'src/evidence')) && !existsSync(join(ROOT, 'src/identity')));
  assert.doesNotMatch(r.stdout, /missing-pair \(randomFillSync, entropy\//);
  assert.match(JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8')).scripts['check:ph0'], /node tools\/ci\/import-allowlist\.mjs && node tools\/ci\/import-allowlist\.mjs --self-test/);
  assert.match(JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8')).scripts['check:ph0'], /node --import \.\/tools\/ci\/entropy-backstop\.mjs tools\/ci\/entropy-backstop-check\.mjs/);
});
test('(c) --phase-exit on the current tree is red for the two still-missing pairs (evidence/, identity/)', () => {
  const r = run(['--phase-exit']); assert.equal(r.status, 1);
  const lines = r.stdout.trim().split('\n').slice(0, -1);
  assert.deepEqual(lines.map((l) => l.split(' required')[0]), [
    'src/evidence/:0: rule27-missing-pair (createHash, evidence/)', 'src/identity/:0: rule27-missing-pair (getFips, identity/)']);
  assert.equal(r.stdout.trim().split('\n').at(-1), 'rule27 import-allowlist: 2 finding(s) (dist/ grep half PENDING)');
});
test('trigger (ii) fires on the current tree because package.json has exports; no-fewer is satisfied by the entropy pair', () => {
  const why = entropyTriggers(ROOT);
  assert.ok(why.some((w) => w.includes('(ii) package.json exports exports the package root')), why.join('\n'));
  // randomFillSync@entropy is present, so the live scan stays at 0 findings.
  const r = run([]); assert.equal(r.status, 0, r.stdout);
});
test('(d) control: blockPlan.ts alone in src/entropy/ is green (report-only)', () => withTmp((d) => {
  put(d, 'src/entropy/blockPlan.ts', readFileSync(join(ROOT, 'src/entropy/blockPlan.ts'), 'utf8'));
  const r = scanTree(d); assert.deepEqual(r.hits, []); assert.deepEqual(entropyTriggers(d), []);
  assert.ok(r.reports.some((x) => /entropy.*report-only/.test(x)));
}));
for (const [name, src] of [['export function readBytes', 'export function readBytes(n: number) { return n; }\n'],
  ['export const drawEntropy', 'export const drawEntropy = (n: number) => n;\n'], ['aliased export', 'const f = 1;\nexport { f as fillBuffer };\n'],
  ['export *', "export * from './blockPlan.ts';\n"], ['export default', 'export default function (n: number) { return n; }\n'],
  ['buffer fill call', 'const b = new Uint8Array(4);\nb.fill(0);\nexport const k = b;\n'], ['non-numeric BYTES const', 'export const SEED_BYTES = make();\n'],
  ['getRandomValues call', 'export const g = (b: Uint8Array) => getRandomValues(b);\n']]) {
  test(`(b) entropy/ read API without randomFillSync is red under trigger (i): ${name}`, () => withTmp((d) => {
    put(d, 'src/entropy/blockPlan.ts', readFileSync(join(ROOT, 'src/entropy/blockPlan.ts'), 'utf8')); put(d, 'src/entropy/r.ts', src);
    const h = scanTree(d).hits; assert.equal(h.length >= 1, true);
    assert.ok(h.some((x) => /rule27-missing-pair \(randomFillSync, entropy\/\).*PH1-M1 trigger: \(i\)/.test(x)), h.join('\n'));
  }));
}
for (const [name, files, code] of [
  ['alias', { 'src/entropy/r.ts': "import { randomFillSync as rf } from 'node:crypto';\nexport const x = rf;\n" }, 'crypto-alias'],
  ['other path (re-export via mapping)', { 'src/mapping/x.ts': "export { randomFillSync } from 'node:crypto';\n", 'src/entropy/r.ts': "import { randomFillSync } from '../mapping/x.ts';\n" }, 'randomFillSync-other-path'],
  ['bare crypto specifier', { 'src/entropy/r.ts': "import { randomFillSync } from 'crypto';\n" }, 'bare-crypto-specifier'],
  ['namespace', { 'src/entropy/r.ts': "import * as c from 'node:crypto';\nc.randomFillSync(b);\n" }, 'namespace-import']]) {
  test(`(a) entropy/ randomFillSync not as the exact named import stays red: ${name}`, () => withTmp((d) => {
    for (const [p, s2] of Object.entries(files)) put(d, p, s2);
    const h = scanTree(d).hits; assert.ok(h.some((x) => x.includes(`rule27-${code} `)), h.join('\n'));
  }));
}
test('(a) control: the exact named import in entropy/ is green and satisfies no-fewer', () => withTmp((d) => {
  put(d, 'src/entropy/r.ts', "import { randomFillSync } from 'node:crypto';\nexport const x = randomFillSync;\n");
  assert.deepEqual(scanTree(d).hits, []);
}));
test('randomFillSync anywhere outside src/entropy/ is red', () => withTmp((d) => {
  put(d, 'packages/capability/src/c.ts', 'export const r = randomFillSync;\n');
  assert.ok(scanTree(d).hits.some((x) => x.includes('rule27-randomFillSync-outside-entropy')));
}));
for (const [name, files] of [['package exports', { 'package.json': '{"name":"x","exports":{".":"./dist/index.js"}}' }],
  ['entry re-exports randomInt', { 'src/index.ts': "export { randomInt } from './mapping/m.ts';\n", 'src/mapping/m.ts': 'export function randomInt() { return 1; }\n' }],
  ['entry reaches createRng transitively', { 'src/index.ts': "export * from './a/x.ts';\n", 'src/a/x.ts': "export { createRng } from '../b/y.ts';\n", 'src/b/y.ts': 'export const createRng = () => 1;\n' }]]) {
  test(`trigger (ii) fires and blocks entropy no-fewer: ${name}`, () => withTmp((d) => {
    put(d, 'src/entropy/blockPlan.ts', readFileSync(join(ROOT, 'src/entropy/blockPlan.ts'), 'utf8'));
    for (const [p, s2] of Object.entries(files)) put(d, p, s2);
    assert.ok(scanTree(d).hits.some((x) => /entropy\/\).*PH1-M1 trigger: .*\(ii\)/.test(x)), JSON.stringify(scanTree(d)));
  }));
}

// HoQ tighten ruling: trigger (i) carve-out is the exact-name allow-list { FINGERPRINT_BYTES } = `export const ... = 16;`.
const BP = () => readFileSync(join(ROOT, 'src/entropy/blockPlan.ts'), 'utf8');
const trig = (d) => scanTree(d).hits.some((x) => /rule27-missing-pair \(randomFillSync, entropy\/\).*PH1-M1 trigger: \(i\)/.test(x));
test('(e) export const SEED_BYTES = 32 is red (no UPPER_CASE numeric carve-out any more)', () => withTmp((d) => {
  put(d, 'src/entropy/blockPlan.ts', BP()); put(d, 'src/entropy/s.ts', 'export const SEED_BYTES = 32;\n'); assert.ok(trig(d));
}));
for (const v of ['15', '0x10', '1_6', '16n', "'16'", '16.0', '16 + 0', 'SIXTEEN', '(16)', '16, X_BYTES = 1']) {
  test(`(f) FINGERPRINT_BYTES = ${v} is red`, () => withTmp((d) => {
    put(d, 'src/entropy/blockPlan.ts', BP().replace('export const FINGERPRINT_BYTES = 16;', `const SIXTEEN = 16;\nexport const FINGERPRINT_BYTES = ${v};`)); assert.ok(trig(d));
  }));
}
test('(f) FINGERPRINT_BYTES with a type annotation or via a re-export is red', () => withTmp((d) => {
  put(d, 'src/entropy/blockPlan.ts', BP().replace('export const FINGERPRINT_BYTES = 16;', 'export const FINGERPRINT_BYTES: number = 16;')); assert.ok(trig(d));
  put(d, 'src/entropy/blockPlan.ts', BP().replace('export const FINGERPRINT_BYTES = 16;', 'const FINGERPRINT_BYTES = 16;\nexport { FINGERPRINT_BYTES };')); assert.ok(trig(d));
}));
for (const kw of ['let', 'var']) {
  test(`(g) export ${kw} FINGERPRINT_BYTES = 16 is red`, () => withTmp((d) => {
    put(d, 'src/entropy/blockPlan.ts', BP().replace('export const FINGERPRINT_BYTES = 16;', `export ${kw} FINGERPRINT_BYTES = 16;`)); assert.ok(trig(d));
  }));
}
test('control: blockPlan.ts unchanged stays green; allow-list holds exactly FINGERPRINT_BYTES', () => withTmp((d) => {
  put(d, 'src/entropy/blockPlan.ts', BP()); assert.deepEqual(scanTree(d).hits, []); assert.deepEqual(entropyTriggers(d), []);
  assert.deepEqual(Object.entries(READ_NAME_ALLOW), [['FINGERPRINT_BYTES', '16']]);
}));

test('HoQ: --self-test carries 218 known-bad fixtures (allow-list, G-12..G-28, S-1, G-37, G-43, M-158..165, b1..b6) plus 12 extra cases', () => {
  assert.equal(Object.keys(BAD).length, 218);
  for (const n of ['gt-self-crypto', 'gt-window-crypto', 'gt-globalThis-crypto', 'gt-Function', 'gt-eval', 'gt-Reflect-get', 'gt-process-getBuiltinModule', 'gt-process-binding', 'process-alias', 'process-destructure', 'process-linkedBinding', 'process-dlopen', 'process-mainModule', 'process-plain-member', 'module-require', 'mainModule-require', 'require-alias', 'require-destructure', 'require-member-call', 'window-alias', 'constructor-call', 'guard-forms-non-guard-path', 'unicode-ident-globalThis', 'unicode-key-constructor', 'import-node-vm-default', 'import-node-vm-named', 'import-node-inspector', 'import-node-worker_threads', 'import-node-child_process', 'dynamic-import-node-vm', 'export-from-node-vm', 'require-node-vm', 'import-bare-fs', 'constructor-element', 'reflect-construct', 'object-getPrototypeOf', 'reflect-getPrototypeOf', 'proto-member', 'm158-concat-reflect-constructor', 'm158-template-key', 'm158-concat-crypto', 'extensionless-relative', 'parse-error', 'import-type-non-relative', 'm161-literal-typed-var', 'm161-string-typed', 'm161-concatenation-defineProperty', 'm161-fromCharCode-__proto__', 'm161-array-join-getPrototypeOf']) assert.ok(BAD_REASON[n] instanceof RegExp && typeof BAD[n] === 'string', n);
  assert.deepEqual(SELF_TEST_EXTRA_CASES, ['allowlist-control', 'guard-control', 'MX-12 p8-package key plant', 'MX-12 clean control', 'unparsed-tracked', 'js-under-src', 'tracked-non-ts', 's1-numeric-for-loop-control', 'untracked-symlink', 's1-g37-numeric-assign-control', 's1-g37-numeric-compound-minus-control', 's1-g43-read-default-mutant']);
  for (const n of ['allowlist-FINGERPRINT_BYTES-multi', 'globalThis-destructure', 'globalThis-alias', 'globalThis-Reflect-get', 'globalThis-getOwnPropertyDescriptor', 'Function-return-this', 'require-node-module', 'require-module', 'fips-identifier', 'fips-computed']) assert.ok(BAD_REASON[n] instanceof RegExp && typeof BAD[n] === 'string', n);
  const five = { 'allowlist-SEED_BYTES': 'export const SEED_BYTES = 32;\n', 'allowlist-FINGERPRINT_BYTES-15': 'export const FINGERPRINT_BYTES = 15;\n',
    'allowlist-FINGERPRINT_BYTES-string': "export const FINGERPRINT_BYTES = '16';\n", 'allowlist-FINGERPRINT_BYTES-let': 'export let FINGERPRINT_BYTES = 16;\n',
    'allowlist-FINGERPRINT_BYTES-reexport': 'const FINGERPRINT_BYTES = 16;\nexport { FINGERPRINT_BYTES };\n' };
  for (const [n, src] of Object.entries(five)) { assert.equal(BAD[n], src, n); assert.equal(BAD_PATH[n], 'src/entropy/a.ts'); assert.ok(BAD_REASON[n] instanceof RegExp, n); }
  const r = spawnSync(process.execPath, [join(ROOT, 'tools/ci/import-allowlist.mjs'), '--self-test'], { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stdout); assert.match(r.stdout, /218 known-bad fixtures red, good fixture green, 12 extra cases ok/);
  // HoQ A20 M-A20-1 (a): the real checker ran the N-A19-1 plain-node step (never skipped silently).
  assert.match(r.stdout, /^N-A19-1 plain-node step: 2\/2 rule27 child-runner tests pass without the preload$/m, r.stdout);
});

// G-12 (HoQ 2de685b2): fail-closed reach to the global object.
for (const [name, src, code] of [['window alias', 'const w = window;\nw.crypto;\n', 'global-self'], ['new Function', "new Function('return this')();\n", 'function-eval'],
  ['eval', "eval('this');\n", 'function-eval'], ['constructor call', "(() => 1).constructor('return this')();\n", 'function-eval'],
  ['globalThis as call argument', 'f(globalThis);\n', 'globalThis-alias'], ['self alias', 'const s2 = self;\n', 'global-self'],
  ['hasOwn(globalThis) outside the guard', "Object.hasOwn(globalThis, 'k');\n", 'globalThis-alias']]) {
  test(`G-12: ${name} is red`, () => assert.ok(scanFile('src/mapping/x.ts', src).hits.some((h) => h.includes(`rule27-${code} `)), name));
}
test('G-17: globalThis.<member> outside the (empty) allow-list is red; the coreGuard.ts exact-path forms stay green', () => {
  assert.deepEqual(GLOBALTHIS_MEMBERS_ALLOWED, []); assert.deepEqual(PROCESS_MEMBERS_ALLOWED, []);
  assert.ok(scanFile('src/mapping/x.ts', 'export const t = globalThis.queueMicrotask;\n').hits.some((h) => h.includes('rule27-globalThis-member ')));
  assert.deepEqual(scanFile('packages/capability/src/coreGuard.ts', GUARD_OK).hits, []);
});

test('G-17/G-18 allow-lists equal what real core source uses: no globalThis/process/module/require token in any scanned file', () => {
  const r = scanTree(ROOT); assert.deepEqual(r.hits, []);
  const roots = ['src', 'packages/capability/src', 'packages/mapping'];
  const files = execFileSync('git', ['ls-files', ...roots], { cwd: ROOT, encoding: 'utf8' }).split('\n').filter((f) => /\.(ts|mts|cts|js|mjs|cjs)$/.test(f));
  assert.ok(files.length >= 10);
  for (const f of files) { const code = strip(readFileSync(join(ROOT, f), 'utf8'))[1]; assert.doesNotMatch(code, /\b(globalThis|process|require)\b/, f); }
});

test('G-25: M-152c fixture is hasOwn(globalThis, k) at a non-guard path, not the exact guard forms', () => {
  assert.equal(BAD['guard-forms-non-guard-path'], "Object.hasOwn(globalThis, 'k');\n");
  assert.equal(BAD_PATH['guard-forms-non-guard-path'], 'packages/capability/src/other.ts');
  assert.match(String(BAD_REASON['guard-forms-non-guard-path']), /globalThis-alias/);
  assert.ok(!BAD['guard-forms-non-guard-path'].includes('defineProperty'));
});

test('G-23: unicode escapes in comments or non-key strings are not red; identifiers and string-literal keys are', () => {
  assert.deepEqual(scanFile('src/mapping/x.ts', "const s = 'glob\\u0061lThis'; // glob\\u0061lThis\n").hits, []);
  assert.ok(scanFile('src/mapping/x.ts', 'glob\\u0061lThis.crypto;\n').hits.some((h) => h.includes('rule27-unicode-escape ')));
  assert.ok(scanFile('src/mapping/x.ts', "x['\\u0063onstructor'];\n").hits.some((h) => h.includes('rule27-unicode-escape ')));
});

test('G-21/22: constructor member access, Reflect.construct, getPrototypeOf and __proto__ are red', () => {
  for (const [src, code] of [["x['constructor'];\n", 'constructor-reach'], ['Reflect.construct(X, []);\n', 'reflect-construct'],
    ['Object.getPrototypeOf(x);\n', 'getPrototypeOf'], ['Reflect.getPrototypeOf(x);\n', 'getPrototypeOf'],
    ['x.__proto__;\n', 'proto-member'], ['const { constructor: c } = x;\n', 'constructor-reach']]) {
    assert.ok(scanFile('src/mapping/x.ts', src).hits.some((h) => h.includes(`rule27-${code} `)), src);
  }
});

// HoQ 06cb884b mutants: each is red on the new checker. Run the same source against the OLD
// regex checker at 06cb884b (file-identical at 43671116) and record whether it survived there.
const OLD_RULE27_SHA = '06cb884b43222793cb271647bc182347bbe8fe1c';
const MUTANTS = [
  { id: 'M-155', name: 'unicode-ident-globalThis', expectOldRed: false },
  { id: 'M-155', name: 'unicode-key-constructor', expectOldRed: false },
  { id: 'M-156', name: 'import-node-vm-default', expectOldRed: true, oldWhy: 'default-import' },
  { id: 'M-156', name: 'import-node-vm-named', expectOldRed: false },
  { id: 'M-156', name: 'import-node-inspector', expectOldRed: false },
  { id: 'M-156', name: 'import-node-worker_threads', expectOldRed: false },
  { id: 'M-156', name: 'import-node-child_process', expectOldRed: false },
  { id: 'M-156', name: 'dynamic-import-node-vm', expectOldRed: true, oldWhy: 'dynamic-import' },
  { id: 'M-156', name: 'export-from-node-vm', expectOldRed: false },
  { id: 'M-156', name: 'require-node-vm', expectOldRed: false },
  { id: 'M-156', name: 'import-bare-fs', expectOldRed: false },
  { id: 'M-157', name: 'constructor-element', expectOldRed: false },
  { id: 'M-157', name: 'reflect-construct', expectOldRed: false },
  { id: 'M-157', name: 'object-getPrototypeOf', expectOldRed: false },
  { id: 'M-157', name: 'reflect-getPrototypeOf', expectOldRed: false },
  { id: 'M-157', name: 'proto-member', expectOldRed: false },
];
test('HoQ 06cb884b mutants: new checker kills each; old-checker verdict recorded', async () => {
  const { pathToFileURL } = await import('node:url');
  const dir = mkdtempSync(join(tmpdir(), 'r27-old-'));
  try {
    const old = await import(new URL('./fixtures/rule27-old-checker.mjs', import.meta.url));
    const rows = [];
    for (const m of MUTANTS) {
      const file = BAD_PATH[m.name] ?? 'src/mapping/bad.ts';
      const d = join(dir, m.name); writeFixture(d, { [file]: BAD[m.name], ...(BAD_EXTRA[m.name] ?? {}) });
      const oldHits = old.scanTree(d).hits;
      const newHits = scanTree(d).hits;
      const oldRed = oldHits.length > 0;
      const newRed = newHits.length > 0;
      rows.push({ id: m.id, name: m.name, old: oldRed ? 'RED' : 'GREEN', new: newRed ? 'RED' : 'GREEN', oldHits: oldHits.join(' | '), newHits: newHits.join(' | ') });
      assert.equal(newRed, true, `${m.id} ${m.name} must be red on the new checker:\n${newHits.join('\n')}`);
      if (BAD_REASON[m.name]) assert.ok(newHits.some((h) => BAD_REASON[m.name].test(h)), `${m.id} ${m.name} wrong new reason:\n${newHits.join('\n')}`);
      assert.equal(oldRed, m.expectOldRed, `${m.id} ${m.name} old-checker expected ${m.expectOldRed ? 'RED' : 'GREEN'} (survives-old proof), got ${oldRed ? 'RED' : 'GREEN'}:\n${oldHits.join('\n')}`);
    }
    const meaningful = rows.filter((r) => r.old === 'GREEN');
    assert.ok(meaningful.length >= 12, `need surviving-old mutants as proof; got ${JSON.stringify(rows, null, 2)}`);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('NIT: object-literal keys such as { binding: 1 } are green', () => {
  assert.deepEqual(scanFile('src/mapping/x.ts', 'const o = { binding: 1 };\n').hits, []);
});

test('S-1: element access is green only for a syntactically numeric key, not a type-checker number', () => {
  assert.equal(scanFile('src/mapping/x.ts', 'const a: string[] = [];\na[0];\n').hits.filter((h) => /computed-access/.test(h)).length, 0);
  assert.equal(scanFile('src/mapping/x.ts', 'function f() {\n  const i = 0;\n  const a: string[] = [];\n  a[i];\n}\n').hits.filter((h) => /computed-access/.test(h)).length, 0);
  assert.equal(scanFile('src/mapping/x.ts', 'function f(buf: number[], n: number) {\n  for (let i = 0; i < n; i++) buf[i] = i;\n}\n').hits.filter((h) => /computed-access/.test(h)).length, 0);
  assert.equal(scanFile('src/mapping/x.ts', 'function f(a: number[]) { a[1 - 0] = +0; a[~0] = -1; }\n').hits.filter((h) => /computed-access/.test(h)).length, 0);
  // Module-level binding and a mere number annotation are not enough.
  assert.ok(scanFile('src/mapping/x.ts', 'const i: number = 0;\nconst a: string[] = [];\na[i];\n').hits.some((h) => /computed-access/.test(h)));
  assert.ok(scanFile('src/mapping/x.ts', "const o = { kind: 1 };\no['kind'];\n").hits.some((h) => /computed-access/.test(h)));
  assert.ok(scanFile('src/mapping/x.ts', "const s: string = 'x';\nconst o = { x: 1 };\no[s];\n").hits.some((h) => /computed-access/.test(h)));
  assert.ok(scanFile('src/mapping/x.ts', "const k = 'foo';\nconst o = { foo: 1 };\no[k];\n").hits.some((h) => /computed-access/.test(h)));
});

test('G-28: production computed-literal allow-list stays empty; injection must not green a string key', () => {
  assert.deepEqual([...COMPUTED_LITERAL_KEYS_ALLOWED], []);
  const src = "const k = 'm161-ok';\nconst o = { x: 1 };\no[k];\n";
  withTmp((d) => {
    writeFixture(d, { 'src/mapping/x.ts': src });
    assert.ok(scanTree(d).hits.some((h) => /computed-access/.test(h)));
    assert.ok(scanTree(d, { computedLiteralAllow: ['m161-ok'] }).hits.some((h) => /computed-access/.test(h)));
  });
});

test('G-27: relative specifier must have an explicit allowed extension and resolve to a parsed file', () => {
  withTmp((d) => {
    writeFixture(d, { 'src/health/a.ts': "// @ts-ignore\nimport { k } from './ev';\n", 'src/health/ev': 'export const k = 1;\n' });
    const hits = scanTree(d).hits;
    assert.ok(hits.some((h) => /rule27-relative-specifier /.test(h)), hits.join('\n'));
  });
});

test('M-160: a parse error is red; treating parse errors as green is killed', () => {
  const hits = scanFile('src/mapping/bad.ts', 'const x: = ;\n').hits;
  assert.ok(hits.some((h) => /rule27-parse /.test(h)), hits.join('\n'));
});

test('NIT: import type is red unless the specifier is a relative core path', () => {
  assert.ok(scanFile('src/mapping/x.ts', "import type { X } from 'fs';\n").hits.some((h) => /specifier-not-allowed/.test(h)));
  assert.equal(scanFile('src/health/a.ts', "import type { k } from './cht.ts';\n").hits.filter((h) => /specifier-not-allowed|relative-specifier/.test(h)).length, 0);
});

const PREV_RULE27_SHA = '41d5ca7a55d97b0ee3e5a3b1a54eb50e50618e0c';
const NEW_MUTANTS = [
  { id: 'M-158', name: 'm158-concat-reflect-constructor' },
  { id: 'M-158', name: 'm158-reflect-get-constructor-literal' },
  { id: 'M-158', name: 'm158-template-key' },
  { id: 'M-158', name: 'm158-concat-crypto' },
  { id: 'M-159', name: 'extensionless-relative' },
  { id: 'M-160', name: 'parse-error' },
  { id: 'M-161', name: 'm161-literal-typed-var' },
  { id: 'M-161', name: 'm161-string-typed' },
  { id: 'M-161', name: 'm161-concatenation-Reflect' },
  { id: 'M-161', name: 'm161-concatenation-getOwnPropertyDescriptor' },
  { id: 'M-161', name: 'm161-concatenation-defineProperty' },
  { id: 'M-161', name: 'm161-concatenation-getPrototypeOf' },
  { id: 'M-161', name: 'm161-concatenation-constructor' },
  { id: 'M-161', name: 'm161-concatenation-__proto__' },
  { id: 'M-161', name: 'm161-template-sub-Reflect' },
  { id: 'M-161', name: 'm161-variable-defineProperty' },
  { id: 'M-161', name: 'm161-function-return-constructor' },
  { id: 'M-161', name: 'm161-fromCharCode-__proto__' },
  { id: 'M-161', name: 'm161-atob-getOwnPropertyDescriptor' },
  { id: 'M-161', name: 'm161-buffer-toString-defineProperty' },
  { id: 'M-161', name: 'm161-array-join-getPrototypeOf' },
];

test('HoQ 41d5ca7a mutants: new checker kills each; mid-checker (41d5ca7a) verdict recorded', async () => {
  const mid = await import(new URL('./fixtures/rule27-checker-41d5ca7a.mjs', import.meta.url));
  const old06 = await import(new URL('./fixtures/rule27-old-checker.mjs', import.meta.url));
  const dir = mkdtempSync(join(tmpdir(), 'r27-mid-'));
  const rows = [];
  try {
    for (const m of NEW_MUTANTS) {
      assert.ok(BAD[m.name], `missing BAD fixture ${m.name}`);
      const file = BAD_PATH[m.name] ?? 'src/mapping/bad.ts';
      const d = join(dir, m.name); writeFixture(d, { [file]: BAD[m.name], ...(BAD_EXTRA[m.name] ?? {}) });
      const newHits = scanTree(d).hits;
      const midHits = mid.scanTree(d).hits;
      const oldHits = old06.scanTree(d).hits;
      const row = { id: m.id, name: m.name, mid41: midHits.length ? 'RED' : 'GREEN', old06: oldHits.length ? 'RED' : 'GREEN', neu: newHits.length ? 'RED' : 'GREEN' };
      rows.push({ ...row, newHits: newHits.join(' | '), midHits: midHits.join(' | ') });
      assert.equal(row.neu, 'RED', `${m.id} ${m.name} must be red on the new checker:\n${newHits.join('\n')}`);
      if (BAD_REASON[m.name]) assert.ok(newHits.some((h) => BAD_REASON[m.name].test(h)), `${m.id} ${m.name} wrong reason:\n${newHits.join('\n')}`);
    }
    // Record the table on stdout for the commit report (assert at least the parse-error mid verdict is a boolean we observed).
    console.log('RULE27_MID_VERDICTS', JSON.stringify(rows.map((r) => ({ id: r.id, name: r.name, mid41: r.mid41, old06: r.old06, new: r.neu })), null, 2));
    assert.ok(rows.every((r) => r.neu === 'RED'));
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('M-162 package.json test script installs the entropy backstop via --import', () => {
  const pkg = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8'));
  assert.match(pkg.scripts.test, /--import\s+\.\/tools\/ci\/entropy-backstop\.mjs/);
});

const OLD_81 = new URL('./fixtures/rule27-checker-81d1d184.mjs', import.meta.url);
const G28_MUTANTS = [
  { id: 'b1', name: 'b1-lookupGetter-gopd', expectOldRed: false },
  { id: 'b2', name: 'b2-computed-destructure', expectOldRed: false },
  { id: 'b3', name: 'b3-number-laundered-key', expectOldRed: false },
  { id: 'b4', name: 'b4-literal-computed-destructure', expectOldRed: false },
  { id: 'b5', name: 'b5-b1-plus-prototype', expectOldRed: false },
  { id: 'b6', name: 'b6-b2-plus-randomUUID', expectOldRed: false },
  { id: 'M-163', name: 'm163-computed-destructure', expectOldRed: false },
  { id: 'M-163', name: 'm163-literal-computed-destructure', expectOldRed: false },
  { id: 'M-164', name: 'm164-lookupGetter', expectOldRed: false },
  { id: 'M-164', name: 'm164-literal-gopd', expectOldRed: false },
  { id: 'M-165', name: 'm165-number-laundered-key', expectOldRed: false },
];

test('HoQ 81d1d184: b1-b6 and M-163..M-165 are green on the old checker and red on the new one', async () => {
  const old = await import(OLD_81);
  const dir = mkdtempSync(join(tmpdir(), 'r27-81-'));
  const rows = [];
  try {
    for (const m of G28_MUTANTS) {
      assert.ok(BAD[m.name], `missing BAD fixture ${m.name}`);
      const file = BAD_PATH[m.name] ?? 'src/mapping/bad.ts';
      const d = join(dir, m.name); writeFixture(d, { [file]: BAD[m.name], ...(BAD_EXTRA[m.name] ?? {}) });
      const oldHits = old.scanTree(d).hits;
      const newHits = scanTree(d).hits;
      const row = { id: m.id, name: m.name, old81: oldHits.length ? 'RED' : 'GREEN', neu: newHits.length ? 'RED' : 'GREEN' };
      rows.push({ ...row, oldHits: oldHits.join(' | '), newHits: newHits.join(' | ') });
      assert.equal(row.neu, 'RED', `${m.id} ${m.name} must be red on the new checker:\n${newHits.join('\n')}`);
      if (BAD_REASON[m.name]) assert.ok(newHits.some((h) => BAD_REASON[m.name].test(h)), `${m.id} ${m.name} wrong reason:\n${newHits.join('\n')}`);
      assert.equal(row.old81, m.expectOldRed ? 'RED' : 'GREEN', `${m.id} ${m.name} old 81d1d184 expected ${m.expectOldRed ? 'RED' : 'GREEN'}, got ${row.old81}:\n${oldHits.join('\n')}`);
    }
    console.log('RULE27_81D1D184_VERDICTS', JSON.stringify(rows.map((r) => ({ id: r.id, name: r.name, old81: r.old81, new: r.neu })), null, 2));
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

// HoQ A17 M-A17-1: the G-30 / M-167 self-test children used a 60 s spawnSync timeout and died under
// load with empty output. Each child now gets SELFTEST_CHILD_TIMEOUT_MS (180 s), one child per test,
// and a child killed by the timeout (or by any signal, or never started) fails with an explicit
// TIMEOUT / CHILD-FAILED message instead of an empty-output assertion.
const SELFTEST_CHILD_TIMEOUT_MS = 180_000;
const runChecked = (label, args, { timeoutMs = SELFTEST_CHILD_TIMEOUT_MS, cwd = ROOT, env } = {}) => runCheckedLib(label, args, { timeoutMs, cwd, env });


test('M-A17-1: a child that outlives its limit fails with an explicit TIMEOUT, never as empty output', () => {
  assert.throws(
    () => runChecked('sleeper', ['-e', 'setTimeout(() => {}, 30000)'], { timeoutMs: 300 }),
    (e) => e instanceof assert.AssertionError && /^TIMEOUT: sleeper child killed after 300 ms \(signal SIGKILL\)/.test(e.message),
  );
  assert.throws(
    () => runChecked('self-kill', ['-e', 'process.kill(process.pid, "SIGKILL")']),
    (e) => e instanceof assert.AssertionError && /^CHILD-FAILED: self-kill child killed by signal SIGKILL/.test(e.message),
  );
  const ok = runChecked('trivial', ['-e', 'console.log("ok")'], { timeoutMs: 60_000 });
  assert.equal(ok.status, 0);
  assert.equal(ok.stdout.trim(), 'ok');
});

// L-R10-2 / FLAKE-MA17-1 (CONTROL-RESULT-10 97230484; CoS 10:15): a child killed BEFORE its backstop preload proved
// itself (forced: test/fixtures/pre-proof-child.cjs runs via --require, before the NODE_OPTIONS --import preload) is
// reported as the kill (TIMEOUT / killed by signal), with the same exact messages as M-A17-1, and raises no proof alarm
// (process.exitCode untouched). A child that EXITS without the proof stays the fail-closed proof failure.
const PRE_PROOF = join(ROOT, 'test/fixtures/pre-proof-child.cjs');
test('L-R10-2: a sleeper killed by its limit before it proves fails with the explicit TIMEOUT (deterministic pre-proof kill)', () => {
  const ec = process.exitCode;
  assert.throws(
    () => runChecked('sleeper', ['--require', PRE_PROOF, '-e', 'setTimeout(() => {}, 30000)'], { timeoutMs: 300, env: { ...process.env, PRE_PROOF_MODE: 'sleep', PRE_PROOF_MS: '5000' } }),
    (e) => e instanceof assert.AssertionError && /^TIMEOUT: sleeper child killed after 300 ms \(signal SIGKILL\)/.test(e.message),
  );
  assert.equal(process.exitCode, ec, 'a child stopped by the parent limit before it proves raises no proof alarm (L-R11-1: a note only)');
});
test('L-R10-2: a child that exits 0 before it proves is still the fail-closed proof failure (in its own process)', () => {
  const lib = new URL('./run-checked-lib.mjs', import.meta.url).href;
  const inner = `import { runChecked } from ${JSON.stringify(lib)};
try { runChecked('pre-exit', ['--require', ${JSON.stringify(PRE_PROOF)}, '-e', '0'], { timeoutMs: 60000, env: { ...process.env, PRE_PROOF_MODE: 'exit' } }); console.log('NO-THROW'); }
catch (e) { console.log('THREW ' + e.message); }`;
  const r = spawnSync(process.execPath, ['--input-type=module', '-e', inner], { encoding: 'utf8', timeout: 120_000, killSignal: 'SIGKILL' });
  assert.equal(r.error, undefined, String(r.error));
  assert.match(r.stdout, /^THREW CHILD-FAILED: pre-exit child did not run \(entropy-backstop: node child did not prove the backstop is loaded \(spawnSync\)\)$/m, `${r.stdout}\n${r.stderr}`);
  assert.equal(r.status, 1, 'the proof failure sets the exit code');
});

// L-R11-1 (CONTROL-RESULT-11 d95da112; CoS 12:37): only the parent's own limit (ETIMEDOUT; ENOBUFS dropped by L-R12-1) exempts an unproven
// sync child, and it still records a proof-failure note. A child that SIGNALS ITSELF before it proves (here: writes
// stdout, then SIGTERMs itself) is the fail-closed proof failure: the hook throws and the parent's exit code is 1. 88a23a6
// exempted every signal (the stdout came back, no proofFailures entry, exit 0). Runs in a preloaded nested parent.
const BS_URL = new URL('../tools/ci/entropy-backstop.mjs', import.meta.url).href;
const preloadEnv = (extra = {}) => { const env = { ...process.env, ...extra }; if (!/entropy-backstop/.test(env.NODE_OPTIONS ?? '')) env.NODE_OPTIONS = `--import ${BS_URL} ${env.NODE_OPTIONS ?? ''}`.trim(); return env; };
test('L-R11-1: a sync child that SIGTERMs itself before it proves is the proof failure, not exempt (self-signal)', () => {
  const inner = `import { spawnSync } from 'node:child_process'; import * as B from ${JSON.stringify(BS_URL)};
let out = 'NO-THROW';
try { const r = spawnSync(process.execPath, ['--require', ${JSON.stringify(PRE_PROOF)}, '-e', '0'], { encoding: 'utf8', env: { ...process.env, PRE_PROOF_MODE: 'term' } }); out += ' ' + r.signal + ' ' + JSON.stringify(r.stdout); }
catch (e) { out = 'THREW ' + e.message; }
console.log(out); console.log('failures=' + B.proofFailures.length + ' notes=' + (B.proofNotes ? B.proofNotes.length : 'none'));`;
  const r = spawnSync(process.execPath, ['--input-type=module', '-e', inner], { encoding: 'utf8', timeout: 120_000, killSignal: 'SIGKILL', env: preloadEnv() });
  assert.equal(r.error, undefined, String(r.error));
  assert.match(r.stdout, /^THREW entropy-backstop: node child did not prove the backstop is loaded \(spawnSync\)$/m, `${r.stdout}\n${r.stderr}`);
  assert.match(r.stdout, /^failures=1 notes=0$/m, r.stdout);
  assert.equal(r.status, 1, 'the self-signalled unproven child sets the exit code');
});
test('L-R11-1 / L-R12-1: a child stopped by the parent timeout (ETIMEDOUT) before it proves is exempt but records a proof-failure note', () => {
  const inner = `import { spawnSync, execFileSync } from 'node:child_process'; import * as B from ${JSON.stringify(BS_URL)};
const pre = ${JSON.stringify(PRE_PROOF)}; const res = [];
const t = spawnSync(process.execPath, ['--require', pre, '-e', '0'], { timeout: 300, killSignal: 'SIGKILL', env: { ...process.env, PRE_PROOF_MODE: 'sleep', PRE_PROOF_MS: '5000' } }); res.push(t.error && t.error.code);
try { execFileSync(process.execPath, ['--require', pre, '-e', '0'], { timeout: 300, killSignal: 'SIGKILL', stdio: 'pipe', env: { ...process.env, PRE_PROOF_MODE: 'sleep', PRE_PROOF_MS: '5000' } }); res.push('NO-THROW'); } catch (e) { res.push(e.code); }
console.log(JSON.stringify({ res, failures: B.proofFailures.length, notes: B.proofNotes ? B.proofNotes.length : null, code: process.exitCode ?? 0 }));`;
  const r = spawnSync(process.execPath, ['--input-type=module', '-e', inner], { encoding: 'utf8', timeout: 120_000, killSignal: 'SIGKILL', env: preloadEnv() });
  assert.equal(r.error, undefined, String(r.error));
  assert.deepEqual(JSON.parse(r.stdout), { res: ['ETIMEDOUT', 'ETIMEDOUT'], failures: 0, notes: 2, code: 0 }, r.stderr);
  assert.equal((r.stderr.match(/^entropy-backstop: proof-failure note: node child did not prove the backstop is loaded \((spawnSync|execFileSync) .*\); exempt: stopped by the parent's own limit \(ETIMEDOUT\)$/gm) ?? []).length, 2, r.stderr);
  assert.equal(r.status, 0, 'the exempted children do not fail the parent');
});

// L-R12-1 (CONTROL-RESULT-12 3ef65a3d; CoS 13:42): ENOBUFS is child-controlled. An unproven child that writeSyncs past the
// DEFAULT 1 MiB maxBuffer (flood3), or past an explicit one (flood), is the fail-closed proof failure: the hook throws,
// proofFailures gets it, the parent exits 1, and no note is recorded. 61d02ab exempted it (stdout back, a note, exit 0).
test('L-R12-1: an unproven child that floods past maxBuffer (ENOBUFS, default and explicit) is the proof failure, not exempt', () => {
  const inner = `import { spawnSync } from 'node:child_process'; import * as B from ${JSON.stringify(BS_URL)};
const pre = ${JSON.stringify(PRE_PROOF)}; const res = [];
for (const [mode, o] of [['flood3', {}], ['flood', { maxBuffer: 1024 }]]) {
  try { const r = spawnSync(process.execPath, ['--require', pre, '-e', '0'], { ...o, env: { ...process.env, PRE_PROOF_MODE: mode } }); res.push('NO-THROW ' + (r.error && r.error.code)); }
  catch (e) { res.push('THREW ' + e.message); }
}
console.log(JSON.stringify({ res, failures: B.proofFailures.length, notes: B.proofNotes.length }));`;
  const r = spawnSync(process.execPath, ['--input-type=module', '-e', inner], { encoding: 'utf8', timeout: 120_000, killSignal: 'SIGKILL', env: preloadEnv() });
  assert.equal(r.error, undefined, String(r.error));
  const msg = 'THREW entropy-backstop: node child did not prove the backstop is loaded (spawnSync)';
  assert.deepEqual(JSON.parse(r.stdout), { res: [msg, msg], failures: 2, notes: 0 }, r.stderr);
  assert.equal(r.status, 1, 'the flooding unproven child sets the exit code');
});

// R11 proof dirs (r11-postclean-1 e5d45df4; CoS 10:53 option 2): the parent backstop removes each sync node child's
// ebs-proof dir in a finally path, whatever way the child ended. A nested preloaded parent, in its own dedicated TMPDIR,
// runs a child SIGKILLed before it proves, a child SIGKILLed after it proves, a child killed by its limit and a normal
// child, then SIGKILLs ITSELF (no 'exit' event: the at-exit fallback never runs). Nothing may be left in that TMPDIR.
test('R11: SIGKILLed / timed-out / normal sync children leave no ebs-proof dir, even when the parent itself is SIGKILLed', () => {
  const d = mkdtempSync(join(tmpdir(), 'r11-proofdir-'));
  try {
    const inner = `const { spawnSync } = require('node:child_process');
const n = process.execPath, pre = ${JSON.stringify(PRE_PROOF)};
let a = 'NO-THROW'; try { spawnSync(n, ['--require', pre, '-e', '0'], { env: { ...process.env, PRE_PROOF_MODE: 'kill' } }); } catch { a = 'THREW'; } // L-R11-1: not exempt
const b = spawnSync(n, ['-e', 'process.kill(process.pid, "SIGKILL")']);
const c = spawnSync(n, ['--require', pre, '-e', '0'], { timeout: 300, killSignal: 'SIGKILL', env: { ...process.env, PRE_PROOF_MODE: 'sleep', PRE_PROOF_MS: '5000' } });
const e = spawnSync(n, ['-e', '0']);
console.log(JSON.stringify([a, b.signal, c.signal, c.error && c.error.code, e.status]));
process.kill(process.pid, 'SIGKILL');`;
    const env = { ...process.env, TMPDIR: d };
    if (!/entropy-backstop/.test(env.NODE_OPTIONS ?? '')) env.NODE_OPTIONS = `--import ${new URL('../tools/ci/entropy-backstop.mjs', import.meta.url).href} ${env.NODE_OPTIONS ?? ''}`.trim();
    const r = spawnSync(process.execPath, ['-e', inner], { encoding: 'utf8', timeout: 120_000, killSignal: 'SIGKILL', env });
    assert.equal(r.signal, 'SIGKILL', `${r.stdout}\n${r.stderr}`);
    assert.equal(r.stdout.trim(), JSON.stringify(['THREW', 'SIGKILL', 'SIGKILL', 'ETIMEDOUT', 0]), r.stderr);
    assert.deepEqual(readdirSync(d).filter((x) => x.startsWith('ebs-proof-')), [], 'no ebs-proof dir may be left in the dedicated TMPDIR');
  } finally {
    rmSync(d, { recursive: true, force: true });
  }
});

// N-A18-1: a child that cannot spawn must fail with CHILD-FAILED, never as empty output. Plain node reports
// ENOENT in r.error; under the entropy-backstop preload (npm test) the hooked spawnSync throws its own
// fail-closed error first and marks the whole process red, so the failing spawn runs one level down, in
// an intermediary node child that calls runChecked and prints what it threw. The intermediary itself is a
// healthy child (it proves the backstop when the preload is on); its exit code is not asserted, because
// the backstop is meant to turn it red.
test('N-A18-1: a child that cannot spawn (nonexistent cwd, ENOENT) fails with CHILD-FAILED, never as empty output', () => {
  const missing = join(ROOT, 'tools/ci', '_n-a18-1-no-such-dir');
  assert.ok(!existsSync(missing));
  const lib = new URL('./run-checked-lib.mjs', import.meta.url).href;
  const inner = `import { runChecked } from ${JSON.stringify(lib)};
try { runChecked('no-cwd', ['-e', 'console.log(1)'], { cwd: ${JSON.stringify(missing)}, timeoutMs: 60000 }); console.log('NO-THROW'); }
catch (e) { console.log('THREW ' + e.name + ': ' + e.message); }`;
  const r = runChecked('n-a18-1 intermediary', ['--input-type=module', '-e', inner], { timeoutMs: 60_000 });
  assert.match(r.stdout, /^THREW AssertionError: CHILD-FAILED: no-cwd child did not run \((ENOENT|entropy-backstop: node child did not prove the backstop is loaded \(spawnSync\))\)$/m, `${r.stdout}\n${r.stderr}`);
  assert.doesNotMatch(r.stdout, /NO-THROW/);
});

function m167Mutant(name, mutate, reason) {
  const src = readFileSync(join(ROOT, 'tools/ci/import-allowlist.mjs'), 'utf8');
  assert.match(src, reason);
  const mutated = mutate(src);
  assert.notEqual(mutated, src, `${name}: mutation did not apply`);
  const file = join(ciCopy(), `_scratch-m167-${name}.mjs`);
  try {
    writeFileSync(file, mutated);
    const r = runChecked(`M-167 ${name}`, [file, '--self-test'], { env: { ...process.env, [N19_OPT_OUT_ENV]: '1' } });
    assert.notEqual(r.status, 0, `${name} must fail self-test:\n${r.stdout}\n${r.stderr}`);
    assert.match(`${r.stdout}\n${r.stderr}`, reason);
    // L-R9-1: the copy's claims-lint is real, so the MX-12 cases must hold in a mutant run; only the mutated rule may fail
    assert.doesNotMatch(r.stdout, /^MX-12 (case|control):/m, `${name}: MX-12 failed in the copy (copy not faithful)`);
  } finally {
    try { rmSync(file, { force: true }); } catch {}
  }
}

// HoQ A20 M-A20-1 (b): the N-A19-1 opt-out is explicit, set only by m167Mutant through runChecked's env;
// runChecked never adds it by default, and the real checker refuses it (red, before any other work).
test('M-A20-1: runChecked passes no N-A19-1 opt-out by default, only the env its caller gives', () => {
  const probe = ['-e', `console.log(process.env[${JSON.stringify(N19_OPT_OUT_ENV)}] ?? 'UNSET')`];
  assert.equal(process.env[N19_OPT_OUT_ENV], undefined, `${N19_OPT_OUT_ENV} must not be set in the test process`);
  assert.equal(runChecked('opt-out probe default', probe, { timeoutMs: 60_000 }).stdout.trim(), 'UNSET');
  assert.equal(runChecked('opt-out probe explicit', probe, { timeoutMs: 60_000, env: { ...process.env, [N19_OPT_OUT_ENV]: '1' } }).stdout.trim(), '1');
});

test('M-A20-1: the real checker refuses the N-A19-1 opt-out and fails red', () => {
  const r = spawnSync(process.execPath, [join(ROOT, 'tools/ci/import-allowlist.mjs'), '--self-test'],
    { encoding: 'utf8', timeout: SELFTEST_CHILD_TIMEOUT_MS, killSignal: 'SIGKILL', env: { ...process.env, [N19_OPT_OUT_ENV]: '1' } });
  assert.equal(r.error, undefined, String(r.error));
  assert.equal(r.status, 1, `${r.stdout}\n${r.stderr}`);
  assert.match(r.stdout, /^N-A19-1 opt-out REFUSED: RULE27_N19_SCRATCH_OPT_OUT is set, but this is the real tools\/ci\/import-allowlist\.mjs; the plain-node step cannot be skipped here \(M-A20-1\)$/m, r.stdout);
  assert.doesNotMatch(r.stdout, /rule27 self-test:/);
});

// L-R9-1 (CONTROL-RESULT-9 7ac58c41): control for the M-167 copy. The unmutated checker, written under the same scratch
// name the mutants use, must pass its whole self-test (status 0, all extra cases incl. MX-12) in the copy.
test('L-R9-1: the unmutated import-allowlist in the tools/ci copy passes --self-test with status 0', () => {
  const file = join(ciCopy(), '_scratch-m167-control.mjs');
  try {
    writeFileSync(file, readFileSync(join(ROOT, 'tools/ci/import-allowlist.mjs'), 'utf8'));
    const r = runChecked('M-167 control', [file, '--self-test'], { env: { ...process.env, [N19_OPT_OUT_ENV]: '1' } });
    assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`);
    assert.match(r.stdout, new RegExp(`^rule27 self-test: \\d+ known-bad fixtures red, good fixture green, ${SELF_TEST_EXTRA_CASES.length} extra cases ok \\(`, 'm'), r.stdout);
    assert.ok(SELF_TEST_EXTRA_CASES.includes('MX-12 p8-package key plant') && SELF_TEST_EXTRA_CASES.includes('MX-12 clean control'));
  } finally {
    try { rmSync(file, { force: true }); } catch {}
  }
});

test('L-R9-1: claims-lint in the tools/ci copy is a real file and really lints (key plant red with a (key) hit, clean green)', () => {
  const lint = join(ciCopy(), '..', 'claims-lint.mjs');
  assert.ok(!lstatSync(lint).isSymbolicLink(), 'tools/claims-lint.mjs in the copy must be a real file');
  assert.equal(readFileSync(lint, 'utf8'), readFileSync(join(ROOT, 'tools/claims-lint.mjs'), 'utf8'));
  for (const n of readdirSync(join(ciCopy(), '..'))) assert.ok(!lstatSync(join(ciCopy(), '..', n)).isSymbolicLink(), `tools/${n} in the copy is a symlink`);
  const sp1 = JSON.parse(readFileSync(join(ROOT, 'tools/claims-allowlist.json'), 'utf8')).entries.find((e) => e.id === 'S-P1').text;
  withTmp((d) => {
    const run = (name, obj) => { const f = join(d, name); writeFileSync(f, JSON.stringify(obj)); return runChecked(`claims-lint copy ${name}`, [lint, '--surface', 'p8-package', f], { timeoutMs: 60_000 }); };
    const red = run('plant.json', { name: 'open-rng-engine', description: sp1, ['\u0063ertified-by']: 1 });
    assert.equal(red.status, 1, `${red.stdout}\n${red.stderr}`);
    assert.ok(red.stdout.split('\n').some((l) => l.includes('(key)')), red.stdout);
    const clean = run('clean.json', { name: 'open-rng-engine', description: sp1 });
    assert.equal(clean.status, 0, `${clean.stdout}\n${clean.stderr}`);
    assert.notEqual(clean.stdout.trim(), '', 'claims-lint printed nothing (main guard skipped?)');
  });
});

test('G-30 / M-167: disabling unparsed-tracked is killed by the self-test fixtures', () => {
  m167Mutant('drop-cw', (src) => src.replace('hits.push(`${rel}:1: rule27-unparsed-tracked tracked source file under a scan root was not parsed`);', '/* mutant: unparsed-tracked dropped */'), /unparsed-tracked/);
});

test('G-30 / M-167: disabling js-under-src is killed by the self-test fixtures', () => {
  m167Mutant('drop-js', (src) => src.replace(/hits\.push\(`\$\{rel\}:1: rule27-js-under-src /g, 'void (`${rel}:1: rule27-js-under-src '), /js-under-src/);
});

const OLD_373 = new URL('./fixtures/rule27-checker-373873ae.mjs', import.meta.url);
const S1_FIXTURES = [
  { name: 's1-overload-lie', expectOldRed: false },
  { name: 's1-type-guard-lie', expectOldRed: false },
  { name: 's1-asserts-is-number', expectOldRed: false },
  { name: 's1-method-param-bivariance', expectOldRed: false },
  { name: 's1-array-covariance', expectOldRed: false },
  { name: 's1-json-parse-key', expectOldRed: false },
  { name: 's1-plus-concat-key', expectOldRed: false },
  { name: 's1-parameter-key', expectOldRed: false },
  { name: 's1-closure-written', expectOldRed: false },
  { name: 'crypto-member-any-base', expectOldRed: false },
  { name: 'proxy-get-trap', expectOldRed: false },
  { name: 'template-constructor-key', expectOldRed: true },
  { name: 'import-bare-worker_threads', expectOldRed: true },
  { name: 'import-bare-child_process', expectOldRed: true },
  { name: 'import-data-url', expectOldRed: true },
  { name: 'import-blob-url', expectOldRed: true },
  // Confirm existing allow-list and global-object fixtures stay red on both checkers.
  { name: 'import-node-worker_threads', expectOldRed: true },
  { name: 'import-node-child_process', expectOldRed: true },
  { name: 'import-node-vm-named', expectOldRed: true },
  { name: 'dynamic-import', expectOldRed: true },
  { name: 'Function-return-this', expectOldRed: true },
  { name: 'window-alias', expectOldRed: true },
  { name: 'global-crypto', expectOldRed: true },
  { name: 'self-crypto', expectOldRed: true },
];

test('S-1: each fixture is red on the new checker; record the 373873ae verdict', async () => {
  const old = await import(OLD_373);
  const dir = mkdtempSync(join(tmpdir(), 'r27-s1-'));
  const rows = [];
  try {
    for (const m of S1_FIXTURES) {
      const src = BAD[m.name];
      assert.ok(src, `missing BAD fixture ${m.name}`);
      const d = join(dir, m.name);
      const file = BAD_PATH[m.name] ?? 'src/mapping/bad.ts';
      writeFixture(d, { [file]: src, ...(BAD_EXTRA[m.name] ?? {}) });
      const oldHits = old.scanTree(d).hits;
      const newHits = scanTree(d).hits;
      const oldRed = oldHits.length > 0;
      const newRed = newHits.length > 0;
      rows.push({ name: m.name, old: oldRed ? 'RED' : 'GREEN', new: newRed ? 'RED' : 'GREEN', oldHits: oldHits.join(' | '), newHits: newHits.join(' | ') });
      assert.equal(newRed, true, `${m.name} must be red on the new checker:\n${newHits.join('\n')}`);
      if (BAD_REASON[m.name]) assert.ok(newHits.some((h) => BAD_REASON[m.name].test(h)), `${m.name} wrong new reason:\n${newHits.join('\n')}`);
      assert.equal(oldRed, m.expectOldRed, `${m.name} old-checker expected ${m.expectOldRed ? 'RED' : 'GREEN'}, got ${oldRed ? 'RED' : 'GREEN'}:\n${oldHits.join('\n')}`);
    }
    writeFileSync(join(dir, 's1-old-vs-new.json'), JSON.stringify(rows, null, 2) + '\n');
    console.log('S-1 old-vs-new table:\n' + rows.map((r) => `${r.name}: old=${r.old} new=${r.new}`).join('\n'));
    const flipped = rows.filter((r) => r.old === 'GREEN' && r.new === 'RED');
    assert.ok(flipped.length >= 11, `S-1 must flip the type-hole and new-ban fixtures from GREEN to RED; got ${JSON.stringify(rows, null, 2)}`);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

const OLD_4F = new URL('./fixtures/rule27-checker-4f5619e5.mjs', import.meta.url);
const G37_FIXTURES = [
  { name: 's1-g37-array-destructure', expectOldRed: false },
  { name: 's1-g37-object-destructure', expectOldRed: false },
  { name: 's1-g37-shorthand', expectOldRed: false },
  { name: 's1-g37-nested-pattern', expectOldRed: false },
  { name: 's1-g37-default-pattern', expectOldRed: false },
  { name: 's1-g37-rest', expectOldRed: false },
  { name: 's1-g37-for-of-array', expectOldRed: false },
  { name: 's1-g37-for-of-object', expectOldRed: false },
  { name: 's1-g37-for-in-head', expectOldRed: true },
  { name: 's1-g37-compound-plus-eq', expectOldRed: true },
  { name: 's1-g37-compound-nullish-eq', expectOldRed: true },
  { name: 's1-g37-compound-or-eq', expectOldRed: true },
  { name: 's1-g37-compound-and-eq', expectOldRed: true },
  { name: 's1-g37-nested-arrow-destructure', expectOldRed: false },
  { name: 's1-g37-labelled-write', expectOldRed: false },
  { name: 's1-g37-union-type', expectOldRed: false },
  { name: 's1-g37-chain', expectOldRed: false },
  { name: 's1-g37-chain2', expectOldRed: false },
  { name: 's1-g37-chain-entropy', expectOldRed: false },
];

test('G-37: each new fixture is red on the new checker; record the 4f5619e5 verdict', async () => {
  const old = await import(OLD_4F);
  const dir = mkdtempSync(join(tmpdir(), 'r27-g37-'));
  const rows = [];
  try {
    for (const m of G37_FIXTURES) {
      const src = BAD[m.name];
      assert.ok(src, `missing BAD fixture ${m.name}`);
      const d = join(dir, m.name);
      const file = BAD_PATH[m.name] ?? 'src/mapping/bad.ts';
      writeFixture(d, { [file]: src, ...(BAD_EXTRA[m.name] ?? {}) });
      const oldHits = old.scanTree(d).hits;
      const newHits = scanTree(d).hits;
      const oldComputed = oldHits.some((h) => /rule27-computed-access /.test(h));
      const newComputed = newHits.some((h) => /rule27-computed-access /.test(h));
      const oldAny = oldHits.length > 0;
      const newAny = newHits.length > 0;
      rows.push({ name: m.name, old: oldComputed ? 'RED' : (oldAny ? 'RED-OTHER' : 'GREEN'), new: newComputed ? 'RED' : (newAny ? 'RED-OTHER' : 'GREEN') });
      assert.equal(newComputed, true, `${m.name} must be red on the new checker (computed-access):\n${newHits.join('\n')}`);
      if (BAD_REASON[m.name]) assert.ok(newHits.some((h) => BAD_REASON[m.name].test(h)), `${m.name} wrong new reason:\n${newHits.join('\n')}`);
      assert.equal(oldComputed, m.expectOldRed, `${m.name} old-checker computed-access expected ${m.expectOldRed ? 'RED' : 'GREEN'}, got ${oldComputed ? 'RED' : 'GREEN'} (any=${oldAny}):\n${oldHits.join('\n')}`);
    }
    console.log('G-37 old-vs-new table:\n' + rows.map((r) => `${r.name}: old=${r.old} new=${r.new}`).join('\n'));
    const flipped = rows.filter((r) => r.old === 'GREEN' && r.new === 'RED');
    assert.ok(flipped.length >= 12, `G-37 must flip the remaining S-1 holes from GREEN to RED; got ${JSON.stringify(rows, null, 2)}`);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
