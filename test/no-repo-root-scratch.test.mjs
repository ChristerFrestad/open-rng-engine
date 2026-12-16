// CoS 04:39 (r8-npmtest-1 B8 failure): no test may put scratch under the repo root. Test scratch lives in a
// per-file mkdtemp under os.tmpdir(). The B8 repo walk stays fail-closed; this guard keeps the tests from racing it.
// Static: no test source names a test-scratch path, or writes / makes a dir at ROOT / E.ROOT / process.cwd() or any
// subdirectory of them, or names a *scratch* path inside the tree.
// Dynamic: the repo root's top level holds only tracked entries (plus .git, node_modules), and (L-R8-2, CoS 05:52) the
// whole tree's `git status --porcelain --ignored --untracked-files=all` is the same before and after this file. No allowlist.
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFileSync } from 'node:child_process';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const SELF = fileURLToPath(import.meta.url);
const BASE = String.raw`(?:E\.ROOT|ROOT|process\.cwd\(\))`;
export const ROOT_SCRATCH_PATTERNS = Object.freeze([
  /['"`]test-scratch/,
  new RegExp(String.raw`\b(?:mkdtempSync|mkdirSync|mkdtemp|mkdir|writeFileSync|appendFileSync)\(\s*join\(\s*${BASE}\s*,`),
  new RegExp(String.raw`\b(?:copyFileSync|cpSync|symlinkSync|linkSync|renameSync)\([^;]*?,\s*join\(\s*${BASE}\s*,`), // destination in the tree
  new RegExp(String.raw`\bjoin\(\s*${BASE}\s*,[^)]*scratch`),
]);
export const rootScratchHits = (src) => src.split('\n').flatMap((l, i) => ROOT_SCRATCH_PATTERNS.some((re) => re.test(l)) ? [i + 1] : []);

function testFiles(dir = join(ROOT, 'test')) {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => e.isDirectory() ? testFiles(join(dir, e.name)) : /\.m?js$/.test(e.name) ? [join(dir, e.name)] : []);
}
const tracked = () => new Set(execFileSync('git', ['ls-files', '-z'], { cwd: ROOT }).toString().split('\0').filter(Boolean).map((p) => p.split('/')[0]));
const ALLOWED_UNTRACKED = new Set(['.git', 'node_modules']);
const strayTop = () => { const t = tracked(); return readdirSync(ROOT).filter((n) => !t.has(n) && !ALLOWED_UNTRACKED.has(n)).sort(); };
const BEFORE = readdirSync(ROOT).sort();
const status = () => execFileSync('git', ['status', '--porcelain', '--ignored', '--untracked-files=all'], { cwd: ROOT }).toString();
const STATUS_BEFORE = status();

test('guard self-check: the scan flags each root-scratch form and passes tmpdir scratch', () => {
  for (const bad of ["const SCR = join(E.ROOT, 'test-scratch-a25-8-wd');", "fs.mkdtempSync(join(process.cwd(), 'x-'))",
    "mkdirSync(join(ROOT, 'out'), { recursive: true })", "const d = join(ROOT, 'my-scratch');", "const s = join(root, 'test-scratch-a25-8-l2');",
    "const file = join(ROOT, 'tools/ci', `_scratch-m167-${name}.mjs`);", "writeFileSync(join(ROOT, 'tools/ci/x.mjs'), src)", "writeFileSync(join(E.ROOT, 'src', 'a.ts'), '')",
    "cpSync(join(d, 'x'), join(ROOT, 'src/x.ts'))"]) {
    assert.deepEqual(rootScratchHits(bad), [1], bad);
  }
  for (const ok of ["const SCR = mkdtempSync(join(tmpdir(), 'rng-a25-8-wd-'));", "readFileSync(join(E.ROOT, 'verification/x.md'))", "const DRIVER = join(E.ROOT, 'test/fixtures/d.mjs');",
    "const missing = join(ROOT, 'tools/ci', '_n-a18-1-no-such-dir');", "const file = join(CI, `_scratch-qr33-${label}.mjs`);",
    "cpSync(join(ROOT, 'src'), join(root, 'src'), { recursive: true });"]) {
    assert.deepEqual(rootScratchHits(ok), [], ok);
  }
});

test('no test source creates scratch under the repo root (static scan of test/**)', () => {
  const files = testFiles().filter((f) => f !== SELF);
  assert.ok(files.length > 50, `scanned ${files.length} files`);
  const hits = files.flatMap((f) => rootScratchHits(readFileSync(f, 'utf8')).map((n) => `${relative(ROOT, f)}:${n}`));
  assert.deepEqual(hits, []);
});

test('the repo root top level holds only tracked entries (plus .git, node_modules)', () => {
  assert.deepEqual(strayTop(), []);
  assert.deepEqual(readdirSync(ROOT).filter((n) => n.startsWith('test-scratch')), []);
});

test('L-R8-2: the whole tree has no untracked or ignored path other than node_modules (git status --ignored, recursive)', () => {
  const lines = status().split('\n').filter((l) => /^(\?\?|!!) /.test(l)).map((l) => l.slice(3));
  assert.deepEqual(lines.filter((p) => p !== 'node_modules/' && !p.startsWith('node_modules/')), []);
});

after(() => {
  assert.deepEqual(readdirSync(ROOT).sort(), BEFORE, 'repo root listing changed while this file ran');
  assert.equal(status(), STATUS_BEFORE, 'git status --porcelain --ignored --untracked-files=all changed while this file ran');
  assert.deepEqual(strayTop(), []);
});
