// CoS 04:39 (r8-npmtest-1 B8 failure): no test may put scratch under the repo root. Test scratch lives in a
// per-file mkdtemp under os.tmpdir(). The B8 repo walk stays fail-closed; this guard keeps the tests from racing it.
// Static: no test source names a test-scratch path or makes a temp/scratch dir at ROOT / E.ROOT / process.cwd().
// Dynamic: the repo root's top level holds only tracked entries (plus .git, node_modules), before and after.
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
  new RegExp(String.raw`\b(?:mkdtempSync|mkdirSync|mkdtemp|mkdir)\(\s*join\(\s*${BASE}\s*,`),
  new RegExp(String.raw`\bjoin\(\s*${BASE}\s*,\s*['"\`][^'"\`]*scratch`),
]);
export const rootScratchHits = (src) => src.split('\n').flatMap((l, i) => ROOT_SCRATCH_PATTERNS.some((re) => re.test(l)) ? [i + 1] : []);

function testFiles(dir = join(ROOT, 'test')) {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => e.isDirectory() ? testFiles(join(dir, e.name)) : /\.m?js$/.test(e.name) ? [join(dir, e.name)] : []);
}
const tracked = () => new Set(execFileSync('git', ['ls-files', '-z'], { cwd: ROOT }).toString().split('\0').filter(Boolean).map((p) => p.split('/')[0]));
const ALLOWED_UNTRACKED = new Set(['.git', 'node_modules']);
const strayTop = () => { const t = tracked(); return readdirSync(ROOT).filter((n) => !t.has(n) && !ALLOWED_UNTRACKED.has(n)).sort(); };
const BEFORE = readdirSync(ROOT).sort();

test('guard self-check: the scan flags each root-scratch form and passes tmpdir scratch', () => {
  for (const bad of ["const SCR = join(E.ROOT, 'test-scratch-a25-8-wd');", "fs.mkdtempSync(join(process.cwd(), 'x-'))",
    "mkdirSync(join(ROOT, 'out'), { recursive: true })", "const d = join(ROOT, 'my-scratch');", "const s = join(root, 'test-scratch-a25-8-l2');"]) {
    assert.deepEqual(rootScratchHits(bad), [1], bad);
  }
  for (const ok of ["const SCR = mkdtempSync(join(tmpdir(), 'rng-a25-8-wd-'));", "readFileSync(join(E.ROOT, 'verification/x.md'))", "const DRIVER = join(E.ROOT, 'test/fixtures/d.mjs');"]) {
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

after(() => {
  assert.deepEqual(readdirSync(ROOT).sort(), BEFORE, 'repo root listing changed while this file ran');
  assert.deepEqual(strayTop(), []);
});
