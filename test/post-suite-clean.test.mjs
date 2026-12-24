// O-R9-3 (CONTROL-RESULT-9 7ac58c41; CoS 08:51): the post-suite leftover check (a gate step after npm test) on a scratch git repo
// under os.tmpdir(): clean and node_modules pass; untracked, ignored, nested and changed-tracked leftovers fail.
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync, readFileSync, symlinkSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { spawnSync, execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const TOOL = join(ROOT, 'tools/ci/post-suite-clean.mjs');
const SCR = mkdtempSync(join(tmpdir(), 'rng-post-suite-'));
after(() => rmSync(SCR, { recursive: true, force: true }));
const git = (cwd, ...a) => execFileSync('git', a, { cwd, stdio: 'pipe' }); // no `git -c` (the entropy backstop refuses it)
// The backstop refuses `git commit` in tests, so a scratch repo is index-only (git add): its tracked files show as 'A '.
// The clean / node_modules / changed-tracked semantics are pinned on porcelain text (parseLeftovers); the git
// integration is pinned on what an index-only repo can show (untracked, ignored, nested, node_modules).
function repo(tag) {
  const d = mkdtempSync(join(SCR, `${tag}-`)); git(d, 'init', '-q');
  writeFileSync(join(d, 'a.txt'), 'a\n'); writeFileSync(join(d, '.gitignore'), 'node_modules/\nout/\n*.log\n');
  git(d, 'add', '-A'); return d;
}
const run = (d) => spawnSync(process.execPath, [TOOL, '--root', d], { encoding: 'utf8', timeout: 900_000 });

test('O-R9-3: package.json is unchanged (B8/G4 pin): the check is a gate step after npm test, not an npm posttest', () => {
  const pkg = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8'));
  assert.equal(pkg.scripts.posttest, undefined);
  assert.match(pkg.scripts.test, /--test "test\/\*\*\/\*\.test\.mjs"$/);
});

test('O-R9-3: parseLeftovers: empty and node_modules-only pass; any other record is a leftover', async () => {
  const { parseLeftovers } = await import('../tools/ci/post-suite-clean.mjs');
  assert.deepEqual(parseLeftovers(''), []);
  assert.deepEqual(parseLeftovers('!! node_modules/\0'), []);
  assert.deepEqual(parseLeftovers('!! node_modules/x/i.js\0'), []);
  assert.deepEqual(parseLeftovers(' M a.txt\0?? s.tmp\0!! out/b\0!! node_modules/\0D  gone.txt\0'), [' M a.txt', '?? s.tmp', '!! out/b', 'D  gone.txt']);
  assert.deepEqual(parseLeftovers('R  new.txt\0old.txt\0'), ['R  new.txt', 'old.txt']);
  assert.deepEqual(parseLeftovers('?? node_modules.bak\0'), ['?? node_modules.bak'], 'only the node_modules directory itself is excepted');
});

test('O-R9-3: on a real git tree, untracked, ignored and nested leftovers fail with the path; node_modules is not reported', () => {
  for (const [name, plant, want] of [
    ['untracked', (d) => writeFileSync(join(d, 'stray.tmp'), ''), /\?\? stray\.tmp/],
    ['nested-untracked', (d) => { mkdirSync(join(d, 'verification', 'deep'), { recursive: true }); writeFileSync(join(d, 'verification', 'deep', 'x.json'), ''); }, /\?\? verification\/deep\/x\.json/],
    ['ignored', (d) => writeFileSync(join(d, 'run.log'), ''), /!! run\.log/],
    ['ignored-dir', (d) => { mkdirSync(join(d, 'out')); writeFileSync(join(d, 'out', 'b'), ''); }, /!! out\/b/],
  ]) {
    const d = repo(name); mkdirSync(join(d, 'node_modules', 'x'), { recursive: true }); writeFileSync(join(d, 'node_modules', 'x', 'i.js'), '');
    plant(d); const r = run(d);
    assert.equal(r.status, 1, `${name}: ${r.stdout}${r.stderr}`); assert.match(r.stderr, /leftover path\(s\) after the suite .*\(FAIL\)/, name); assert.match(r.stderr, want, name);
    assert.doesNotMatch(r.stderr, /node_modules/, name);
  }
});

test('L-R10-1: run through a symlink (and a relative ../ path) the check still runs main: a leftover fails, a clean tree prints the exact line', () => {
  const dir = mkdtempSync(join(SCR, 'link-')); const link = join(dir, 'post-suite-clean.mjs'); symlinkSync(TOOL, link);
  const d = repo('via-link'); writeFileSync(join(d, 'stray.tmp'), '');
  for (const via of [link, join(dir, '..', 'link-' + dir.split('link-').pop(), 'post-suite-clean.mjs')]) {
    const r = spawnSync(process.execPath, [via, '--root', d], { encoding: 'utf8', timeout: 900_000 });
    assert.equal(r.status, 1, `${via}: ${r.stdout}${r.stderr}`); assert.match(r.stderr, /\?\? stray\.tmp/);
  }
  const ok = spawnSync(process.execPath, [link, '--root', ROOT], { encoding: 'utf8', timeout: 900_000 });
  assert.match(ok.stdout + ok.stderr, /^post-suite clean: (0 leftover paths \(git status --porcelain --ignored --untracked-files=all; node_modules excepted\)|\d+ leftover path\(s\) after the suite)/m, 'never silent');
});

// O-R10-3 (CONTROL-RESULT-10 97230484; CoS 10:15): a dedicated TMPDIR (marker file) is judged too; the backstop
// removes its own proof / eval-worker scratch at exit, so a child that spawns node children leaves TMPDIR empty.
test('O-R10-3: with a dedicated TMPDIR (marker), any other entry is a leftover; no marker = not judged', () => {
  const d = repo('tmpd'); git(d, 'rm', '-q', '--cached', 'a.txt', '.gitignore'); rmSync(join(d, 'a.txt')); rmSync(join(d, '.gitignore'));
  const T = mkdtempSync(join(SCR, 'tmpdir-'));
  const go = () => spawnSync(process.execPath, [TOOL, '--root', d], { encoding: 'utf8', timeout: 900_000, env: { ...process.env, TMPDIR: T } });
  let r = go(); assert.equal(r.status, 0, r.stderr); assert.doesNotMatch(r.stdout, /dedicated TMPDIR/, 'no marker: TMPDIR not judged');
  writeFileSync(join(T, '.rng-dedicated-tmpdir'), '');
  r = go(); assert.equal(r.status, 0, r.stderr); assert.match(r.stdout, /^post-suite clean: 0 leftover paths/m); assert.match(r.stdout, /dedicated TMPDIR .*: 0 leftover entries$/m);
  mkdirSync(join(T, 'ebs-proof-abc123'));
  r = go(); assert.equal(r.status, 1); assert.match(r.stderr, /^ {2}TMPDIR ebs-proof-abc123$/m);
});
// R11 layout (CoS 10:53 / 11:08 / 11:13): one proof dir per node child, ebs-proof-<pid>-<starttime>-*; a sync child's dir
// is removed when the call returns, an async child's at its 'exit'; nothing is left at the parent's exit.
test('O-R10-3: the backstop removes its proof directories (per child: sync at return, async at exit; a parent that spawned node children leaves TMPDIR empty)', () => {
  const T = mkdtempSync(join(SCR, 'tmpdir-bs-'));
  const inner = "import { spawn, spawnSync, execFileSync } from 'node:child_process'; const { readdirSync } = await import('node:fs'); const n = () => readdirSync(process.env.TMPDIR).filter((x) => x.startsWith('ebs-proof-' + process.pid + '-')).length;"
    + " spawnSync(process.execPath, ['-e', '0']); execFileSync(process.execPath, ['-e', '0']); console.log('AFTER-SYNC ' + n());"
    + " const c = spawn(process.execPath, ['-e', \"process.stdout.write('up'); process.stdin.resume()\"], { stdio: ['pipe', 'pipe', 'ignore'] });"
    + " c.stdout.once('data', () => { console.log('LIVE ' + n()); c.once('close', () => console.log('AFTER-ASYNC ' + n())); c.stdin.end(); });";
  const r = spawnSync(process.execPath, ['--import', join(ROOT, 'tools/ci/entropy-backstop.mjs'), '--input-type=module', '-e', inner], { encoding: 'utf8', timeout: 900_000, env: { ...process.env, TMPDIR: T } });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /^AFTER-SYNC 0$/m, 'each sync child\'s proof dir is removed when the call returns');
  assert.match(r.stdout, /^LIVE 1$/m, 'a live async child has its own proof dir, named after the owner pid');
  assert.match(r.stdout, /^AFTER-ASYNC 0$/m, 'an async child\'s proof dir is removed at its exit');
  assert.deepEqual(readdirSync(T), [], 'nothing left at exit');
});

test('O-R9-3: not a git tree fails closed', () => {
  const d = mkdtempSync(join(SCR, 'nogit-')); const r = run(d);
  assert.equal(r.status, 1); assert.match(r.stderr, /git status failed|leftover/);
});
