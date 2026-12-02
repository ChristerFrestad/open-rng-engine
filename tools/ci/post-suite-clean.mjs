// O-R9-3 (CONTROL-RESULT-9 7ac58c41; CoS DECISIONS 08:51): one check after the whole suite, run as its own gate step
// right after `npm test` exits (`node tools/ci/post-suite-clean.mjs`). It is not an npm posttest: package.json is
// pinned by B8/G4 (a change needs a new G4 PASS file), so the wiring into npm test awaits a ruling. It fails (exit 1) if
// `git status --porcelain --ignored --untracked-files=all` shows anything other than node_modules: an untracked or
// ignored leftover anywhere in the tree, or a tracked file left changed. The gates run on a committed tree, so the
// expected output is empty. No allowlist beyond node_modules.
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { existsSync, readdirSync, realpathSync } from 'node:fs';
import { join } from 'node:path';

// -z porcelain v1 records "XY path" (a rename adds its source as the next record, which is kept: also a leftover).
export function parseLeftovers(z) {
  return z.split('\0').filter(Boolean).filter((l) => { const p = l.length > 3 ? l.slice(3) : l; return p !== 'node_modules/' && !p.startsWith('node_modules/'); });
}
export function leftovers(root) {
  return parseLeftovers(execFileSync('git', ['status', '--porcelain', '--ignored', '--untracked-files=all', '-z'], { cwd: root }).toString('utf8'));
}

// O-R10-3 (CONTROL-RESULT-10 97230484; CoS 10:15): when TMPDIR is a dedicated directory (it holds the marker file
// .rng-dedicated-tmpdir, created by the gate script with a fresh TMPDIR under rng-work), every other entry left in it
// after the suite is a leftover too. A shared TMPDIR (no marker, e.g. /tmp) is not judged.
export const TMPDIR_MARKER = '.rng-dedicated-tmpdir';
export function tmpdirLeftovers(dir) {
  if (!dir || !existsSync(join(dir, TMPDIR_MARKER))) return null;
  return readdirSync(dir).filter((n) => n !== TMPDIR_MARKER).sort().map((n) => `TMPDIR ${n}`);
}

function main() {
  const i = process.argv.indexOf('--root');
  const root = i > 0 ? process.argv[i + 1] : fileURLToPath(new URL('../..', import.meta.url));
  let left;
  try { left = leftovers(root); } catch (e) { console.error(`post-suite clean: git status failed (${e.message}) (FAIL)`); process.exit(1); }
  const tl = tmpdirLeftovers(process.env.TMPDIR); if (tl) left = [...left, ...tl];
  if (left.length) {
    console.error(`post-suite clean: ${left.length} leftover path(s) after the suite (git status --porcelain --ignored) (FAIL):`);
    for (const l of left) console.error(`  ${l}`);
    process.exit(1);
  }
  console.log('post-suite clean: 0 leftover paths (git status --porcelain --ignored --untracked-files=all; node_modules excepted)');
  if (tl) console.log(`post-suite clean: dedicated TMPDIR ${process.env.TMPDIR}: 0 leftover entries`);
}
// L-R10-1 (CONTROL-RESULT-10 97230484; CoS 10:15): compare real paths, so a run through a symlink (or a relative or
// ../ path) still runs main; a check whose only job is to fail must never exit 0 silently.
const realOrNull = (p) => { try { return realpathSync(p); } catch { return null; } };
if (process.argv[1] && realOrNull(process.argv[1]) === realOrNull(fileURLToPath(import.meta.url))) main();
