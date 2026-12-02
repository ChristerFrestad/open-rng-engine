// O-R9-3 (CONTROL-RESULT-9 7ac58c41; CoS DECISIONS 08:51): one check after the whole suite, run as its own gate step
// right after `npm test` exits (`node tools/ci/post-suite-clean.mjs`). It is not an npm posttest: package.json is
// pinned by B8/G4 (a change needs a new G4 PASS file), so the wiring into npm test awaits a ruling. It fails (exit 1) if
// `git status --porcelain --ignored --untracked-files=all` shows anything other than node_modules: an untracked or
// ignored leftover anywhere in the tree, or a tracked file left changed. The gates run on a committed tree, so the
// expected output is empty. No allowlist beyond node_modules.
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

// -z porcelain v1 records "XY path" (a rename adds its source as the next record, which is kept: also a leftover).
export function parseLeftovers(z) {
  return z.split('\0').filter(Boolean).filter((l) => { const p = l.length > 3 ? l.slice(3) : l; return p !== 'node_modules/' && !p.startsWith('node_modules/'); });
}
export function leftovers(root) {
  return parseLeftovers(execFileSync('git', ['status', '--porcelain', '--ignored', '--untracked-files=all', '-z'], { cwd: root }).toString('utf8'));
}

function main() {
  const i = process.argv.indexOf('--root');
  const root = i > 0 ? process.argv[i + 1] : fileURLToPath(new URL('../..', import.meta.url));
  let left;
  try { left = leftovers(root); } catch (e) { console.error(`post-suite clean: git status failed (${e.message}) (FAIL)`); process.exit(1); }
  if (left.length) {
    console.error(`post-suite clean: ${left.length} leftover path(s) after the suite (git status --porcelain --ignored) (FAIL):`);
    for (const l of left) console.error(`  ${l}`);
    process.exit(1);
  }
  console.log('post-suite clean: 0 leftover paths (git status --porcelain --ignored --untracked-files=all; node_modules excepted)');
}
if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) main();
