// L-R8-2 (CoS 05:52, CONTROL-RESULT-8): mutant copies of a tools/ci checker run from a temp copy of tools/ci, never
// from inside the repo tree. The temp root mirrors the repo: every top-level entry except .git and tools is a symlink
// to the repo's (node_modules resolves the same packages), and tools/ is a real recursive copy, so a mutant at
// <tmp>/tools/ci/<name>.mjs sees the same siblings (../claims-lint.mjs, ../claims-allowlist.json, ...).
// L-R9-1 (CONTROL-RESULT-9 7ac58c41): tools/*.mjs must be real files, not symlinks: a symlinked claims-lint.mjs has
// argv[1] != its realpath URL, so its main guard skipped main and it exited 0 silently (MX-12 vacuous in the copy).
import { mkdtempSync, readdirSync, symlinkSync, cpSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';

export function toolsCiCopy(root, tag) {
  const dir = mkdtempSync(join(tmpdir(), `rng-tools-ci-${tag}-`));
  for (const n of readdirSync(root)) if (n !== '.git' && n !== 'tools') symlinkSync(join(root, n), join(dir, n));
  cpSync(join(root, 'tools'), join(dir, 'tools'), { recursive: true, verbatimSymlinks: true });
  const cleanup = () => { try { rmSync(dir, { recursive: true, force: true }); } catch { /* best effort */ } };
  process.on('exit', cleanup);
  return { dir, ci: join(dir, 'tools', 'ci'), cleanup };
}
