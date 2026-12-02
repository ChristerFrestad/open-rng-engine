// L-R8-2 (CoS 05:52, CONTROL-RESULT-8): mutant copies of a tools/ci checker run from a temp copy of tools/ci, never
// from inside the repo tree. The temp root mirrors the repo: every top-level entry except .git and tools is a symlink
// to the repo's (node_modules resolves the same packages), tools/* except ci are symlinks, and tools/ci is a real copy,
// so a mutant at <tmp>/tools/ci/<name>.mjs sees the same siblings (../claims-lint.mjs, ../claims-allowlist.json, ...).
import { mkdtempSync, mkdirSync, readdirSync, symlinkSync, cpSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';

export function toolsCiCopy(root, tag) {
  const dir = mkdtempSync(join(tmpdir(), `rng-tools-ci-${tag}-`));
  for (const n of readdirSync(root)) if (n !== '.git' && n !== 'tools') symlinkSync(join(root, n), join(dir, n));
  mkdirSync(join(dir, 'tools'));
  for (const n of readdirSync(join(root, 'tools'))) if (n !== 'ci') symlinkSync(join(root, 'tools', n), join(dir, 'tools', n));
  cpSync(join(root, 'tools', 'ci'), join(dir, 'tools', 'ci'), { recursive: true });
  const cleanup = () => { try { rmSync(dir, { recursive: true, force: true }); } catch { /* best effort */ } };
  process.on('exit', cleanup);
  return { dir, ci: join(dir, 'tools', 'ci'), cleanup };
}
