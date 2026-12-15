# G4 dependency verdict: typescript@5.9.3 (open-rng-engine devDependency), renewed for the 0.1.0 release manifest

- Reviewer: Independent control seat (Security and code review) for PR #20 (release prep), not the author of the PR
- Date/time: 2026-12-15 21:05 CET (Europe/Copenhagen)
- Requested by: Chief of Staff (owner of open-rng-engine since 2026-12-15)
- Supersedes: the renewed record of 2026-12-15 20:12 CET (PR #19, package.json sha256 12c8d14ec7963699816688a24d2df03424e16641bef79e3a01f007b3e5ad8c3a, package-lock.json sha256 c694ed58401c2708e9c2dfd7732c8d379915b0d3d841faf08019f7389fca8e5c) and, before it, the 2026-11-18 record by the Security Engineer. Both stay in git history. Any further change to package.json or package-lock.json needs a new G4.
- Repo: https://github.com/ChristerFrestad/open-rng-engine, PR #20, code reviewed at head `b8693d81586859f2531fb6b4ec78421f31f5b917` (base main `a274cfce54bdce7a74d04bddd0c22c0261e3bede`)
- Package: `typescript@5.9.3` (package.json devDependencies spec: `"5.9.3"`, an exact pin, unchanged by PR #20)
- Lockfile integrity, verbatim from package-lock.json `packages["node_modules/typescript"].integrity`:
  `sha512-jl1vZzPDinLr9eUt3J/t7V6FgNEw9QjvBPdysz9KfQDD41fQrC2Y4vKQdiaUpFT4bXlb1RHhLpp8wtm6M5TgSw==`

VERDICT: PASS

The verdict is PASS for the 0.1.0 release manifest. npm provenance is ABSENT for this version. That is recorded as a non-blocking note with compensating evidence; provenance has not been claimed.

## Scope and what changed in package.json

- `package.json` and `package-lock.json` at the reviewed tree (PR head plus the lockfile edit in this commit):
  - package.json sha256 `2c140b65df100e44cb72e5ee746fd9ccef4491530e11def9e7be0d35a64ea085`
  - package-lock.json sha256 `94b7be8acf65bfee07699e90971a6dc8e2052d2735176dd7fcbd69ef7388dbcc`
- The reviewed package.json differs from the previous one (`git diff a274cfc...b8693d8 -- package.json`) only by: `version` 0.0.0 to 0.1.0; `"private": true` removed; an `engines` field (`node >=18`); `repository`, `homepage` and `bugs` fields pointing at the GitHub repo. Scripts, `exports`, `main`, `types`, `files`, `dependencies: {}` and `devDependencies` are unchanged.
- The lockfile differs from the previous one in exactly two lines: the root `version` (top level and `packages[""]`) changed from 0.0.0 to 0.1.0. Nothing else, so no dependency, resolved URL or integrity value changed. npm itself would also mirror the new `engines` field into `packages[""]`; that was deliberately not done, to keep the lock change to the version only. `npm ci` accepts the lock as written.
- This review ran on a fresh clone in /workspace/rng-control, pinned to the PR head, with all commands niced and limited to 2 cores.

## Checks

| # | Check | Result | Grade | Evidence |
|---|---|---|---|---|
| 1 | Dependencies | `dependencies: {}`; `devDependencies: {"typescript": "5.9.3"}` exact pin; no peer, optional, bundle(d) keys, no overrides, no workspaces. No dependency was added, removed or re-pinned | VERIFISERT | package.json diff and read |
| 2 | Lockfile | lockfileVersion 3; packages are only `""` and `node_modules/typescript`; only the two root version lines changed (0.0.0 to 0.1.0), the typescript entry is untouched; no `hasInstallScript` | VERIFISERT | package-lock.json, sha256sum |
| 3 | Registry integrity | Registry `dist.integrity` equals the lock integrity. The downloaded tarball has sha512 base64 `jl1vZzPDinLr9eUt3J/t7V6FgNEw9QjvBPdysz9KfQDD41fQrC2Y4vKQdiaUpFT4bXlb1RHhLpp8wtm6M5TgSw==` and sha1 `5b4f59e15310ab17a216f5d6cf53ee476ede670f`, both matching the registry. `diff -r` of the extracted tarball against the installed `node_modules/typescript` is identical | VERIFISERT | curl of registry metadata and tarball; openssl; sha1sum; diff -r |
| 4a | npm provenance | ABSENT. No `dist.attestations`; the attestations endpoint returns HTTP 404 | VERIFISERT (that it is absent) | registry metadata; endpoint |
| 4b | Registry signature (compensating) | `dist.signatures` has 1 entry. `npm audit signatures` in a scratch project reported "1 package has a verified registry signature" | VERIFISERT | npm 11.21.1, node v24.22.3 |
| 4c | Publisher identity (compensating) | `_npmUser` is typescript-bot (Microsoft). Unchanged from earlier records | VERIFISERT that the metadata says this | registry metadata |
| 5 | Install-time code paths | The scripts are unchanged by PR #20: `build` (`rm -rf dist && tsc -p tsconfig.build.json`), `prepack` and `prepublishOnly` (each runs only `npm run -s build && npm run -s check:ph0`). All run local files only: no network fetch, no download, no `curl`, no `npx`. There is no preinstall, install, postinstall or prepare, so `npm install open-rng-engine` runs nothing from this package. The typescript tarball has no install scripts, no gypfile and no native binary | VERIFISERT | package.json read; tarball package.json |
| 6 | Runtime deps of the published package | None. The packed package.json has `dependencies: {}`. The compiled output imports only `node:crypto` and its own relative files | VERIFISERT | grep of dist imports; pack JSON |
| 7 | Packed output | `npm pack --ignore-scripts` gives open-rng-engine-0.1.0.tgz with 20 entries: LICENSE, NOTICE, README.md, SECURITY.md, package.json and dist/{index,errors,mapping/index,entropy/index,entropy/blockPlan} as .js, .d.ts and .js.map. No src/, test/, tools/, verification/, node_modules or typescript file. The packed package.json has `dependencies: {}`, version 0.1.0 and no `private` flag | VERIFISERT | npm pack --json; tarball sha256 782b3b1fdfc7dc3ae26a570d8b1cffa3ac5c1af1970404cbb216608d01388d45 (`--ignore-scripts`; the published tarball is built by prepublishOnly and recorded in the gate file) |
| 8 | Advisories | `npm audit --json --package-lock-only` gives 0 in every severity; `npm audit signatures` clean | VERIFISERT (as of 2026-12-15 21:05 CET) | commands below |
| 9 | Publish exposure | `"private": true` is removed in this PR, so `npm publish` becomes possible. That is the intended release step, approved by the owner (Chief of Staff owns the repo and the owner approved publishing 0.1.0 to npm on 2026-12-15). Publishing is the only step that exposes the package; the exposed set is the 20 files in row 7, with `dependencies: {}`. No publish credential is in the repo, CI or package.json | VERIFISERT (repo side) | package.json; grep of the diff and of .github for tokens and `_authToken` (zero hits) |

## Reasons for PASS

1. No dependency changed. The integrity chain (lock = registry = tarball, signature verified) is the one already accepted, and the lock differs only in the two root version lines.
2. The scripts are unchanged and execute only local, in-repo commands, and none runs on a consumer's install.
3. The `files` allowlist keeps the packed output a fixed, reviewed set of 20 files with zero runtime dependencies. The added metadata (engines, repository, homepage, bugs) contains no script and no secret.
4. 0 known advisories.

## Non-blocking notes

- N1. Provenance is ABSENT (VERIFISERT). Compensating evidence is in rows 3, 4b and 4c, and typescript is dev-only and never ships.
- N2. A consumer who installs this package from a git URL (instead of from npm) makes npm run `prepack`, which builds and runs the local checks. That executes only repository code, but it is heavier than a normal install. It does not apply to a normal npm install of a published tarball.
- N3. The lockfile root has no `engines` mirror while `package.json` has one. npm tolerates that (`npm ci` passes); a later regeneration of the lock by npm would add it and need another G4 renewal.
- N4. Publishing sets the npm `latest` tag to 0.1.0 (the placeholders 0.0.0-reserved and 0.0.0-stage sort lower). The README labels 0.1.0 a pre-release.
- N5. Any further change to package.json or package-lock.json needs a new G4.

## Commands used (no secrets, public registry reads only)

```
git fetch origin pull/20/head; git checkout b8693d81586859f2531fb6b4ec78421f31f5b917
git diff origin/main...HEAD -- package.json; sha256sum package.json package-lock.json; npm install --package-lock-only (compared with the version-only edit)
nice -n 19 taskset -c 0,1 npm ci; npm run build; npm run check:ph0; npm pack --dry-run --json --ignore-scripts
curl https://registry.npmjs.org/typescript/5.9.3; curl of dist.tarball; openssl dgst -sha512 -binary | base64; sha1sum; diff -r
curl https://registry.npmjs.org/-/npm/v1/attestations/typescript@5.9.3     # 404
npm audit --json --package-lock-only; npm audit signatures
tarball install in a scratch project: plain node (ESM import), tsc on nodenext, bundler and node10 resolution
gh api repos/actions/checkout and repos/actions/setup-node: v4 tag object equals the SHAs pinned in ci.yml
```

No repo edits other than this record, its pins, the manifest-hash literals that pin it and the two root version lines of package-lock.json. No secrets were read or printed for this record.
