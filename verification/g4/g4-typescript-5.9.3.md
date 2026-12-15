# G4 dependency verdict: typescript@5.9.3 (open-rng-engine devDependency), renewed for the compiled-package manifest

- Reviewer: Independent control seat (Security and code review) for PR #19, not the author of the PR
- Date/time: 2026-12-15 20:12 CET (Europe/Copenhagen)
- Requested by: Chief of Staff (owner of open-rng-engine since 2026-12-15)
- Supersedes: the 2026-11-18 11:23 CET record by the Security Engineer (reviewed commit 373873ae2d16f33a68437c9ebc8d080a077d9006, package.json sha256 9ed3c7bf4e3c125f4495169ef251b215ea28ef3d97828a13e008a006aa743ecb). That text stays in git history. Its N4 required a new G4 for any package.json change, and its N2 recommended a files allowlist before any publish. This renewal covers both.
- Repo: https://github.com/ChristerFrestad/open-rng-engine, PR #19, code reviewed at head `8ab18e750b558c68a9b70ddb254a4b58a96b5989` (base main `d0f1726733c474b7d2892f822393fe11b62c666d`)
- Package: `typescript@5.9.3` (package.json devDependencies spec: `"5.9.3"`, an exact pin, unchanged by the PR)
- Lockfile integrity, verbatim from package-lock.json `packages["node_modules/typescript"].integrity`:
  `sha512-jl1vZzPDinLr9eUt3J/t7V6FgNEw9QjvBPdysz9KfQDD41fQrC2Y4vKQdiaUpFT4bXlb1RHhLpp8wtm6M5TgSw==`

VERDICT: PASS

The verdict is PASS for the renewed manifest. npm provenance is ABSENT for this version. That is recorded as a non-blocking note with compensating evidence; provenance has not been claimed.

## Scope and what changed in package.json

- `package.json` and `package-lock.json` at the reviewed tree:
  - package.json sha256 `12c8d14ec7963699816688a24d2df03424e16641bef79e3a01f007b3e5ad8c3a`
  - package-lock.json sha256 `c694ed58401c2708e9c2dfd7732c8d379915b0d3d841faf08019f7389fca8e5c` (byte-identical to the lock named in the 2026-11-18 record)
- The reviewed package.json differs from the previous one (`git diff d0f1726...8ab18e7 -- package.json`) only by: scripts `build`, `prepack`, `prepublishOnly`; `exports` changed to a conditional `.` target in `dist/` and the `./audited` skeleton subpath removed; `main` and `types` added; a `files` allowlist added. The `private: true` flag, version `0.0.0`, `dependencies: {}` and `devDependencies` are unchanged.
- This review ran on a fresh clone in /workspace/rng-control, pinned to the PR head, with all commands niced and limited to 2 cores.

## Checks

| # | Check | Result | Grade | Evidence |
|---|---|---|---|---|
| 1 | Dependencies | `dependencies: {}`; `devDependencies: {"typescript": "5.9.3"}` exact pin; no peer, optional, bundle(d) keys, no overrides, no workspaces. No dependency was added, removed or re-pinned | VERIFISERT | package.json diff and read |
| 2 | Lockfile | lockfileVersion 3; packages are only `""` and `node_modules/typescript`; the lock sha256 is unchanged from the 2026-11-18 record; no `hasInstallScript` | VERIFISERT | package-lock.json, sha256sum |
| 3 | Registry integrity | Registry `dist.integrity` equals the lock integrity. The downloaded tarball has sha512 base64 `jl1vZzPDinLr9eUt3J/t7V6FgNEw9QjvBPdysz9KfQDD41fQrC2Y4vKQdiaUpFT4bXlb1RHhLpp8wtm6M5TgSw==` and sha1 `5b4f59e15310ab17a216f5d6cf53ee476ede670f`, both matching the registry. `diff -r` of the extracted tarball against the installed `node_modules/typescript` is identical | VERIFISERT | curl of registry metadata and tarball; openssl; sha1sum; diff -r |
| 4a | npm provenance | ABSENT. No `dist.attestations`; the attestations endpoint returns HTTP 404 | VERIFISERT (that it is absent) | registry metadata; endpoint |
| 4b | Registry signature (compensating) | `dist.signatures` has 1 entry. `npm audit signatures` in a scratch project reported "1 package has a verified registry signature" | VERIFISERT | npm 11.21.1, node v24.22.3 |
| 4c | Publisher identity (compensating) | `_npmUser` is typescript-bot (Microsoft). Unchanged from the 2026-11-18 record | VERIFISERT that the metadata says this | registry metadata |
| 5 | Install-time code paths | The package.json scripts added by the PR are `build` (`rm -rf dist && tsc -p tsconfig.build.json`), `prepack` and `prepublishOnly` (each runs only `npm run -s build && npm run -s check:ph0`). All three run local files only: no network fetch, no download, no `curl`, no `npx`. There is no preinstall, install, postinstall or prepare, so `npm install open-rng-engine` runs nothing from this package. The typescript tarball has no install scripts, no gypfile and no native binary | VERIFISERT | package.json read; tarball package.json |
| 6 | Runtime deps of the published package | None. The packed package.json has `dependencies: {}`. The compiled output imports only `node:crypto` and its own relative files | VERIFISERT | grep of dist imports; pack JSON |
| 7 | Packed output | `npm pack --ignore-scripts` gives 20 entries: LICENSE, NOTICE, README.md, SECURITY.md, package.json and dist/{index,errors,mapping/index,entropy/index,entropy/blockPlan} as .js, .d.ts and .js.map. No src/, test/, tools/, verification/, node_modules or typescript file. This closes N2 of the 2026-11-18 record. The CI step that checks the packed list against an allowlist is part of the PR | VERIFISERT | npm pack --dry-run --json; tarball sha256 e2f4a88eea1299ca91baaf741b7b61e7f0f06c00e05c2e69fc5ad7b963dc26e9 |
| 8 | Advisories | `npm audit --json --package-lock-only` gives 0 in every severity; `npm audit signatures` clean | VERIFISERT (as of 2026-12-15 20:12 CET) | commands below |
| 9 | Publish safety | `private: true` is kept, so `npm publish` is refused until the owner removes it on purpose | VERIFISERT | package.json |

## Reasons for PASS

1. No dependency changed. The integrity chain (lock = registry = tarball, signature verified) is the one already accepted, and the lock file is byte-identical.
2. The new scripts execute only local, in-repo commands, and none runs on a consumer's install.
3. The `files` allowlist makes the packed output a fixed, reviewed set of 20 files with zero runtime dependencies.
4. 0 known advisories.

## Non-blocking notes

- N1. Provenance is ABSENT (VERIFISERT). Compensating evidence is in rows 3, 4b and 4c, and typescript is dev-only and never ships.
- N2. A consumer who installs this package from a git URL (instead of from npm) makes npm run `prepack`, which builds and runs the local checks. That executes only repository code, but it is heavier than a normal install. It does not apply to a normal npm install of a published tarball.
- N3. The package.json has no `engines` field although the README states Node.js 18 or later. Adding it later changes package.json and needs another G4 renewal.
- N4. Any further change to package.json or package-lock.json needs a new G4.

## Commands used (no secrets, public registry reads only)

```
git clone https://github.com/ChristerFrestad/open-rng-engine.git; git checkout 8ab18e750b558c68a9b70ddb254a4b58a96b5989
git diff origin/main...HEAD -- package.json; sha256sum package.json package-lock.json
nice -n 19 taskset -c 0,1 npm ci; npm run build; npm run check:ph0; npm pack --dry-run --json --ignore-scripts
curl https://registry.npmjs.org/typescript/5.9.3; curl of dist.tarball; openssl dgst -sha512 -binary | base64; sha1sum; diff -r
curl https://registry.npmjs.org/-/npm/v1/attestations/typescript@5.9.3     # 404
npm audit --json --package-lock-only; npm audit signatures
tarball install in a scratch project: plain node (ESM import, CJS require), tsc on nodenext, bundler and node10 resolution; Node 18.20.8 and 20.19.5 via npx
```

No repo edits other than this record, its pins and the manifest-hash literals that pin it. No publish, no tag, no secrets.
