# G4 dependency verdict: typescript@5.9.3 (open-rng-engine devDependency), renewed for the 0.1.1 manifest

- Reviewer: Independent control seat (Security and code review) for PR #22 (0.1.1: F-002 fix, docs cleanup), not the author of the PR
- Date/time: 2026-12-16 00:20 CET (Europe/Copenhagen)
- Requested by: Chief of Staff (owner of open-rng-engine since 2026-12-15)
- Supersedes: the renewed record of 2026-12-15 21:05 CET (PR #20, package.json sha256 2c140b65df100e44cb72e5ee746fd9ccef4491530e11def9e7be0d35a64ea085, package-lock.json sha256 94b7be8acf65bfee07699e90971a6dc8e2052d2735176dd7fcbd69ef7388dbcc), the PR #19 record of 2026-12-15 20:12 CET and the 2026-11-18 record by the Security Engineer. All stay in git history. Any further change to package.json or package-lock.json needs a new G4.
- Repo: https://github.com/ChristerFrestad/open-rng-engine, PR #22, code reviewed at head `1f1551de1c0126e8738c30671c32bb0eb4e23d10` (base main `af77e74c2caa8efaec0a12664866b2a506422632`)
- Package: `typescript@5.9.3` (package.json devDependencies spec: `"5.9.3"`, an exact pin, unchanged by PR #22)
- Lockfile integrity, verbatim from package-lock.json `packages["node_modules/typescript"].integrity`:
  `sha512-jl1vZzPDinLr9eUt3J/t7V6FgNEw9QjvBPdysz9KfQDD41fQrC2Y4vKQdiaUpFT4bXlb1RHhLpp8wtm6M5TgSw==`

VERDICT: PASS

The verdict is PASS for the 0.1.1 manifest. npm provenance is ABSENT for this version. That is recorded as a non-blocking note with compensating evidence; provenance has not been claimed.

## Scope and what changed in package.json

- `package.json` and `package-lock.json` at the reviewed tree (PR head 1f1551de):
  - package.json sha256 `baae1128047aa074a87a0bfebb4ea14c51c06c2bfdb3c3a9ea094047af7da989`
  - package-lock.json sha256 `ff3a6befb3e52834904648f41028476ce04dd84540ff8cad928ee96e2fa04ef2`
- The reviewed package.json differs from the previous one (`git diff af77e74...1f1551d -- package.json`) in exactly one field: `version` 0.1.0 to 0.1.1. Scripts, `exports`, `main`, `types`, `files`, `engines`, `repository`, `dependencies: {}` and `devDependencies` are unchanged (checked field by field).
- The lockfile differs from the previous one in exactly two lines: the root `version` (top level and `packages[""]`) changed from 0.1.0 to 0.1.1. No dependency, resolved URL or integrity value changed. The control seat made no lockfile edit this time.
- This review ran on a fresh clone in /workspace/rng-control, pinned to the PR head, with all commands niced and limited to 2 cores.

## Checks

| # | Check | Result | Grade | Evidence |
|---|---|---|---|---|
| 1 | Dependencies | `dependencies: {}`; `devDependencies: {"typescript": "5.9.3"}` exact pin; no peer, optional, bundle(d) keys, no overrides, no workspaces. No dependency was added, removed or re-pinned | VERIFISERT | package.json diff and read |
| 2 | Lockfile | lockfileVersion 3; packages are only `""` and `node_modules/typescript`; only the two root version lines changed (0.1.0 to 0.1.1), the typescript entry is untouched; no `hasInstallScript` | VERIFISERT | package-lock.json, sha256sum |
| 3 | Registry integrity | Registry `dist.integrity` equals the lock integrity. The downloaded tarball has sha512 base64 `jl1vZzPDinLr9eUt3J/t7V6FgNEw9QjvBPdysz9KfQDD41fQrC2Y4vKQdiaUpFT4bXlb1RHhLpp8wtm6M5TgSw==` and sha1 `5b4f59e15310ab17a216f5d6cf53ee476ede670f`, both matching the registry. `diff -r` of the extracted tarball against the installed `node_modules/typescript` is identical | VERIFISERT | curl of registry metadata and tarball; openssl; sha1sum; diff -r |
| 4a | npm provenance | ABSENT. No `dist.attestations`; the attestations endpoint returns HTTP 404 | VERIFISERT (that it is absent) | registry metadata; endpoint |
| 4b | Registry signature (compensating) | `dist.signatures` has 1 entry. `npm audit signatures` in a scratch project reported "1 package has a verified registry signature" | VERIFISERT | npm 11.21.1, node v24.22.3 |
| 4c | Publisher identity (compensating) | `_npmUser` is typescript-bot (Microsoft). Unchanged from earlier records | VERIFISERT that the metadata says this | registry metadata |
| 5 | Install-time code paths | The scripts are unchanged by PR #22: `build` (`rm -rf dist && tsc -p tsconfig.build.json`), `prepack` and `prepublishOnly` (each runs only `npm run -s build && npm run -s check:ph0`). All run local files only: no network fetch, no download. There is no preinstall, install, postinstall or prepare, so `npm install open-rng-engine` runs nothing from this package. The typescript tarball has no install scripts, no gypfile and no native binary | VERIFISERT | package.json read; tarball package.json |
| 6 | Runtime deps of the published package | None. The packed package.json has `dependencies: {}`. The compiled output imports only `node:crypto` and its own relative files | VERIFISERT | grep of dist imports; pack JSON |
| 7 | Packed output | `npm pack --ignore-scripts` gives open-rng-engine-0.1.1.tgz with the same 20 entries as the published 0.1.0 (LICENSE, NOTICE, README.md, SECURITY.md, package.json and dist/{index,errors,mapping/index,entropy/index,entropy/blockPlan} as .js, .d.ts and .js.map). Compared with the published 0.1.0 tarball, only these files differ: package.json (version), README.md, SECURITY.md, dist/mapping/index.js(+map) (the shuffle copy fix and a comment) and dist/entropy/blockPlan.js(+map) (a comment). No src/, test/, tools/, verification/, node_modules or typescript file. Packed `dependencies: {}` | VERIFISERT | npm pack; diff -r against `npm pack open-rng-engine@0.1.0`; tarball sha256 19aa0b3bf5e64bdcfe5abdb1e25635b6802f4060bc7c6b05a60b28ab918cabad (`--ignore-scripts`) |
| 8 | Advisories | `npm audit --json --package-lock-only` gives 0 in every severity; `npm audit signatures` clean | VERIFISERT (as of 2026-12-16 00:20 CET) | commands below |
| 9 | Publish exposure | Unchanged from the 0.1.0 record: the package is already public (0.1.0, published through npm Trusted Publishing); 0.1.1 is published the same way, from a tag, with no static token in the repo, CI or package.json. The exposed set is the 20 files in row 7, `dependencies: {}` | VERIFISERT (repo side) | package.json; .github/workflows/publish.yml |

## Reasons for PASS

1. No dependency changed. The integrity chain (lock = registry = tarball, signature verified) is the one already accepted, and the manifest and lock differ only in the version fields.
2. The scripts are unchanged and execute only local, in-repo commands, and none runs on a consumer's install.
3. The `files` allowlist keeps the packed output a fixed, reviewed set of 20 files with zero runtime dependencies. The packed set is identical in file names to the published 0.1.0.
4. 0 known advisories.

## Non-blocking notes

- N1. Provenance is ABSENT (VERIFISERT). Compensating evidence is in rows 3, 4b and 4c, and typescript is dev-only and never ships.
- N2. A consumer who installs this package from a git URL (instead of from npm) makes npm run `prepack`, which builds and runs the local checks. That executes only repository code, but it is heavier than a normal install. It does not apply to a normal npm install of a published tarball.
- N3. The lockfile root has no `engines` mirror while `package.json` has one. npm tolerates that (`npm ci` passes); a later regeneration of the lock by npm would add it and need another G4 renewal.
- N4. Publishing 0.1.1 moves the npm `latest` tag from 0.1.0 to 0.1.1. The README labels it a pre-release.
- N5. Any further change to package.json or package-lock.json needs a new G4.

## Commands used (no secrets, public registry reads only)

```
git fetch origin pull/22/head; git checkout 1f1551de1c0126e8738c30671c32bb0eb4e23d10
git diff origin/main...HEAD -- package.json; sha256sum package.json package-lock.json; node field-by-field compare of package.json against origin/main
nice -n 19 taskset -c 0,1 npm ci; npm run build; npm run check:ph0; npm pack --dry-run --json --ignore-scripts
curl https://registry.npmjs.org/typescript/5.9.3; curl of dist.tarball; openssl dgst -sha512 -binary | base64; sha1sum; diff -r
curl https://registry.npmjs.org/-/npm/v1/attestations/typescript@5.9.3     # 404
npm audit --json --package-lock-only; npm audit signatures
npm pack --ignore-scripts; npm pack open-rng-engine@0.1.0; diff -rq of the two extracted tarballs
```

No repo edits other than this record, its pins, the manifest-hash literals that pin it and the A9 src-digest literal in test/r-g64-stream.test.mjs. No secrets were read or printed for this record.
