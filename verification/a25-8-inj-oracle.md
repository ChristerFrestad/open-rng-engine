# A25-8 INJ fixture oracle (frozen)

This table is the expected terminal state, required EVENTS kinds, and process exit of each of the 20 INJ fixture cases. The data form is `INJ_ORACLE` in `verification/harness/a25-8-inj.mjs`. A live INJ campaign is a separate operator action; this document does not start one.

R-FI 3: `injectedCause(o, exec)` is true only for a FINDING whose `cause` matches the injected fault of that fixture case. A FINDING on a replay execution is never treated as injected (replay resume is the admissible boot-id-change path). A foreign FINDING counts in `k_ref` with H 0.

| Case | Terminal | Events | Exit | Injected cause (R-FI 3) |
|---|---|---|---|---|
| J2-a-helper | hold | finding, hold | 0 | helper exit / same-boot |
| J2-a-parent | hold | finding, hold, sup-exit | 0 | J2-a injected / staging exception |
| J2-b-helper | hold | finding, hold | 0 | helper heap abort (SIGABRT / 134) |
| J2-b-parent | hold | finding, hold | 0 | heap-gate |
| J2-c | hold | finding, hold | 0 | rss-gate |
| J2-d | hold | finding, hold | SIGSEGV | parent SIGSEGV / same-boot |
| J2-e | hold | finding, hold | 0 | V8 heap abort / same-boot |
| T-CAUSE-SIGABRT | hold | finding, hold | 0 | SIGABRT |
| T-CAUSE-SIGSEGV | hold | finding, hold | 0 | SIGSEGV |
| T-CAUSE-SIGBUS | hold | finding, hold | 0 | SIGBUS |
| T-CAUSE-nonzero-exit | hold | finding, hold | 0 | nonzero exit |
| T-CAUSE-bare-SIGKILL | hold | finding, hold | 0 | bare SIGKILL |
| T-CAUSE-watchdog-timeout | hold | finding, hold | 0 | watchdog-timeout |
| T-CAUSE-ENOSPC | hold | finding, hold | 0 | ENOSPC |
| T-CAUSE-fsync-error | hold | finding, hold | 0 | fsync EIO |
| T-CAUSE-operator-kill-without-line | hold | finding, hold | 0 | SIGTERM without operator-stop line |
| T-CAP | hold | finding, hold | 0 | discard-cap-exceeded |
| T-ENOSPC-local | hold | finding, hold | 0 | ENOSPC on local WAL |
| T-ENOSPC-mirror | hold | finding, hold | 0 | ENOSPC on mirror WAL |
| T-RSS | complete | session-end | 0 | none (no injected fault) |

Replay executions (24 = 3 classes × 8 kill offsets) are not fixture rows. After kill at the planned offset and an admissible resume, the composed parts must be byte-identical to the same-environment uninterrupted reference.

`during fdatasync` has no deterministic JS hook; that window is covered by the random-point `kill -9` pass plus the `fsync-error` fixture.
