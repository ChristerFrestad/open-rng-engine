# A25-8 INJ fixture oracle (frozen)

This table is the expected terminal state, required EVENTS kinds, and process exit of each of the 20 INJ fixture cases. The data form is `INJ_ORACLE` in `verification/harness/a25-8-inj.mjs`. A live INJ campaign is a separate operator action; this document does not start one.

R-FI 3: `injectedCause(o, exec)` is true only for a FINDING whose `cause` matches the injected fault of that fixture case. Helper-death cases share the supervisor cause `same-boot-death-without-operator-stop`; the manner is the FINDING `helper_signal` / `helper_exit_code`. A FINDING on a replay execution is never treated as injected (replay resume is the admissible boot-id-change path). A foreign FINDING counts in `k_ref` with H 0.

| Case | Terminal | Events | Exit | Injected cause (R-FI 3) |
|---|---|---|---|---|
| J2-a-helper | hold | finding, hold | 0 | `same-boot-death-without-operator-stop` with helper_exit_code 3 |
| J2-a-parent | hold | finding, hold | 0 | `integrity: exception J2-a injected value-triggered abort in staging` |
| J2-b-helper | hold | finding, hold | 0 | `same-boot-death-without-operator-stop` with helper_signal SIGABRT |
| J2-b-parent | hold | finding, hold | 0 | `integrity: memory gate: heap-gate-tripped` |
| J2-c | hold | finding, hold | 0 | `integrity: memory gate: rss-gate-tripped` |
| J2-d | hold | finding, hold | SIGSEGV | parent death: `same-boot-death-without-operator-stop` (no helper manner) |
| J2-e | hold | finding, hold | 0 | parent death: `same-boot-death-without-operator-stop` (no helper manner) |
| T-CAUSE-SIGABRT | hold | finding, hold | 0 | `same-boot-death-without-operator-stop` with helper_signal SIGABRT |
| T-CAUSE-SIGSEGV | hold | finding, hold | 0 | `same-boot-death-without-operator-stop` with helper_signal SIGSEGV |
| T-CAUSE-SIGBUS | hold | finding, hold | 0 | `same-boot-death-without-operator-stop` with helper_signal SIGBUS |
| T-CAUSE-nonzero-exit | hold | finding, hold | 0 | `same-boot-death-without-operator-stop` with helper_exit_code 3 |
| T-CAUSE-bare-SIGKILL | hold | finding, hold | 0 | `same-boot-death-without-operator-stop` with helper_signal SIGKILL |
| T-CAUSE-watchdog-timeout | hold | finding, hold | 0 | `watchdog-timeout` |
| T-CAUSE-ENOSPC | hold | finding, hold | 0 | `integrity: io fdatasync ENOSPC` |
| T-CAUSE-fsync-error | hold | finding, hold | 0 | `integrity: io fdatasync EIO` |
| T-CAUSE-operator-kill-without-line | hold | finding, hold | 0 | `same-boot-death-without-operator-stop` with helper_signal SIGTERM |
| T-CAP | hold | finding, hold | 0 | `discard-cap-exceeded` |
| T-ENOSPC-local | hold | finding, hold | 0 | `integrity: io fdatasync ENOSPC` on local WAL |
| T-ENOSPC-mirror | hold | finding, hold | 0 | `integrity: io fdatasync ENOSPC` on mirror WAL |
| T-RSS | complete | session-end | 0 | none (no injected fault) |

Replay executions of the frozen T-K INJ list (24 = 3 classes × 8 kill offsets) are not fixture rows. Rev 2 adds four further offsets (`mid-consumer#1`, `mid-checkpoint-write#1`, `between-ckpt-and-journal#1`, `between-wal-delete-and-unlink#1`) in `INJ_REV2_KILL_OFFSETS`.

After kill at `mid-consumer#1` or `between-wal-delete-and-unlink#1` and an admissible resume, the composed parts must be byte-identical to the same-environment uninterrupted reference, with `consumed_discards === 0` and `mac_chain === 'verified'`.

`mid-checkpoint-write#1` and `between-ckpt-and-journal#1` are **B-6 fail-closed HOLD** points, not byte-identical resume points. A kill in that commit window (fully journaled segment, no MACed commit record) HOLDs with FINDING `fully-journaled-segment-without-T`. B-6 is not relaxed. Those rows still require `consumed_discards === 0` and `mac_chain === 'verified'`.

`during fdatasync` has no deterministic JS hook; that window is covered by the random-point `kill -9` pass plus the `fsync-error` fixture. A landed random kill that hits the B-6 commit window is recorded as a B-6 fail-closed HOLD, not retried away.
