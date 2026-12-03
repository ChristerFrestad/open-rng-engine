# A25-8 T-K launcher (CoS 2026-12-02 18:10 (L); 18:55 rulings: cores 2-7, evidence clone, watchdog alerts)

`verification/ops/a25-8-tk-launch.mjs`: a thin binding of `buildTkPlan` / `runTk` (a25-8-tk.mjs, unchanged) to the existing run CLI
(`a25-8-run.mjs` `startOrResume`, unchanged: supervisor seams, grant, key). No change to statistics, sampling, plan math, seam or gates.
Nothing starts T-K until an operator runs `start`; no test does.

## Runbook (CoS 18:55: T-K pinned to cores 2-7, W = 8 unchanged, TK_CPUS=2-7 is the default, watchdog --cpus 2-7)

T-K runs ONLY from a dedicated pinned evidence clone (D22-5, F-R15-1) made at the FINAL, control-passed HEAD. `start` and the worker refuse in
the dev repo (and in any tree that is not such a clone, is dirty, has moved HEAD, or has a symlinked node_modules), before ph0, any write, and any
key draw. Nothing else may touch the clone during the run. `<RUN>` = /home/box/company/rng-work/a25-8-runs/tk-<UTCstamp>,
`<MIRROR>` = /workspace/rng-backup/a25-8-tk-mirror/tk-<UTCstamp>, `<CLONE>` = /home/box/company/rng-work/a25-8-evidence/tk-<UTCstamp>-clone,
`<TMPD>` = a fresh dir under /home/box/company/rng-work/a25-8-tmp containing the marker file `.rng-dedicated-tmpdir`. Nothing under /tmp.

```
# 0. prepare the pinned clone (git clone --no-hardlinks, detached checkout of the commit, .git/evidence-clone.json, node_modules copied as a REAL directory)
cd /home/box/company/rng-work/a25-8-impl && node verification/ops/a25-8-tk-launch.mjs prepare-clone --origin /home/box/company/rng-work/a25-8-impl --commit <FINAL_HEAD_SHA> --dir <CLONE>

# 1. dry-run, from the clone (writes nothing; prints plan digest, canonical-JSON sha256, 255 executions, preflight)
cd <CLONE> && node verification/ops/a25-8-tk-launch.mjs dry-run --run-dir <RUN> --mirror-dir <MIRROR>

# 2. start = FRONT, WITHOUT the preload, from the clone, env var OPEN_RNG_FORCE_NOT_READY undefined:
#    checks env + clone + clean tree + `npm run check:ph0` READY, writes <RUN>/tk-plan.json (canonical JSON) and <RUN>/launch-record.json
#    BEFORE any key draw, then spawns the detached WORKER (cwd = <CLONE>, stdout/stderr -> <RUN>/launcher.log) and prints its pid.
cd <CLONE> && TMPDIR=<TMPD> nice -n 19 ionice -c3 node verification/ops/a25-8-tk-launch.mjs start --run-dir <RUN> --mirror-dir <MIRROR> --tmp-base /home/box/company/rng-work/a25-8-tmp
#    worker = taskset -c 2-7 nice -n 19 ionice -c3 chrt -i 0 node --import tools/ci/entropy-backstop.mjs verification/ops/a25-8-tk-launch.mjs run --run-dir <RUN> --mirror-dir <MIRROR>

# 3. the watchdog (hourly routine): keyless, needs NO preload (it only decides and spawns; the spawned worker command carries the preload)
cd <CLONE> && TMPDIR=<TMPD> taskset -c 2-7 nice -n 19 ionice -c3 node verification/ops/a25-8-tk-launch.mjs watchdog --run-dir <RUN> --cpus 2-7
#    spawns (cwd <CLONE>, stdout/stderr appended to <RUN>/launcher.log):
#    taskset -c 2-7 nice -n 19 ionice -c3 chrt -i 0 node --import tools/ci/entropy-backstop.mjs verification/ops/a25-8-tk-launch.mjs resume --run-dir <RUN>
#    --cpus must equal the launch record's cpus (2-7), else the watchdog refuses.
```

Watchdog output (F-R15-2): the JSON decision, then always one line `watchdog: why=<why> act=<bool>: <explanation>`. It prints `ALERT: <text>` and
exits 2 when (a) state is running, the lock pid is dead and nothing was launched (same-boot death, already-resumed-this-boot, cap, hold-death-before-reboot),
(b) the state is `hold` (a HOLD is for review, never auto-resumed), (c) a launch record exists without tk-state.json (the worker never started: read
`<RUN>/launcher.log`). Exit 3 + ALERT when it cannot decide (unreadable state, cpus mismatch). `supervisor-alive`, `tk-done` and `no-run` exit 0.

`a25-8-resume-watchdog.mjs` (the per-execution watchdog) is unchanged and also runs without the preload; it cannot drive T-K because it
watches one `<run>/run/EVENTS*`, so `watchdog` above is the T-K trigger (same `decide()`, same one-automatic-resume-per-boot marker
`watchdog-resumes.json`, same cap `REBOOT_CAP` = 5, same M-1 death-before-reboot margin).

## Layout and resume
- `<RUN>/tk-plan.json`: canonical JSON of the computed COUNT plan (255 executions at this HEAD), `launch-record.json` (HEAD, tree clean,
  `force_not_ready_env: "unset"`, ph0 line + output sha256, plan sha256 + plan digest, pid, boot id), `tk-state.json`, `TK-LOCK`,
  `sessions.jsonl` (one line per worker start), `tk-result.json` (when the COUNT loop ends), `launcher.log`.
- One execution = one run-dir `<RUN>/ex/<ordinal>` (mirror `<MIRROR>/ex/<ordinal>`) with its own plan file, key and run config. The worker replays
  `runTk` from the start; an execution with a `a25-8-run.json` is **resumed** (a finalized one is only read), one without is **started**.
  A key file without a run config is a HOLD (never a second draw). Any execution that does not end `complete` + finalized is a HOLD for review.
- Each `startOrResume` writes its own `a25-8-run.json` with `force_not_ready_env: "unset"` (927ed9b).

## Not covered / observations (for the CoS)
- INJ (fault-injection) executions and `kRefH` / `startGate` are not run by this launcher (they need the kill harness); only the COUNT loop of `runTk`.
- `runTk` extra fill rounds reuse the same execution plans (same run_id); the launcher runs them in distinct run-dirs by ordinal.
- Events are read keylessly from the EVENTS files after the supervisor finalized the execution (advisory parse; the MAC check was the supervisor's).
- Supervisor timeouts (frozen, not changed): tick 5 s, helper watch W = 300 s, gap G = 600 s, slack 30 s, M-1 margin 150 s. They assume a part is scheduled
  at least once per 300 s. W = 8 parts share 6 cores (2-7) at SCHED_IDLE / nice 19 (CoS 18:55): the parts are oversubscribed 8:6 against each other, and
  other box work is pinned to cores 0 and 1, outside the T-K cpuset, so it cannot starve a part. A stall > 300 s would be timed out as a void. Not changed.

## R18 (CoS 20:15 CET, ERRATA E-R18-1): pauses and heartbeat

- The worker writes `<RUN>/heartbeat.log` (1 s ticks; a `GAP gap_ms=…` line at once when the guest was frozen > 2.5 s, an `ok ticks=… max_gap_ms=…` line every 60 s; rotated to `heartbeat.log.1` past 1 MiB). Read it with `tail -n 20 <RUN>/heartbeat.log`; it is advisory and never read by the run.
- A supervisor tick gap > 30 s is a `pause` line in the execution's EVENTS (deadline extended, not a finding). A single pause > 3600 s or (once the run's wall time is >= 10 h, E-R18-2) pauses > 50 % of it stop new starts with HOLD-FOR-REVIEW (lift as for any HOLD-FOR-REVIEW, naming the pause seq).
- Pause summary (E-R18-2 (d)): every `ok` and the `stop` line of `heartbeat.log` ends with `pauses=<n> pause_total_s=<s> pause_frac=<f> pause_longest_s=<s>`; `<RUN>/pause-summary.json` holds the same cumulatively over worker sessions, and `watchdog` prints `pause-summary: ...` (after the `watchdog: why=...` line). The hourly routine reports that line.

## E-R18-3 (CoS 23:15 CET): running-time H, pause exclusion, band, stall, vm-fork

- H (part-hours) excludes every recorded pause interval; a sample overlapping a pause is excluded and a WAL-on/off pair with one is re-run. `launcher.log` gets one `exec idx=… excluded segments=… fsync=… replay=… pauses=… pair_rerun=…` line per execution.
- A single pause of 600-3600 s is auto-extended (`pause` line with `review_band: true`); only > 3600 s is HOLD-FOR-REVIEW.
- A tick gap the supervisor's own-thread witness heartbeat did not see is a `stall` line and is not discounted.
- `sessions.jsonl` records `vm_fork: {count, source}` at each worker session start; the watchdog status prints `vm-fork: count=<n> source=/dev/kmsg (named limit L-R16-1)`. A count that grows during the run means the host forked/snapshotted the VM; report it (off-box anchor: later).

## R21 (CoS rulings R17 00:45 and R17-C 01:05 CET, ERRATA E-R18-4)
- tk-state `hold-for-review`: a grid pair had a pause-caused fsync shortfall twice (R17-C). The watchdog prints `ALERT: T-K state is hold-for-review: ...`, exits 2 and never resumes it. A human decides (CoS).
- heartbeat.log `ALERT witness-dead age_ms=N` (and the watchdog's `pause-summary: ... witness=DEAD` + `ALERT: the VM-pause witness thread is dead`, exit 2): from then on every pause is classified a stall (not discounted). Stop and report; do not resume until reviewed.
- launcher.log exclusion lines now carry `pause_wall_ms` (pause running time subtracted from the execution wall) and `pause_dropped_fsync`; a `pair_rerun_cause=pause-fsync-shortfall` is the one allowed re-run.
- Pause lines in EVENTS carry `witness_intervals` (what is subtracted), `witness_gap_ms` and `wall_agrees`; `stall` lines say `witness: no-tick | no-matching-gap | no-witness`.
