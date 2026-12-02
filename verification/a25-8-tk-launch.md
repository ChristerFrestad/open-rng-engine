# A25-8 T-K launcher (CoS 2026-12-02 18:10 (L), W ruling (c))

`verification/ops/a25-8-tk-launch.mjs`: a thin binding of `buildTkPlan` / `runTk` (a25-8-tk.mjs, unchanged) to the existing run CLI
(`a25-8-run.mjs` `startOrResume`, unchanged: supervisor seams, grant, key). No change to statistics, sampling, plan math, seam or gates.
Nothing starts T-K until an operator runs `start`; no test does.

## Commands (frozen sizing W = 8 parts, `taskset -c 0-7`, nice 19, ionice idle, SCHED_IDLE)

```
# 1. dry-run (writes nothing; prints plan digest, canonical-JSON sha256, 255 executions, preflight)
node verification/ops/a25-8-tk-launch.mjs dry-run --run-dir <RUN> --mirror-dir <MIRROR>

# 2. start = FRONT, WITHOUT the preload, from the clean repo at the launch HEAD, env var OPEN_RNG_FORCE_NOT_READY undefined:
#    checks env + clean tree + `npm run check:ph0` READY, writes <RUN>/tk-plan.json (canonical JSON) and <RUN>/launch-record.json
#    BEFORE any key draw, then spawns the detached WORKER (setsid-style) and prints its pid.
TMPDIR=<dedicated marked dir under rng-work/a25-8-tmp> node verification/ops/a25-8-tk-launch.mjs start --run-dir <RUN> --mirror-dir <MIRROR> --tmp-base /home/box/company/rng-work/a25-8-tmp
#    worker = taskset -c 0-7 nice -n 19 ionice -c3 chrt -i 0 node --import tools/ci/entropy-backstop.mjs a25-8-tk-launch.mjs run --run-dir <RUN> --mirror-dir <MIRROR>

# 3. the watchdog (hourly routine): keyless, needs NO preload (it only decides and spawns; the spawned worker command carries the preload)
cd <repo> && TMPDIR=<dedicated marked dir> taskset -c 0-7 nice -n 19 ionice -c3 node verification/ops/a25-8-tk-launch.mjs watchdog --run-dir <RUN> --cpus 0-7
#    spawns: taskset -c 0-7 nice -n 19 ionice -c3 chrt -i 0 node --import tools/ci/entropy-backstop.mjs a25-8-tk-launch.mjs resume --run-dir <RUN>
```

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
  at least once per 300 s. At SCHED_IDLE + nice 19, 8 parts on 8 cores shared with other box work pinned to cores 0 and 1: cores 2-7 are RNG's alone, so a
  part cannot be starved there; a part that migrates to 0 or 1 under sustained load may stall, and a stall > 300 s would be timed out as a void. Not changed.
