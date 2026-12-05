# T-K evidence run tk-20261203T041723Z: results so far (archived 2026-12-05)

- Harness head: a52c90009cbeb8ae6af8cb8cb36ce4fa2ba92641; plan_digest 62cac455...; prereg_sha256 697dfdaf...; sizing_sha256 19474f05...
- Started 2026-12-03 05:21 CET on CPUs 2-7; 5 sessions (restarts 03-12 16:36, 04-12 04:36, 07:06, 10:34 CET).
- Planned executions: 255 (130 grid, 125 fill).
- Completed with full composition (8 parts x 31,250,000 outcomes, part digests): 60 of 255 (ex 0000-0059).
  - randomInt/1: 10, weightedPick/1: 10, sample/1: 10, shuffle-52/1: 10, shuffle-54/1: 10, shuffle-104/1: 10.
- Execution 0060 was in progress when the run stopped.
- Stop cause: disk full (io ENOSPC) on 2026-12-04 ~22:52 CET, from WAL files (~44 GB). Followed by EPIPE in evidence-helper.
- Pauses: 100, total 12,888 s, longest 985 s, pause fraction 0.216 of 59,562 s elapsed. Witness alive.
- Statistical verdicts: none computed yet. The run produces outcome digests; the analysis step was never reached.
- Not archived: the raw WAL outcome files (~44 GB) and the identical mirror in /workspace/rng-backup. Deleted 2026-12-05 on Christer's yes (t2016u).
- Archived: every file under 2 MB except WAL (plans, compositions, checkpoints, journals, logs, heartbeat), in tk-20261203T041723Z-small-files.tar.gz.
908d1d7e0106958d293149154ae8e89620bc608c3774eb1eb3a9641948d8d438  tk-20261203T041723Z-small-files.tar.gz
