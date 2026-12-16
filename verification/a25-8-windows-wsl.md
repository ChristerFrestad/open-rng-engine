# A25-8 T-K on a Windows machine through WSL2

Status: runbook for the uncounted T-K endurance run (counted:false) on a Windows desktop through WSL2. T-K is not
statistical evidence. Nothing in this file starts a counted run. Placeholders: `<WORK_DIR>` is the Windows folder that
holds the WSL distro; the target machine is an 8-core/16-thread desktop with 14 threads given to WSL2.

Why WSL2: the run's recovery and checks depend on Linux behaviour (`/proc/sys/kernel/random/boot_id`, `/proc/stat` btime,
directory fsync, cgroup v2 `memory.events`, `/dev/kmsg`, `taskset`/`ionice`/`chrt`). Native Windows has none of these.

## 1. Windows side (once)

1. `%UserProfile%\.wslconfig`:

   ```ini
   [wsl2]
   processors=14
   memory=12GB
   kernelCommandLine=cgroup_no_v1=all
   ```

   `cgroup_no_v1=all` gives a pure cgroup v2 hierarchy, so the run's own `memory.events` (oom_kill counter) exists.
   Without it the counter can be unreadable, and an unreadable counter is a HOLD by design (fail closed).
2. Install the distro into the work folder: `wsl --install -d Ubuntu-24.04 --location <WORK_DIR>\wsl --no-launch`.
3. Cap the virtual disk at 200 GB: `wsl --manage Ubuntu-24.04 --resize 200GB` (WSL 2.5 or newer). The host drive needs
   that much free space. The run's own guard stops cleanly at 180 GB (`TK_DISK_BUDGET_GB`, default 180).
4. No sleep or hibernate while the run is active (admin PowerShell):
   `powercfg /change standby-timeout-ac 0`, `powercfg /change hibernate-timeout-ac 0`. A host sleep freezes the VM; the
   pause witness then excludes or reviews that time, and a long gap can end in review.
5. After editing `.wslconfig`: `wsl --shutdown`, then start the distro again.

## 2. Inside WSL (as root)

1. `/etc/wsl.conf`: `[boot]` `systemd=true`. Restart WSL (`wsl --shutdown`).
2. Packages: `apt-get install -y git ca-certificates curl util-linux` (`taskset`, `ionice`, `chrt` come from util-linux).
3. Node 24.22.1 exactly (the entropy backstop pins it). Download `node-v24.22.1-linux-x64.tar.gz` and `SHASUMS256.txt`
   from `https://nodejs.org/dist/v24.22.1/`, check with `grep " node-v24.22.1-linux-x64.tar.gz$" SHASUMS256.txt | sha256sum -c -`,
   unpack to `/opt` and put `/opt/node-v24.22.1-linux-x64/bin` first on PATH for every command below. Do not upgrade
   or replace Node while a run exists: the run binding records the Node version and binary hash.
4. Source: clone the repository at the exact reviewed commit into `/srv/rng/src`, run `npm ci`, then make the pinned
   evidence clone: `node verification/ops/a25-8-tk-launch.mjs prepare-clone --origin /srv/rng/src --commit <40-hex> --dir /srv/rng/evclone`.
   Every later command runs in `/srv/rng/evclone`.
5. A dedicated TMPDIR outside `/tmp` with the marker: `mkdir -p /srv/rng/tmp && touch /srv/rng/tmp/.rng-dedicated-tmpdir`.

## 3. Platform checks before start (P1)

Run each; record the output with the run notes. A check that cannot pass is a named limit, not a silent default.

| Check | Command (inside WSL, root) | Pass |
|---|---|---|
| kernel log readable | `head -c 200 /dev/kmsg` (Ctrl-C) or `dd if=/dev/kmsg bs=4096 count=1 iflag=nonblock` | lines are printed |
| own cgroup v2 + oom_kill | `systemd-run --scope -p MemoryAccounting=yes -q sh -c 'p=$(sed -n "s/^0:://p" /proc/self/cgroup); grep oom_kill /sys/fs/cgroup$p/memory.events'` | one `oom_kill N` line |
| pinning and priority | `taskset -c 0-13 nice -n 19 ionice -c 3 chrt -i 0 true && echo ok` | `ok` |
| filesystem | `findmnt -no FSTYPE,SOURCE /srv/rng` | `ext4` on the virtual disk |
| fsync | `dd if=/dev/zero of=/srv/rng/fsync.test bs=4k count=500 oflag=dsync && rm /srv/rng/fsync.test` | completes; note the rate |
| boot id | `cat /proc/sys/kernel/random/boot_id` | a uuid (it changes on every WSL start) |

Named limits (they cannot be removed on this platform):

- fsync inside WSL2 reaches the virtual disk; whether the host flushes its own write cache on power loss depends on the
  Windows disk settings. A host power cut can lose the last fsynced batches; recovery then sees an unverifiable tail
  and holds (fail closed), it does not accept it.
- `ionice -c 3` is only advisory unless the virtual disk uses a scheduler that honours it.
- Local and mirror copies are on the same virtual disk. The mirror protects against file damage, not disk loss.
- WSL stops a distro with no running Windows-side client. Keep one alive (section 5).
- A Windows update reboot stops the run; the watchdog resumes it at the next logon (section 5).

## 4. Smoke and projection (minutes; not evidence, not counted, not T-K)

```sh
cd /srv/rng/evclone
export TMPDIR=/srv/rng/tmp
taskset -c 0-13 node --import ./tools/ci/entropy-backstop.mjs verification/ops/a25-8-tk-smoke.mjs --dir /srv/rng/smoke-1000 --scale 1000 >  /srv/rng/smoke.jsonl
taskset -c 0-13 node --import ./tools/ci/entropy-backstop.mjs verification/ops/a25-8-tk-smoke.mjs --dir /srv/rng/smoke-100  --scale 100  >> /srv/rng/smoke.jsonl
node verification/ops/a25-8-tk-project.mjs --smoke /srv/rng/smoke.jsonl
```

Two scales let the projection separate the fixed cost per execution from the work per outcome. The projection prints
wall hours for the 255 planned executions, the exposure H against the stop target (715.9 part-hours), and how many extra
fill rounds the stop rule would need. W = 8 parts is frozen, so more threads than about 8 plus overhead do not shorten T-K.

## 5. Start, status, stop, resume, watchdog

```sh
cd /srv/rng/evclone
export TMPDIR=/srv/rng/tmp TK_CPUS=0-13 TK_DISK_BUDGET_GB=180
systemd-run --scope -p MemoryAccounting=yes -q node verification/ops/a25-8-tk-launch.mjs start --run-dir /srv/rng/tk/run --mirror-dir /srv/rng/tk/mirror
node verification/ops/a25-8-tk-launch.mjs stop --run-dir /srv/rng/tk/run --at <ISO time with zone, e.g. 2026-01-01T08:00:00+01:00>
node verification/ops/a25-8-tk-launch.mjs status --run-dir /srv/rng/tk/run     # or: cat /srv/rng/tk/run/status.json
```

- `start` runs the readiness check, writes the plan and launch record, and starts the worker detached (pinned to
  `TK_CPUS`, nice 19, ionice idle, SCHED_IDLE). It is started inside a systemd scope so the run has its own cgroup.
- `status.json` is rewritten by the worker every 15 s: state, exposure H, throughput, executions done, disk use, free
  space, WAL retired, sessions and restarts, error lines, last checkpoint, last heartbeat and any stop request.
- `stop --at` schedules a clean stop. When it is due, no new execution starts; an execution in flight gets the
  supervisor's operator stop (reason host-maintenance) and resumes later from its checkpoint and WAL. `--drain` lets the
  execution in flight finish instead. The state becomes `stopped-operator`. Only the operator resumes it:
  `systemd-run --scope -p MemoryAccounting=yes -q node --import ./tools/ci/entropy-backstop.mjs verification/ops/a25-8-tk-launch.mjs resume --run-dir /srv/rng/tk/run`
- The disk guard stops cleanly (state `stopped-disk-guard`, exit 4) before an execution whose WAL would not fit the
  budget, and asks for an operator stop if something else fills the disk during an execution. Finalized executions
  have their WAL retired at once, so disk use stays near one execution plus checkpoints (about 15 GB at the end).
- Watchdog: a Windows Task Scheduler task "At log on" runs
  `wsl.exe -d Ubuntu-24.04 -u root -- systemd-run --scope -p MemoryAccounting=yes -q env TMPDIR=/srv/rng/tmp /opt/node-v24.22.1-linux-x64/bin/node /srv/rng/evclone/verification/ops/a25-8-tk-launch.mjs watchdog --run-dir /srv/rng/tk/run --cpus 0-13`.
  It resumes a run that was running when the machine went down, once per boot, and never resumes a HOLD, a disk-guard
  stop or an operator stop. A second task "At log on" keeps the distro alive: `wsl.exe -d Ubuntu-24.04 -u root -- sleep infinity`.

## 6. Do not

- Do not upgrade Node, the distro packages that the run uses, or the repository checkout while a run exists.
- Do not delete anything under `/srv/rng/tk`; WAL retirement is done by the worker and logged in `wal-retired.jsonl`.
- Do not run a second launcher on the same run-dir (the root lock refuses it).
