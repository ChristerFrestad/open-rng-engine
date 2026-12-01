# A25-8 T-K known limitations (to be listed in the T-K report)

CoS dev, 2026-12-01 CET. Rulings: rng/DECISIONS.md 21:55, 22:26 (B-26), 23:35 (L-R3-3). Each item fails closed
(a HOLD that the operator reviews; never a silent resume, never an admitted bad outcome) unless stated otherwise.

| Id | Limitation | Direction | Source |
|---|---|---|---|
| TKL-1 (B-26) | Across a reboot the cgroup oom_kill counter restarts. The OOM window used is the one recorded in the dead session (last − first line); the gap from its last recorded line (hb 60 s + tick 5 s, about 65 s) to the reboot is not checked. | unchecked residual (ruled acceptable 22:26) | B-26, M-B |
| TKL-2 (L-R3-3) | The OOM counter reads the box's shared cgroup `/agent` (`0::/agent`). An OOM kill of any other process in that cgroup gives a non-zero window at the next same-boot resume, so a HOLD. A per-run cgroup leaf is NOT possible without root on this box: `/sys/fs/cgroup/agent` and its `cgroup.procs` are root-owned (0755/0644, uid 1000 here), PID 1 is tini (no systemd, no user manager for `systemd-run --user`). | false HOLD (fail closed); operator reviews | CONTROL-RESULT-3 L-R3-3; probe 2026-12-01 |
| TKL-3 (M-B) | The same-boot window is now − count at the dead session's start, so an OOM during the dead session that killed no part, or one already lifted by the operator within that session, HOLDs again at resume. | false HOLD (fail closed) | CONTROL-RESULT-3 Q1 |
| TKL-4 (B-20) | The reboot admission margin is 150 s (M-1). A real reboot gap above it HOLDs (death-before-reboot) until a measured gap re-pins it by ruling. | false HOLD (fail closed) | DECISIONS 21:55 B-20 |
| TKL-5 (M-C) | Narrowed by the intent ordering (CoS 00:22): a MACed key-destroy-intent line (key_commit, composition_sha256, key dev/ino) is fsynced local + mirror before the overwrite; key-destroyed carries intent_ref {seq, tag}. A crash with the key intact is redone and signed on resume. A crash during or after the overwrite leaves the close-out UNSIGNED: the keyless resume writes run/key-destroyed.unsigned.json (outside the MAC chain; observed zeroed or absent) and the verifier accepts the intent as the chain head + a matching marker + key absent. Neither form proves destruction (a key holder can keep a copy). | unsigned close-out after a crash in a ms window (detectable, named) | B-35 |
| TKL-6 (OBS-1/2) | Key overwrite is best effort on journaling/CoW filesystems and SSDs; HKDF/HMAC internals and V8 copies of derived keys are not reachable from JS. | residual key exposure on the box | B-27, B-28 |
