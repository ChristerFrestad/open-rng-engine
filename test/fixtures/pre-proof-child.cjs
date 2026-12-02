// FLAKE-MA17-1 (L-R10-2; CoS 10:15): loaded with `node --require` it runs BEFORE the entropy-backstop's --import preload
// (NODE_OPTIONS), so the child is provably still unproven while it is here. PRE_PROOF_MODE: sleep (block 5 s: a parent
// limit kills it before it proves), kill (SIGKILL itself before it proves), exit (exit 0 before it proves); L-R11-1:
// term (write stdout, then SIGTERM itself before it proves), flood (write 1 MiB, then block: the parent's maxBuffer stops it);
// L-R12-1: flood3 (writeSync 2 MiB to fd 1 before it proves: past the DEFAULT 1 MiB maxBuffer, child-controlled ENOBUFS).
const m = process.env.PRE_PROOF_MODE;
if (m === 'sleep') Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, Number(process.env.PRE_PROOF_MS ?? 5000));
else if (m === 'kill') process.kill(process.pid, 'SIGKILL');
else if (m === 'exit') process.exit(0);
else if (m === 'term') { process.stdout.write('unproven work\n'); process.kill(process.pid, 'SIGTERM'); Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5000); }
else if (m === 'flood3') { require('node:fs').writeSync(1, 'x'.repeat(2 << 20)); Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5000); }
else if (m === 'flood') { process.stdout.write('x'.repeat(1 << 20)); Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5000); }
