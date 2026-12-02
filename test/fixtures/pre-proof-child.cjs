// FLAKE-MA17-1 (L-R10-2; CoS 10:15): loaded with `node --require` it runs BEFORE the entropy-backstop's --import preload
// (NODE_OPTIONS), so the child is provably still unproven while it is here. PRE_PROOF_MODE: sleep (block 5 s: a parent
// limit kills it before it proves), kill (SIGKILL itself before it proves), exit (exit 0 before it proves).
const m = process.env.PRE_PROOF_MODE;
if (m === 'sleep') Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, Number(process.env.PRE_PROOF_MS ?? 5000));
else if (m === 'kill') process.kill(process.pid, 'SIGKILL');
else if (m === 'exit') process.exit(0);
