// Shared run shape of the wave-3 and wave-4 A6 calibration tools (CoS 05:52: "the same release-file shape as wave 2").
// The wave-2 tool (wave2-calibrate.mjs) is unchanged; this module repeats its rules for any wave, parameterised by the
// wave's entries, digest files and M_cal rule. VERIFICATION tooling: nothing here draws, computes a statistic or runs.
//   release file: FIRST line exactly one of RELEASE_VERDICTS; "commit: <7-40 hex>" = a prefix of the repo HEAD; one
//     "<name>: <sha256>" line per DIGEST_FILES entry, each equal to the file on disk; "mcal-file: <sha256>" iff
//     --mcal-file is given (equal to it); "cap-core-h: N", "reps: R", "entries: all|i,j,..." each exactly once and equal
//     to the effective argv (defaults included); process niceness 19. Anything else refuses before any work.
//   --mcal-file F    JSON object keyed by entry id -> M_cal (positive safe integer, validated per wave); others default.
//   --cap-core-h N   core-hour cap enforced by the meter (cpu-total.json in the run dir, kept across invocations);
//                    default 10, hard maximum 60.
//   resume: per entry a write-ahead log <run-dir>/entry-NN.wal (one fsynced line per finished chunk of reps, each line
//     carrying its own sha256) and, when every rep is in, the checkpoint <run-dir>/entry-NN.json (atomic, with digests),
//     reused as wave 2 reuses it. A torn last WAL line (crash during the append) is cut back; a complete line that does not
//     verify refuses (fail closed); a WAL of another digest set / M_cal / reps / chunk size is set aside as .stale-<n>.
import { createHash } from 'node:crypto';
import { closeSync, existsSync, fsyncSync, openSync, readFileSync, renameSync, statSync, truncateSync, writeSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

export const RELEASE_VERDICTS = Object.freeze(['VERDICT: PASS', 'VERDICT: PASS-WITH-FINDINGS (no Medium or higher)']);
export const CAP_CORE_H_DEFAULT = 10, CAP_CORE_H_MAX = 60;
export const BUDGET_CORE_S = CAP_CORE_H_DEFAULT * 3600;
export const CPU_FILE = 'cpu-total.json';
export const CHUNK = 25; // reps per worker task and per WAL line
export const sha256 = (b) => createHash('sha256').update(b).digest('hex');

export const oneArg = (argv, k) => { const at = argv.flatMap((a, i) => (a === k ? [i] : [])); if (at.length > 1) throw new Error(`${k} given more than once`); return at.length ? (argv[at[0] + 1] ?? null) : undefined; };
export function parseCap(argv) {
  const v = oneArg(argv, '--cap-core-h');
  if (v === undefined) return { cap_core_h: CAP_CORE_H_DEFAULT, budget_core_s: CAP_CORE_H_DEFAULT * 3600 };
  if (v === null || !/^\d+(\.\d+)?$/.test(v)) throw new Error(`--cap-core-h ${v}: not a number`);
  const n = Number(v);
  if (!(n > 0) || n > CAP_CORE_H_MAX) throw new Error(`--cap-core-h ${v}: must be > 0 and <= ${CAP_CORE_H_MAX}`);
  return { cap_core_h: n, budget_core_s: n * 3600 };
}
// --reps (default R0) and --entries (default all, in index order), strict, each at most once (wave-2 L-R5-6, obs-2).
export function parseRun(argv, nEntries, R0) {
  const r = oneArg(argv, '--reps'); const e = oneArg(argv, '--entries');
  if (r === null || (r !== undefined && !/^[1-9]\d{0,6}$/.test(r))) throw new Error(`--reps ${r}: must be a positive integer`);
  const R = r === undefined ? R0 : Number(r);
  let idx = Array.from({ length: nEntries }, (_, i) => i);
  if (e !== undefined) {
    if (e === null || !/^(0|[1-9]\d?)(,(0|[1-9]\d?))*$/.test(e)) throw new Error(`--entries ${e}: must be i,j,... (entry indices, canonical decimal: no leading zero)`);
    idx = e.split(',').map(Number);
    for (const i of idx) if (i >= nEntries) throw new Error(`--entries: ${i} is not an entry index (0..${nEntries - 1})`);
    if (new Set(idx).size !== idx.length) throw new Error('--entries: an index is named more than once');
  }
  return { R, idx, entries: e === undefined ? 'all' : idx.join(',') };
}
// O-R9-1 (CONTROL-RESULT-9 7ac58c41; CoS 08:51): JSON.parse keeps the last of duplicate keys, and a raw-text search
// misses an escaped spelling ("a\/b" is the key "a/b"). This walks the (already JSON.parse-valid) text, decodes every
// key exactly as JSON does and returns the first key named twice in one object, at any depth; null if none.
export function duplicateJsonKey(raw) {
  let i = 0; const ws = () => { while (i < raw.length && ' \t\n\r'.includes(raw[i])) i += 1; };
  const str = () => { const s0 = i; i += 1; while (raw[i] !== '"') i += raw[i] === '\\' ? 2 : 1; i += 1; return JSON.parse(raw.slice(s0, i)); };
  let found = null;
  const val = () => {
    ws(); const c = raw[i];
    if (c === '{') {
      i += 1; const seen = new Set(); ws();
      if (raw[i] === '}') { i += 1; return; }
      for (;;) { ws(); const k = str(); if (seen.has(k) && found === null) found = k; seen.add(k); ws(); i += 1; val(); ws(); if (raw[i] === ',') { i += 1; continue; } i += 1; return; }
    }
    if (c === '[') { i += 1; ws(); if (raw[i] === ']') { i += 1; return; } for (;;) { val(); ws(); if (raw[i] === ',') { i += 1; continue; } i += 1; return; } }
    if (c === '"') { str(); return; }
    while (i < raw.length && !',]} \t\n\r'.includes(raw[i])) i += 1;
  };
  val(); return found;
}
// --mcal-file: null when absent; else { path, sha256, values }. validate(e, v) throws for a value the wave refuses.
export function loadMcal(argv, entries, validate, { readBytes = (f) => readFileSync(f) } = {}) {
  const f = oneArg(argv, '--mcal-file');
  if (f === undefined) return null;
  if (!f) throw new Error('--mcal-file needs a path');
  let bytes; try { bytes = readBytes(f); } catch (e) { throw new Error(`--mcal-file ${f}: ${e.code || e.message}`); }
  const raw = Buffer.from(bytes).toString('utf8');
  let o; try { o = JSON.parse(raw); } catch { throw new Error(`--mcal-file ${f}: not JSON`); }
  const dup = duplicateJsonKey(raw); if (dup !== null) throw new Error(`--mcal-file: ${dup} named more than once`);
  if (!o || typeof o !== 'object' || Array.isArray(o)) throw new Error(`--mcal-file ${f}: must be a JSON object keyed by entry id`);
  const keys = Object.keys(o); if (!keys.length) throw new Error(`--mcal-file ${f}: empty`);
  const byId = new Map(entries.map((e) => [e.id, e]));
  for (const k of keys) {
    if (!byId.has(k)) throw new Error(`--mcal-file: unknown entry id ${k}`);
    if (!Number.isSafeInteger(o[k]) || o[k] < 1) throw new Error(`--mcal-file: ${k}: M_cal must be a positive integer`);
    validate(byId.get(k), o[k]);
  }
  return { path: f, sha256: sha256(bytes), values: Object.freeze({ ...o }) };
}
export const mCalFor = (e, mc, dflt) => (mc && Object.hasOwn(mc.values, e.id) ? mc.values[e.id] : dflt(e));
export function mCalRecord(mc, idx, entries, dflt, defaultText) {
  return { default: defaultText, mcal_file: mc ? { path: mc.path, sha256: mc.sha256 } : null,
    values: Object.fromEntries(idx.map((i) => { const e = entries[i]; return [e.id, { M_cal: mCalFor(e, mc, dflt), source: mc && Object.hasOwn(mc.values, e.id) ? 'mcal-file' : 'default' }]; })) };
}
// The core-second total across invocations (wave-2 L-R3-2): missing = 0; unreadable or malformed refuses.
export function cpuMeter(runDir, budget = BUDGET_CORE_S) {
  const f = join(runDir, CPU_FILE);
  let total = 0;
  if (existsSync(f)) {
    let o = null; try { o = JSON.parse(readFileSync(f, 'utf8')); } catch { o = null; }
    if (!o || typeof o.core_s !== 'number' || !Number.isFinite(o.core_s) || o.core_s < 0) throw new Error(`calibrate: ${f} is malformed (refusing)`);
    total = o.core_s;
  }
  const save = () => atomicWrite(f, JSON.stringify({ core_s: total, budget_core_s: budget, updated: new Date().toISOString() }) + '\n');
  return { get total() { return total; }, over: () => total >= budget, add(s) { if (!(s >= 0)) throw new Error('cpu delta'); total += s; save(); return total >= budget; } };
}
export function atomicWrite(f, text) {
  const t = `${f}.tmp`; const fd = openSync(t, 'w');
  try { writeSync(fd, text); fsyncSync(fd); } finally { closeSync(fd); }
  renameSync(t, f);
}
// HEAD of the repo, read from .git without a child process (dir or worktree "gitdir:" file; loose or packed ref).
export function repoHead(root = fileURLToPath(new URL('../..', import.meta.url))) {
  try {
    let g = join(root, '.git');
    if (!statSync(g).isDirectory()) { const m = /^gitdir: (.+)$/m.exec(readFileSync(g, 'utf8')); if (!m) return null; g = resolve(root, m[1].trim()); }
    const head = readFileSync(join(g, 'HEAD'), 'utf8').trim();
    if (/^[0-9a-f]{40}$/.test(head)) return head;
    const ref = /^ref: (.+)$/.exec(head); if (!ref) return null;
    const common = existsSync(join(g, 'commondir')) ? resolve(g, readFileSync(join(g, 'commondir'), 'utf8').trim()) : g;
    for (const base of [g, common]) { const f = join(base, ref[1]); if (existsSync(f)) return readFileSync(f, 'utf8').trim(); }
    const packed = join(common, 'packed-refs');
    if (existsSync(packed)) for (const l of readFileSync(packed, 'utf8').split('\n')) { const [s, name] = l.split(' '); if (name === ref[1]) return s; }
    return null;
  } catch { return null; }
}
export const fileDigests = (files, base) => Object.fromEntries(Object.entries(files).map(([k, f]) => [k, sha256(readFileSync(new URL(f, base)))]));
// spec: { digests(), loadMcal(argv, opts), parseRun(argv) }; o: injectable for tests (priority, exists, read, head, readBytes).
export function guard(argv, o, spec) {
  const { priority, exists = existsSync, read = (f) => readFileSync(f, 'utf8'), digests = spec.digests, head = repoHead, readBytes } = o;
  const i = argv.indexOf('--after-control'); const f = i > 0 ? argv[i + 1] : null;
  if (!f) return 'refused: --after-control <release file> is required (runs only after control)';
  if (!exists(f)) return `refused: ${f} is missing`;
  const lines = read(f).split('\n').map((l) => l.replace(/\r$/, ''));
  if (!RELEASE_VERDICTS.includes(lines[0])) return `refused: first line of ${f} is not exactly one of: ${RELEASE_VERDICTS.join(' | ')}`;
  const field = (k) => { const hits = lines.filter((l) => l.startsWith(`${k}: `)); return hits.length === 1 ? hits[0].slice(k.length + 2).trim() : null; };
  const c = field('commit'); const h = head();
  if (!c || !/^[0-9a-f]{7,40}$/.test(c)) return 'refused: release file must name exactly one commit (7-40 lowercase hex)';
  if (!h || !h.startsWith(c)) return `refused: release commit ${c} is not the repo HEAD ${h}`;
  const want = digests();
  for (const [k, v] of Object.entries(want)) { const got = field(k); if (got !== v) return `refused: ${k} digest ${got} != file ${v}`; }
  let mc; try { mc = spec.loadMcal(argv, readBytes ? { readBytes } : {}); parseCap(argv); } catch (e) { return `refused: ${e.message}`; }
  const rel = lines.filter((l) => l.startsWith('mcal-file: ')).length > 1 ? 'dup' : field('mcal-file');
  if (rel === 'dup') return 'refused: release file names mcal-file more than once';
  if (mc && rel !== mc.sha256) return `refused: mcal-file digest ${rel} != file ${mc.sha256}`;
  if (!mc && rel !== null) return 'refused: the release names an mcal-file but --mcal-file was not given';
  let cap, run; try { cap = parseCap(argv); run = spec.parseRun(argv); } catch (e) { return `refused: ${e.message}`; }
  const rc = field('cap-core-h'), rr = field('reps'), re = field('entries');
  if (rc === null || !/^\d+(\.\d+)?$/.test(rc) || Number(rc) !== cap.cap_core_h) return `refused: release cap-core-h ${rc} != effective --cap-core-h ${cap.cap_core_h} (one line required)`;
  if (rr === null || rr !== String(run.R)) return `refused: release reps ${rr} != effective --reps ${run.R} (one line required)`;
  if (re === null || re !== run.entries) return `refused: release entries ${re} != effective --entries ${run.entries} (one line required)`;
  if (priority !== 19) return `refused: niceness ${priority}, must be 19 (nice -n 19 ionice -c3)`;
  return null;
}

// ---------------- WAL (per entry) ----------------
const walLine = (o) => { const j = JSON.stringify(o); return `${j}\t${sha256(j)}\n`; };
// Reads <f>: { header, chunks: [{ r0, r1, out }], tornBytes }. Throws on a complete line that does not verify.
export function walRead(f) {
  if (!existsSync(f)) return null;
  const t = readFileSync(f, 'utf8'); const ls = t.split('\n'); const torn = ls.pop();
  const recs = ls.map((l, n) => {
    const i = l.lastIndexOf('\t'); const j = i < 0 ? '' : l.slice(0, i);
    if (i < 0 || l.slice(i + 1) !== sha256(j)) throw new Error(`${f}: line ${n + 1} does not verify (refusing; operator review)`);
    return JSON.parse(j);
  });
  if (!recs.length || recs[0].kind !== 'header') throw new Error(`${f}: no header line (refusing)`);
  const { R, CH } = recs[0];
  if (!Number.isSafeInteger(R) || R < 1 || !Number.isSafeInteger(CH) || CH < 1) throw new Error(`${f}: header R/CH not positive integers (refusing)`);
  const chunks = recs.slice(1); const seen = new Set();
  for (const c of chunks) {
    if (c.kind !== 'chunk' || !Number.isSafeInteger(c.r0) || !Number.isSafeInteger(c.r1) || !(c.r1 > c.r0) || !Array.isArray(c.out) || c.out.length !== c.r1 - c.r0) throw new Error(`${f}: malformed chunk (refusing)`);
    chunkShape(c, R, CH, f);
    for (const x of c.out) {
      // O-R10-2 (CONTROL-RESULT-10 97230484; CoS 10:15): every rep is a safe integer, refused at read time
      if (!x || typeof x !== 'object' || !Number.isSafeInteger(x.rep)) throw new Error(`${f}: rep ${JSON.stringify(x?.rep ?? x)} is not an integer (refusing)`);
      if (seen.has(x.rep) || x.rep < c.r0 || x.rep >= c.r1) throw new Error(`${f}: rep ${x.rep} duplicated or outside its chunk (refusing)`); seen.add(x.rep);
    }
  }
  return { header: recs[0], chunks, tornBytes: Buffer.byteLength(torn, 'utf8'), size: Buffer.byteLength(t, 'utf8') };
}
// L-R9-3 (CONTROL-RESULT-9 7ac58c41): a chunk must be one of the run shape's fixed chunks: 0 <= r0, r0 % CH == 0,
// r1 == min(R, r0 + CH) (so r1 <= R). The line sha is unkeyed (integrity only), so a verified line outside the shape
// (e.g. r0 = 75, r1 = 76 under R = 75) is refused, never counted.
export function chunkShape(c, R, CH, f = 'WAL') {
  if (!(c.r0 >= 0) || c.r0 % CH !== 0 || c.r1 > R || c.r1 !== Math.min(R, c.r0 + CH)) throw new Error(`${f}: chunk ${c.r0}..${c.r1} is not a chunk of R = ${R}, CH = ${CH} (refusing)`);
}
function appendSync(f, text) { const fd = openSync(f, 'a'); try { writeSync(fd, text); fsyncSync(fd); } finally { closeSync(fd); } }
// Opens the WAL for an entry with this header: a matching WAL is resumed (a torn tail cut back), another one is set
// aside as <f>.stale-<n>. Returns { done: Map rep -> result, append(chunk), stale: path|null, cut: bytes }.
export function walOpen(f, header) {
  let w = walRead(f); let stale = null; let cut = 0;
  if (w && JSON.stringify(w.header) !== JSON.stringify({ kind: 'header', ...header })) {
    let n = 1; while (existsSync(`${f}.stale-${n}`)) n += 1; stale = `${f}.stale-${n}`; renameSync(f, stale); w = null;
  }
  if (w && w.tornBytes) { cut = w.tornBytes; truncateSync(f, w.size - w.tornBytes); }
  if (!w) appendSync(f, walLine({ kind: 'header', ...header }));
  const done = new Map(); for (const c of w?.chunks ?? []) for (const x of c.out) done.set(x.rep, x);
  return { done, stale, cut, append: ({ r0, r1, out }) => { chunkShape({ r0, r1 }, header.R, header.CH, f);
    // O-R10-2: append checks out like walRead does: one entry per rep, each a safe integer in [r0, r1), no duplicate
    if (!Array.isArray(out) || out.length !== r1 - r0 || new Set(out.map((x) => x?.rep)).size !== out.length || out.some((x) => !x || !Number.isSafeInteger(x.rep) || x.rep < r0 || x.rep >= r1)) throw new Error(`${f}: chunk ${r0}..${r1} out is not exactly one integer rep per slot (refusing)`); appendSync(f, walLine({ kind: 'chunk', r0, r1, out })); for (const x of out) done.set(x.rep, x); } };
}
// The chunks still to run for reps 0..R-1 (fixed boundaries r0 = 0, CH, 2 CH, ...; a chunk is skipped when all its reps are in).
export function pendingChunks(R, done, CH = CHUNK) { const t = []; for (let r = 0; r < R; r += CH) { const r1 = Math.min(R, r + CH); let all = true; for (let k = r; k < r1; k++) if (!done.has(k)) { all = false; break; } if (!all) t.push({ r0: r, r1 }); } return t; }

// L-R9-3: the row is built only from exactly reps 0..R-1, each once.
export function assertReps(reps, R, what = 'entry') {
  if (reps.length !== R || reps.some((x, i) => x.rep !== i)) throw new Error(`${what}: reps are not exactly 0..${R - 1} (${reps.length} reps; refusing)`);
}
// L-R9-3: entry-NN.json carries the sha256 of its body ({ digests, row }); a checkpoint that does not verify refuses
// (operator review), it is never reused or silently recomputed over. Integrity only (unkeyed), like the WAL lines.
export function writeCheckpoint(cp, body) { const j = JSON.stringify(body); atomicWrite(cp, JSON.stringify({ ...body, sha256: sha256(j) }) + '\n'); }
export function readCheckpoint(cp) {
  let o; try { o = JSON.parse(readFileSync(cp, 'utf8')); } catch { throw new Error(`${cp}: checkpoint is not JSON (refusing; operator review)`); }
  const { sha256: s, ...body } = o ?? {};
  if (typeof s !== 'string' || Object.keys(body).join() !== 'digests,row' || sha256(JSON.stringify(body)) !== s) throw new Error(`${cp}: checkpoint sha256 does not verify (refusing; operator review)`);
  return body;
}

// ---------------- the run loop (shared; the wave supplies exec and the row) ----------------
// exec(task) -> Promise<{ out: [{ rep, p, outcomes, ... }], cpu_s }> runs reps r0..r1-1 of one entry (a worker pool in a
// real run, in-process in the tests). After every task the chunk is appended to the WAL (fsync) and its CPU to the
// meter; at the cap no new task starts (finished chunks stay in the WAL for the next invocation). A completed entry is
// checkpointed (entry-NN.json, atomic) and reused while digests and M_cal are equal.
export async function runEntries({ entries, idx, R, mFor, runDir, digests, exec, meter, log, rowOf, parallel = 1, CH = CHUNK }) {
  const rows = []; let over = meter.over(); const key = sha256(JSON.stringify(digests));
  for (const ei of idx) {
    if (over) { log(`budget reached: stopping before entry ${ei}`); break; }
    const e = entries[ei]; const M = mFor(e); const nn = String(ei).padStart(2, '0');
    const cp = join(runDir, `entry-${nn}.json`);
    if (existsSync(cp)) {
      const prev = readCheckpoint(cp);
      if (JSON.stringify(prev.digests) === JSON.stringify(digests) && prev.row.M_cal === M && prev.row.reps === R) { rows.push(prev.row); log(`entry ${ei} ${e.id}: reused ${prev.row.verdict}`); continue; }
      log(`entry ${ei} ${e.id}: stale checkpoint (digests, M_cal or reps differ), recomputing`);
    }
    const wal = walOpen(join(runDir, `entry-${nn}.wal`), { entry: e.id, stream: e.stream, M, R, CH, digests_sha256: key });
    if (wal.stale) log(`entry ${ei} ${e.id}: WAL of another run shape set aside as ${wal.stale}`);
    if (wal.cut) log(`entry ${ei} ${e.id}: torn WAL tail of ${wal.cut} bytes cut back`);
    const todo = pendingChunks(R, wal.done, CH); const te = Date.now();
    log(`entry ${ei} ${e.id}: ${wal.done.size}/${R} reps in the WAL, ${todo.length} chunk(s) to run`);
    let next = 0;
    const lane = async () => { while (!over && next < todo.length) { const t = todo[next++]; const r = await exec({ ei, ...t, M }); wal.append({ ...t, out: r.out }); if (meter.add(r.cpu_s)) over = true; } };
    await Promise.all(Array.from({ length: Math.max(1, parallel) }, lane));
    if (wal.done.size < R) { log(`entry ${ei} ${e.id}: INCOMPLETE (${wal.done.size}/${R} reps, budget) - kept in the WAL, not checkpointed`); break; }
    const reps = [...wal.done.values()].sort((a, b) => a.rep - b.rep);
    assertReps(reps, R, `entry ${ei} ${e.id}`);
    const row = rowOf(e, M, reps);
    writeCheckpoint(cp, { digests, row });
    rows.push(row);
    log(`entry ${ei} ${e.id}: done in ${Math.round((Date.now() - te) / 1000)} s (cpu total ${Math.round(meter.total)} s): ${row.verdict}`);
  }
  return { rows, over };
}
// The A6 row shared by waves 3 and 4 (wave-2 row fields): KS (Stephens), flags at 0.01, outcomes per rep.
export function a6Row(W1, e, M, reps, extra) {
  const ps = reps.map((x) => x.p); let minOut = Infinity, maxOut = 0, sum = 0;
  for (const x of reps) { minOut = Math.min(minOut, x.outcomes); maxOut = Math.max(maxOut, x.outcomes); sum += x.outcomes; }
  const v = W1.a6Verdict(ps, minOut);
  return { id: e.id, stream: e.stream, reps: reps.length, M_cal: M, ...extra, outcomes_min: minOut, outcomes_max: maxOut, outcomes_mean: sum / reps.length,
    ks_D: +v.ks.D.toFixed(5), ks_p_asymptotic_stephens: +v.ks.p.toPrecision(4), flags_0_01: v.flags, verdict: v.pass ? 'PASS' : 'FAIL',
    pvalue_sha256: sha256(JSON.stringify(ps)), pvalues: ps };
}
// --dry-run cost: core-h = R x outcomes per rep x c (core-s per outcome) x margin / 3600, per entry and in total.
export function costEstimate({ wave, rows, R, cap_core_h, workers, margin = 1.25, basis }) {
  const es = rows.map((r) => ({ ...r, est_core_h: +((R * r.outcomes_per_rep * r.c_core_s_per_outcome * margin) / 3600).toFixed(3) }));
  const total = +es.reduce((a, r) => a + r.est_core_h, 0).toFixed(3);
  return { wave, dry_run: true, nothing_run: true, reps: R, margin, basis, entries: es, total_core_h: total, cap_core_h, fits_cap: total < cap_core_h, workers, est_wall_h_at_workers: +(total / workers).toFixed(3) };
}
