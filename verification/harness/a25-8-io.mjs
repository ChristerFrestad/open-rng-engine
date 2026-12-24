// A25-8 durable file I/O (v2 §3 write order, r8 §4/§8, e1 E4). Every fsync goes through the `fsync(fd)` function the
// caller passes (the I3 seam; T-FSYNC-ERR injects EIO there). Any error is thrown as IoError and the caller makes it
// FINDING + HOLD with no retry and no ingest (M-A8-100/101). Nothing here reads a clock, env, argv or boot_id.
import { closeSync, existsSync, fstatSync, mkdirSync, openSync, readFileSync, readdirSync, renameSync, unlinkSync, writeSync } from 'node:fs';
import { dirname, isAbsolute } from 'node:path';

export class IoError extends Error { constructor(op, path, e) { super(`io ${op} ${path}: ${e && (e.code || e.message) || e}`); this.op = op; this.path = path; this.code = e && e.code; } }
const wrap = (op, path, f) => { try { return f(); } catch (e) { if (e instanceof IoError) throw e; throw new IoError(op, path, e); } };
function writeAll(fd, buf, path) { let o = 0; while (o < buf.length) o += wrap('write', path, () => writeSync(fd, buf, o, buf.length - o)); }

export function makeIo(fsync) {
  if (typeof fsync !== 'function') throw new TypeError('a25-8 io: fsync seam required');
  const absOnly = (p) => { if (typeof p !== 'string' || !isAbsolute(p)) throw new IoError('path', String(p), new Error('not absolute')); return p; };
  const syncDir = (dir) => wrap('dirsync', dir, () => { const fd = openSync(dir, 'r'); try { fsync(fd); } finally { closeSync(fd); } });
  return Object.freeze({
    mkdir0700(dir) { absOnly(dir); const fresh = !existsSync(dir); wrap('mkdir', dir, () => mkdirSync(dir, { recursive: true, mode: 0o700 })); if (fresh) syncDir(dirname(dir)); },
    // O_APPEND handle: the file is never rewritten or truncated in place (e1 E4). The dir is fsynced once on creation.
    openAppend(path) {
      absOnly(path);
      const fresh = !existsSync(path);
      const fd = wrap('open', path, () => openSync(path, 'a', 0o600));
      if (fresh) syncDir(dirname(path));
      return Object.freeze({ path, append: (buf) => writeAll(fd, buf, path), sync: () => wrap('fdatasync', path, () => fsync(fd)), size: () => wrap('fstat', path, () => fstatSync(fd).size), close: () => wrap('close', path, () => closeSync(fd)) });
    },
    // tmp, fsync, rename, fsync dir (v2 §3 step 2). Optional mid() runs after tmp fdatasync and before rename
    // (the r8 §10 mid-checkpoint-write kill window: tmp is durable, the target name is not yet replaced).
    writeAtomic(path, buf, opts = {}) {
      absOnly(path);
      const tmp = `${path}.tmp`;
      const fd = wrap('open', tmp, () => openSync(tmp, 'w', 0o600));
      try { writeAll(fd, buf, tmp); wrap('fdatasync', tmp, () => fsync(fd)); } finally { closeSync(fd); }
      if (typeof opts.mid === 'function') opts.mid();
      wrap('rename', path, () => renameSync(tmp, path));
      syncDir(dirname(path));
    },
    unlink(path) { absOnly(path); wrap('unlink', path, () => unlinkSync(path)); syncDir(dirname(path)); },
    read(path) { absOnly(path); return wrap('read', path, () => readFileSync(path)); },
    exists: (path) => existsSync(absOnly(path)),
    list(dir) { absOnly(dir); return existsSync(dir) ? wrap('readdir', dir, () => readdirSync(dir)) : []; },
    syncDir,
  });
}

// Two append handles (local and mirror) as the events/WAL io object: append local, append mirror, sync both.
export function pairIo(local, mirror) {
  return Object.freeze({ appendLocal: (b) => local.append(b), appendMirror: (b) => mirror.append(b), syncLocal: () => local.sync(), syncMirror: () => mirror.sync(), close: () => { local.close(); mirror.close(); } });
}
