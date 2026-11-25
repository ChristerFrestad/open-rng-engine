// A25-8 (design v2 §8, CTO R-6 option A): SHA-256 (FIPS 180-4) with an exportable midstate, so a part's d_j survives
// a process restart. Pure: no imports, no I/O, no entropy. d_j stays sha256(part bytes); this only lets the hash be
// carried across checkpoints. exportState() is a fixed 108-byte layout:
//   [0..32) H0..H7 (u32 BE) | [32..40) total length in bytes (u64 BE, < 2^53) | [40..44) tail length (u32 BE, 0..63) | [44..108) tail block
// importState() refuses any other byte count, a tail length over 63, a non-zero byte past the tail, or a length
// whose low 6 bits differ from the tail length.
export const STATE_BYTES = 108;
const K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);
const IV = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
const rotr = (x, n) => (x >>> n) | (x << (32 - n));

export class Sha256 {
  constructor() { this.H = new Uint32Array(IV); this.W = new Uint32Array(64); this.tail = new Uint8Array(64); this.t = 0; this.len = 0; }
  #block(b, o) {
    const W = this.W, H = this.H;
    for (let i = 0; i < 16; i++) W[i] = (b[o + 4 * i] << 24) | (b[o + 4 * i + 1] << 16) | (b[o + 4 * i + 2] << 8) | b[o + 4 * i + 3];
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(W[i - 15], 7) ^ rotr(W[i - 15], 18) ^ (W[i - 15] >>> 3);
      const s1 = rotr(W[i - 2], 17) ^ rotr(W[i - 2], 19) ^ (W[i - 2] >>> 10);
      W[i] = (W[i - 16] + s0 + W[i - 7] + s1) | 0;
    }
    let a = H[0], bb = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const t1 = (h + S1 + ((e & f) ^ (~e & g)) + K[i] + W[i]) | 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const t2 = (S0 + ((a & bb) ^ (a & c) ^ (bb & c))) | 0;
      h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = bb; bb = a; a = (t1 + t2) | 0;
    }
    H[0] += a; H[1] += bb; H[2] += c; H[3] += d; H[4] += e; H[5] += f; H[6] += g; H[7] += h;
  }
  update(data) {
    if (!(data instanceof Uint8Array)) throw new TypeError('sha256: update needs a Uint8Array');
    if (this.len + data.length > Number.MAX_SAFE_INTEGER) throw new RangeError('sha256: length over 2^53');
    let i = 0;
    this.len += data.length;
    if (this.t) {
      const n = Math.min(64 - this.t, data.length);
      this.tail.set(data.subarray(0, n), this.t); this.t += n; i = n;
      if (this.t < 64) return this;
      this.#block(this.tail, 0); this.t = 0;
    }
    for (; i + 64 <= data.length; i += 64) this.#block(data, i);
    if (i < data.length) { this.tail.set(data.subarray(i), 0); this.t = data.length - i; }
    return this;
  }
  // Finishes a COPY, so the running state can still be exported or continued.
  digest() {
    const c = Sha256.fromState(this.exportState());
    const bits = c.len * 8;
    const pad = new Uint8Array((c.t < 56 ? 56 : 120) - c.t + 8);
    pad[0] = 0x80;
    const hi = Math.floor(bits / 2 ** 32), lo = bits >>> 0;
    const p = pad.length - 8;
    pad[p] = hi >>> 24; pad[p + 1] = hi >>> 16; pad[p + 2] = hi >>> 8; pad[p + 3] = hi;
    pad[p + 4] = lo >>> 24; pad[p + 5] = lo >>> 16; pad[p + 6] = lo >>> 8; pad[p + 7] = lo;
    const len = c.len; c.update(pad); c.len = len;
    if (c.t !== 0) throw new Error('sha256: padding did not end on a block');
    const out = new Uint8Array(32);
    for (let i = 0; i < 8; i++) { out[4 * i] = c.H[i] >>> 24; out[4 * i + 1] = c.H[i] >>> 16; out[4 * i + 2] = c.H[i] >>> 8; out[4 * i + 3] = c.H[i]; }
    return out;
  }
  hex() { return Array.from(this.digest(), (b) => b.toString(16).padStart(2, '0')).join(''); }
  exportState() {
    const s = new Uint8Array(STATE_BYTES), v = new DataView(s.buffer);
    for (let i = 0; i < 8; i++) v.setUint32(4 * i, this.H[i]);
    v.setUint32(32, Math.floor(this.len / 2 ** 32)); v.setUint32(36, this.len >>> 0);
    v.setUint32(40, this.t);
    s.set(this.tail.subarray(0, this.t), 44);
    return s;
  }
  static fromState(s) {
    if (!(s instanceof Uint8Array) || s.length !== STATE_BYTES) throw new Error(`sha256: state must be ${STATE_BYTES} bytes`);
    const v = new DataView(s.buffer, s.byteOffset, s.byteLength);
    const len = v.getUint32(32) * 2 ** 32 + v.getUint32(36), t = v.getUint32(40);
    if (!Number.isSafeInteger(len) || t > 63 || (len % 64) !== t) throw new Error('sha256: state length or tail is inconsistent');
    for (let i = 44 + t; i < STATE_BYTES; i++) if (s[i] !== 0) throw new Error('sha256: state has bytes past the tail');
    const h = new Sha256();
    for (let i = 0; i < 8; i++) h.H[i] = v.getUint32(4 * i);
    h.len = len; h.t = t; h.tail.set(s.subarray(44, 44 + t), 0);
    return h;
  }
}
export const sha256hex = (b) => new Sha256().update(b).hex();
