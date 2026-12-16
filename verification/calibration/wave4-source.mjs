// Stream injection for the wave-4 A6 calibration (df-design-v3-wave4 §0, §4; CoS 05:52): the labkit reference stream
// mapped by the weightedPick reference mapping (as wave 2: index of below(T) against the cumulative weights 1, 3, 6 of
// T = 10), fed to THE wave-4 statistic. Nothing here computes a statistic. Streams 213..215 (entry index + 213).
import * as S from '../statistic/wave4-statistic.mjs';
import { RefStream } from '../labkit/aes-ctr-ref.mjs';

export const STATISTIC = S;
export const STREAM_BASE = 213;
export const ENTRIES = Object.freeze(S.ENTRIES.map((e, i) => Object.freeze({ ...e, stream: i + STREAM_BASE })));
export function refSource(s) { const cum = []; let c = 0; for (const w of S.WEIGHTS) { c += w; cum.push(c); } return () => { const u = s.below(S.T); return cum.findIndex((x) => u < x); }; }
// M_cal: the entry's own (the layout is FIXED at it, Q-W4-1); an mcal-file may only raise it (layoutAt refuses below).
export const mCal = (e) => e.M_cal;
// Mean public-call outcomes per observation, exact: coupon E[T] by inclusion-exclusion; duplicates u b; overlaps t.
export function meanOutcomes(e) {
  if (e.kind === 'tuple') return e.t;
  if (e.kind === 'dup') return e.u * e.b;
  const p = S.WEIGHTS.map((w) => w / S.T); let m = 0;
  for (let mask = 1; mask < 8; mask++) { let q = 0, n = 0; for (let i = 0; i < 3; i++) if (mask & (1 << i)) { q += p[i]; n += 1; } m += (n % 2 ? 1 : -1) / q; }
  return m;
}
// One replication: reference stream (stream, rep) -> M observations on the pinned layout -> Pearson p.
export function replicate(e, rep, M) {
  const s = new RefStream(e.stream, rep);
  const r = S.statistic(e, M, refSource(s));
  return { p: r.p, x2: r.x2, outcomes: r.outcomes, words: s.words };
}
