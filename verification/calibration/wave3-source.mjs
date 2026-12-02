// Stream injection for the wave-3 A6 calibration (df-design-v3-wave3 §4; CoS 05:52): the labkit reference stream turned
// into public-call outcomes, fed to THE wave-3 statistic. Nothing here computes a statistic. randomInt outcome =
// min + below(r); shuffle = lazy forward Fisher-Yates (wave-1 [CS-1]; lehmerTop reads 10 cards, all 52 on a fallback).
// Streams 201..212 (entry index + 201), disjoint from wave 1 (1..26), wave 2 (101..126) and wave 4 (213..215).
import * as S from '../statistic/wave3-statistic.mjs';
import { RefStream } from '../labkit/aes-ctr-ref.mjs';
import { lazyShuffle } from './wave1-source.mjs';

export const STATISTIC = S;
export const STREAM_BASE = 201;
export const ENTRIES = Object.freeze(S.ENTRIES.map((e, i) => Object.freeze({ ...e, stream: i + STREAM_BASE })));
export function refSource(e, s) {
  if (e.src === 'lehmer') return () => lazyShuffle(s);
  return () => e.min + s.below(e.r);
}
// n_cal (§2): max(10^7, 100 k) outcomes per replicate; the layout is the entry's (never a function of n).
export const mCal = (e) => S.nCal(e);
// The density / layout precondition (§2, L-R5-1 lesson): the layout at n equals the layout at EVIDENCE_N and both are dense.
export function layoutCheck(e, n) {
  const a = S.assertDense(e, n), b = S.assertDense(e, S.EVIDENCE_N);
  if (JSON.stringify(a) !== JSON.stringify(b)) throw new Error(`${e.id}: layout at n = ${n} differs from the layout at ${S.EVIDENCE_N}`);
  return { at_n_cal: a, at_evidence_n: b, lambda_n_cal: n / a.k, lambda_evidence: S.EVIDENCE_N / b.k };
}
// One replication: reference stream (stream, rep) -> n outcomes -> del psi2 and p. The caller checks density (layoutCheck).
export function replicate(e, rep, n) {
  const s = new RefStream(e.stream, rep); const next = refSource(e, s); const a = new S.Overlaps(e);
  for (let i = 0; i < n; i++) a.push(next());
  const r = a.result();
  return { p: r.p, del: r.del, outcomes: n, words: s.words };
}
