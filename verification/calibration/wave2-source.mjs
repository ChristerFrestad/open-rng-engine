// Stream injection for the wave-2 A6 calibration (CoS 22:32; W2-C1): the labkit reference stream turned into
// public-call outcomes, fed to THE wave-2 statistic. Nothing here computes a statistic. randomInt outcome =
// min + below(r); shuffle = lazy forward Fisher-Yates (wave-1 [CS-1]); weightedPick = index of below(T) against the
// cumulative weights (1, 3, 6 of T = 10). Streams 101..126 (entry index + 101), disjoint from wave-1's 1..26.
import * as S from '../statistic/wave2-statistic.mjs';
import { RefStream } from '../labkit/aes-ctr-ref.mjs';
import { lazyShuffle } from './wave1-source.mjs';

export const STATISTIC = S;
export const STREAM_BASE = 101;
export const ENTRIES = S.ENTRIES.map((e, i) => Object.freeze({ ...e, stream: i + STREAM_BASE }));
export function refSource(e, s) {
  if (e.src === 'lehmer') return () => lazyShuffle(s);
  if (e.src === 'wp') { const cum = []; let c = 0; for (const w of e.weights) { c += w; cum.push(c); } return () => { const u = s.below(e.T); return cum.findIndex((x) => u < x); }; }
  return () => e.min + s.below(e.r);
}
// M_cal fixed by the CoS 22:32 ruling (W2-C1): 4.2e6 pairs for serial d = 641 (E ~ 10.2 per cell; >= 2,054,405 needed),
// 500,000 observations for every other entry. No doubling rule.
export const M_CAL_641 = 4200000, M_CAL = 500000;
export const mCal = (e) => (e.kind === 'serial' && e.d === 641 ? M_CAL_641 : M_CAL);
export function replicate(e, rep, M, lumped) {
  const s = new RefStream(e.stream, rep);
  const { h, outcomes } = S.histogram(e, M, refSource(e, s), lumped.map.length);
  const { x2, p } = S.pearson(h, lumped, M);
  return { x2, p, outcomes, words: s.words };
}
