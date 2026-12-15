// R-56 pinned `blockPlan(n)` (PLAN L164; cto-g1-spec.md §5.1). Pure, SHARED, no imports, no state.
// MAX_DATA = 65,520 (= 65,536 - 16). While remaining > 0: data = min(remaining, MAX_DATA); fetch data + 16
// (the last 16 bytes are the fingerprint: never returned, logged or reused). Each width is in 17..65,536.
// Σ widths = n + 16·⌈n / 65520⌉ (checked against PLAN L164 before coding; see the internal C-11 record).
// n ≥ 1 (PLAN L605): n = 0, non-integers and unsafe integers are RANGE_INVALID (no plan, no evidence).

export const MAX_DATA = 65520;
export const FINGERPRINT_BYTES = 16;
export const MAX_WIDTH = MAX_DATA + FINGERPRINT_BYTES; // 65,536

// Incoming values are a closed union (no `unknown` / `any`; G-28). JS tests may pass a non-number.
export type IncomingN = number | string | boolean | null | undefined | object;

export function isValidBlockPlanN(n: IncomingN): boolean {
  return typeof n === 'number' && Number.isSafeInteger(n) && n >= 1;
}

function assertN(n: IncomingN): number {
  if (!isValidBlockPlanN(n) || typeof n !== 'number') throw new RangeError('RANGE_INVALID: blockPlan(n) requires a safe integer n >= 1');
  return n;
}

/** Number of blocks, ⌈n / 65520⌉, without materialising the plan. */
export function blockCount(n: IncomingN): number {
  const v = assertN(n);
  return Math.ceil(v / MAX_DATA);
}

/** Width of block i (0-based), without materialising the plan. */
export function blockWidthAt(n: IncomingN, i: number): number {
  const v = assertN(n);
  const count = Math.ceil(v / MAX_DATA);
  if (!Number.isSafeInteger(i) || i < 0 || i >= count) throw new RangeError('RANGE_INVALID: block index out of range');
  const data = i < count - 1 ? MAX_DATA : v - MAX_DATA * (count - 1);
  return data + FINGERPRINT_BYTES;
}

/** Σ blockPlan(n) = n + 16·⌈n / 65520⌉. */
export function blockPlanTotal(n: IncomingN): number {
  const v = assertN(n);
  return v + FINGERPRINT_BYTES * Math.ceil(v / MAX_DATA);
}

/** The ordered list of fetch widths, by the literal R-56 loop. */
export function blockPlan(n: IncomingN): number[] {
  const v = assertN(n);
  const widths: number[] = [];
  let remaining = v;
  while (remaining > 0) {
    const data = Math.min(remaining, MAX_DATA);
    widths.push(data + FINGERPRINT_BYTES);
    remaining -= data;
  }
  return widths;
}
