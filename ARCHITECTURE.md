# Architecture

Version 0.1.1 is a pre-release (0.1.0 was the first version published on npm). The statistical evidence work is still open.

open-rng-engine produces unbiased random outcomes (bounded integers, shuffles, samples and weighted picks) from the platform cryptographic random source. This document describes the data flow from that source to the returned result, so it can be followed without reading the source first.

## Data flow

```
Caller
  |  integer(min, maxExclusive) | shuffle(items) | sample(n, k) | weightedPick(weights)
  v
Public API            src/index.ts
  |  passes the call and the production fill function on, without checks of its own
  v
Mapping               src/mapping/index.ts
  |  checks the arguments (RngRangeError if invalid)
  |  runs the algorithm, asking for uniform integers in [0, span)
  v
Uniform draw          drawBelowWithFill (private, src/mapping/index.ts)
  |  asks the fill function for 4 or 7 fresh bytes per attempt
  v
Entropy source        src/entropy/index.ts  ->  node:crypto randomFillSync
  |
  v
Result (or RngRangeError / RngHealthError / RngEntropyError)
```

Every drawn byte buffer is overwritten with zeros before the call returns or throws.

## 1. Entropy source

`src/entropy/index.ts` exports one function, `fillBuffer(target)`. It fills the given `Uint8Array` with `randomFillSync` from `node:crypto`, which uses the operating system's cryptographic random generator, and returns that same array. The function is not exported from the package root.

The mapping functions take the fill function as a parameter (type `FillBuffer`). Production calls pass `fillBuffer`. Tests pass a deterministic fill instead, which makes every algorithm reproducible for a chosen byte sequence. The injectable fill is internal: it is not part of the public package entry.

## 2. Uniform draw: bit extraction and rejection sampling

All four public functions get their randomness through one private routine, which returns a uniform integer in `[0, span)` (simple discard, no modulo, no floating point):

1. If `span` is 1, return 0 and read no bytes.
2. Read width: 4 bytes per attempt when `span <= 2^32`, otherwise 7 bytes.
3. Let `m` be the bit length of `span - 1`. Take the low `m` bits of the bytes read, interpreted big-endian, as a candidate `c`. The unused high bits are discarded.
4. If `c < span`, accept it. Otherwise discard it and try again with fresh bytes.
5. After 128 consecutive rejected attempts, stop and throw `RngHealthError` (`RNG_REJECTION_EXHAUSTED`).

Because every `m`-bit value is equally likely and values `>= span` are discarded, every accepted value in `[0, span)` is equally likely. For a correct random source the chance of 128 rejects in a row is negligible; the limit exists so a broken source fails loudly instead of looping forever.

If the fill function throws, the routine throws `RngEntropyError` (`ENTROPY_UNAVAILABLE`). It also throws `RngEntropyError` if the fill returns something that is not a `Uint8Array` of the requested length.

### Buffer zeroization

Each attempt allocates its own target buffer. In a `finally` block, before the routine returns, retries or throws, that buffer is filled with zeros. If the fill function returned a different `Uint8Array`, that array is zeroed too. This covers integer, shuffle, sample and weightedPick, on success and on every error path.

## 3. Public functions

### `integer(min, maxExclusive)`

- Accepts safe integers with `min < maxExclusive` and a span `maxExclusive - min` from 1 to `2^48`; otherwise throws `RngRangeError`.
- Returns `min + draw(span)`.

### `shuffle(items)` (Fisher-Yates)

- Accepts an array of length 0 to `2^32 - 1`; otherwise throws `RngRangeError` before reading any bytes.
- Copies the input (`slice`), so the input is never modified.
- Loop from `i = n - 1` down to `1`: draw `j` uniformly from `[0, i + 1)` and swap positions `i` and `j`. Arrays of length 0 or 1 read no bytes.
- The swap is implemented with `splice`. It produces the same permutation as a direct element swap; for sparse inputs, a hole that is moved or rewritten becomes an explicit `undefined`.

### `sample(n, k)` (sparse Fisher-Yates, O(k) memory)

- Accepts safe integers with `0 <= k <= n <= 2^32 - 1`; otherwise throws `RngRangeError`.
- Defined as the first `k` steps of the same top-down Fisher-Yates loop over `[0, n)`: for `i = n - 1` down to `n - k`, draw `j` from `[0, i + 1)`, swap positions `i` and `j`, and output the value now at `i`.
- The virtual array is never built. A map stores only positions whose values were moved (at most k entries), so memory grows with `k`, not `n`.
- Returns `k` distinct indices in draw order. `sample(n, n)` equals the reverse of `shuffle([0..n))` for the same draws.

### `weightedPick(weights)` (integer weights and binary search)

- Accepts an array of 1 to `2^32 - 1` non-negative safe integers, with at least one nonzero weight and a total of at most `2^53 - 1`. Holes in sparse arrays and typed arrays are refused. Any violation throws `RngRangeError` before reading bytes.
- Copies the weights, computes the running sums, and draws one uniform integer `x` from `[0, total)` with the shared routine (7-byte reads when the total is above `2^32`, so the total may exceed the `2^48` span cap of `integer()`).
- Binary search finds the index whose weight interval contains `x`. A zero weight is never chosen. If there is exactly one nonzero weight, its index is returned without reading bytes.
- The search is capped at 33 steps; passing the cap throws `RngHealthError`. The cap cannot be reached by correct code.
- Memory is O(n): one copy of the weights and one array of running sums.

## 4. Errors

| Class | `code` | Meaning |
|---|---|---|
| `RngRangeError` | `RANGE_INVALID` | An argument is outside the documented range or of the wrong type. |
| `RngHealthError` | `RNG_REJECTION_EXHAUSTED` | 128 consecutive rejected draws, or the weightedPick search did not converge. |
| `RngEntropyError` | `ENTROPY_UNAVAILABLE` | The fill function failed or returned an invalid buffer. |

All three extend `Error` and are exported from the package root.

## 5. Module layout

| Path | Role | Shipped in the npm package |
|---|---|---|
| `src/index.ts` | Public API: `integer`, `shuffle`, `sample`, `weightedPick`, and the three error classes | yes |
| `src/mapping/index.ts` | Argument checks, uniform draw, the four algorithms, zeroization; `*WithFill` variants accept an injected fill | yes |
| `src/entropy/index.ts` | `fillBuffer` over `node:crypto` `randomFillSync` | yes |
| `src/entropy/blockPlan.ts` | Read-plan helper used by the verification code | yes (internal) |
| `src/errors.ts` | Error classes | yes |
| `src/verify/` | Replay checks for recorded evidence; verification only, not reachable from the public entry | no |
| `src/audited/`, `src/health/`, `src/capability/`, `packages/*` | Empty placeholders for planned modules | no |

Only the package root is a public entry point.

## 6. What this library is not

- It is not a complete gaming RNG system. A complete system also needs assurance about the entropy source, integration and configuration, an audit trail, error handling at system level, version control of the deployed system, and independent laboratory testing of the complete system.
- Not certified. Not a validated module.
- The library is not certified and cannot be.
- Any evaluation applies to an operator's or supplier's complete system, never to this library.
- GLI-19 and NIST SP 800-22 are reference documents only. NIST STS results are statistical evidence, not proof.
