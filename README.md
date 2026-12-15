# open-rng-engine

Open-source TypeScript RNG and mapping library for Node.js, intended to be submitted as part of a licensee's system for independent lab evaluation. Not certified. Not a validated module.

open-rng-engine is a small, dependency-free Node.js library for unbiased random outcomes. It draws from the operating system's cryptographic random source through `node:crypto` and turns those bytes into bounded integers, shuffled arrays, random samples and integer-weighted picks, using rejection sampling so that every outcome in range is equally likely (or, for weighted picks, proportional to its weight).

## Install

The package is not yet published to npm. Once it is, install it with:

```sh
npm install open-rng-engine
```

Until then, build it from this repository:

```sh
git clone https://github.com/ChristerFrestad/open-rng-engine.git
cd open-rng-engine
npm ci
npm run build
npm pack
```

Then install the resulting `open-rng-engine-0.0.0.tgz` in your project with `npm install /path/to/open-rng-engine-0.0.0.tgz`.

## Requirements

- Node.js 18 or later, using ES modules (`import`). The compiled package was run on Node.js 18.20, 20.19, 22.21, 24.22.1 and 24.22.3.
- On Node.js 20.19 and later, CommonJS `require('open-rng-engine')` also works. On Node.js 18 it fails with `ERR_REQUIRE_ESM`.
- TypeScript users get type declarations from the package; no extra `@types` package is needed.

## Usage

```js
import { integer, shuffle, sample, weightedPick, RngRangeError } from 'open-rng-engine';

// A dice roll: an integer from 1 to 6.
const die = integer(1, 7);

// A shuffled copy; the input array is not modified.
const mixed = shuffle(['a', 'b', 'c', 'd']);

// 5 distinct indices from 0..99, in draw order.
const picked = sample(100, 5);

// An index chosen with chances 1/10, 3/10 and 6/10.
const idx = weightedPick([1, 3, 6]);

// Invalid input throws RngRangeError.
try {
  integer(10, 10);
} catch (err) {
  if (err instanceof RngRangeError) {
    console.error(err.code); // 'RANGE_INVALID'
  } else {
    throw err;
  }
}
```

This example was run against the built package. Its checks hold: `die` is in 1..6, `mixed` contains the same items and the input is unchanged, `picked` has 5 distinct indices, `idx` is in 0..2, and the failing call throws `RngRangeError` with code `RANGE_INVALID`.

## API

All functions are synchronous. Each import comes from the package root, `open-rng-engine`.

### `integer(min: number, maxExclusive: number): number`

Returns an integer uniformly drawn from `[min, maxExclusive)`. Throws `RngRangeError` unless `min` and `maxExclusive` are safe integers with `min < maxExclusive` and `maxExclusive - min <= 2^48`.

### `shuffle<T>(items: readonly T[]): T[]`

Returns a new array holding the items in a random order (Fisher-Yates; every swap index is drawn like `integer()`). The input array is not modified. Throws `RngRangeError` for a non-array or a length above `2^32 - 1`. A hole in a sparse input reads as `undefined`: an element moved by a swap comes out as an explicit `undefined`, and the element left at index 0 can stay a hole when no swap moved it.

### `sample(n: number, k: number): number[]`

Returns `k` distinct indices of `[0, n)` in draw order: the first `k` steps of the same Fisher-Yates loop as `shuffle()`. `sample(n, n)` equals the reverse of `shuffle([0..n))` on the same draws. Throws `RngRangeError` unless `n` and `k` are integers with `0 <= k <= n <= 2^32 - 1`. Memory grows with `k`, not `n`: the result holds `k` numbers and up to `k` moved positions are kept while drawing, so a large `k` (up to `2^32 - 1`) needs memory for that many entries.

### `weightedPick(weights: readonly number[]): number`

Returns one index of `weights`, chosen with chance `weights[i] / total`: one integer draw over `[0, total)` through the same rejection path as `integer()`, then a search over the integer running sums. A zero weight is never chosen. Throws `RngRangeError` unless `weights` is an array of 1 to `2^32 - 1` non-negative safe integers with at least one nonzero and a total of at most `2^53 - 1`. A hole in a sparse array reads as `undefined` and is refused the same way. Typed arrays (`Uint32Array` and the like) are refused too; pass `Array.from(t)`. Memory is O(n): one copy of the weights and one array of running sums.

### Errors

| Class | `code` | When |
|---|---|---|
| `RngRangeError` | `RANGE_INVALID` | An argument is outside the documented range or of the wrong type. |
| `RngHealthError` | `RNG_REJECTION_EXHAUSTED` | Rejection sampling gave up after 128 consecutive rejects, or the weighted search did not converge. |
| `RngEntropyError` | `ENTROPY_UNAVAILABLE` | The underlying random source failed or returned too few bytes. |

All three extend `Error` and are exported from the package root.

## Status

Pre-release (pre-alpha). Nothing has been released, and the package is not yet on npm.

- The four core functions and the three error classes are implemented, built to JavaScript with type declarations, and covered by the repository's tests.
- The statistical evidence work (showing the distribution of outcomes against reference tests) is ongoing and not complete.
- Not certified. Not a validated module.
- No regulator or test laboratory has evaluated this software. Any evaluation applies to an operator's or supplier's complete system, never to this library on its own.
- The API may still change before a first release.

## What this project is not

- Not certified. Not a validated module.
- No regulator or test laboratory has evaluated this software. Any evaluation applies to an operator's or supplier's complete system, never to this library on its own.
- It does not provide legal advice.

## Market stance

This project is not intended for, aimed at, or marketed to any market where the integrator lacks a licence.

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

## Security

See [SECURITY.md](SECURITY.md). Please do not report suspected vulnerabilities in public issues.

## Adapter name (provisional)

A cycling adapter package name `open-rng-engine-cycling` has been proposed. It is provisional until the G1 name freeze. It is not an official name.
