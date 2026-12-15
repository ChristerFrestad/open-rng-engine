# Changelog

All notable changes to this package are listed here.

## 0.1.1 (pre-release)

- Fixed shuffle so it no longer calls a `slice` method that the caller has put on the input array (F-002). The result is now always a permutation of the real input elements. Sparse-array handling is unchanged.
- Documentation: ARCHITECTURE.md now describes the full data flow from the entropy source to the result, and SECURITY.md names the supported version.
- Removed internal governance documents from the repository.

## 0.1.0 (pre-release)

- First published version: integer, shuffle, sample and weightedPick, built to JavaScript with type declarations.
