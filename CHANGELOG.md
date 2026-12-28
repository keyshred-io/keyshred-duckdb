# Changelog

Versions follow [semantic versioning](https://semver.org/): while the major
version is 0, any minor release may change the SQL interface.

## Unreleased

### Fixed

- `LICENSE` now holds the Apache License 2.0, the licence stated in the
  README, the source headers and the extension's description; it still held
  the MIT licence of the DuckDB extension template. The template's notice is
  kept in `NOTICE` for the build files that come from it.

### Documentation

- The README installs the extension from DuckDB Community Extensions
  (`INSTALL keyshred FROM community;`) and names the platforms it is built
  for (macOS on Apple silicon only).

## 0.1.0 (2026-12-26)

The first release for DuckDB Community Extensions: reading data encrypted by
KeyShred. Built on KeyShred 0.1.0 (libkeyshred, pinned to the `v0.1.0`
tag); reads files written by the `keyshred` Python package 0.1.0.

### Added

- Transparent decryption: with the extension loaded, `SELECT ... FROM
  'file.parquet'` (and globs) decrypts the encrypted columns of Parquet files
  written by KeyShred (for example by the Python package's `write_table`),
  restoring their original type. Other Parquet files are read as usual.
- `read_keyshred(path)`: the same as a table function.
- The file's KeyShred layout is read from its `ARROW:schema` entry by the
  library (`ks_arrow_schema_info`), not reimplemented in C++.
- Relative `file://` and `dev://` locations are taken from the working
  directory.
- Test data written by the Python package (`scripts/make_test_fixture.py`).

### Changed

- The client opens existing stores only (`ks_client_open_existing`): a
  missing or mistyped key store, audit log or development key is an error,
  never a new empty store in which every value reads as erased. The local
  development store in `keyshred_local_dir` uses the Python package's
  `Client.local` layout.

### Removed

- `keyshred_encrypt`, `keyshred_forget`, `keyshred_hold` and
  `keyshred_release`. Encrypt, forget and manage legal holds with the Python
  package or the `keyshred` command; the functions will return in a later
  release, on core 0.1.0's legal-hold API.

## 0.0.1

Initial development version: encrypt, decrypt, forget and legal holds.
