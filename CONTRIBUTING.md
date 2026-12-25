# Contributing to KeyShred for DuckDB

Thank you for helping. This extension gives SQL access to personal data
protected by KeyShred, so we review changes carefully.

**Security issues:** do not open a public issue or pull request. See
[SECURITY.md](SECURITY.md).

## Before you start

- For anything larger than a small fix, open an issue first and describe
  the problem and your approach.
- The extension is a thin C++ layer over the KeyShred Rust library. All
  cryptography, key-store and KMS access, audit and format parsing live in
  the [main repository](https://github.com/keyshred-io/keyshred) and are
  reached through its C interface (`keyshred.h`). If a change needs logic
  that another KeyShred implementation would also need, it belongs there.

## Set up

You need CMake 3.26+, a C++17 compiler, Ninja (optional) and Rust 1.95+
([rustup](https://rustup.rs)). Clone with submodules:

```sh
git clone --recurse-submodules https://github.com/keyshred-io/keyshred-duckdb
```

To work on the extension and the Rust library together, point the build at
your checkout of the main repository:

```sh
KEYSHRED_SOURCE_DIR=$HOME/src/keyshred GEN=ninja make
```

## Checks to run

CI runs all of these. Run them before you push:

```sh
GEN=ninja make && make test          # release build and SQL tests
GEN=ninja make debug && make test_debug   # with AddressSanitizer
make format-check                    # clang-format 11 (pip install clang_format==11.0.1)
make tidy-check                      # clang-tidy
```

## What a pull request needs

- **Tests for every behaviour change**, as SQL logic tests in `test/sql/`.
  Bug fixes come with a test that fails without the fix. Test data is
  synthetic and written by a KeyShred implementation (see `test/README.md`);
  tests never use cloud resources.
- **Vectorised code:** one call into the library per chunk and column, never
  per row. Handle every vector type (`Vector::Values<T>()`) and NULLs.
- **No secrets in output:** never put plaintexts, keys or wrapped keys into
  exceptions, logs, `EXPLAIN` or profiling output.
- **Documentation in the same pull request:** README and
  [CHANGELOG.md](CHANGELOG.md) where users would notice the change.
- **British English** in user-facing text. Docs must never claim that
  KeyShred makes anyone "compliant".
- **The licence header** at the top of new source files:

  ```cpp
  // Copyright 2026 DataToGo Limited
  // SPDX-License-Identifier: Apache-2.0
  ```

- **Small, focused commits** with messages that say why, not only what.

## Licence of contributions

Licensed under Apache-2.0. Under section 5 of the licence, any contribution
you submit is licensed under the same terms, without additional conditions.
You confirm that you have the right to submit it.

## Conduct

Everyone taking part follows our [Code of Conduct](CODE_OF_CONDUCT.md).
