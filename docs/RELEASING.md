# Releasing

## 0. Repository protection (once)

The rulesets live in [`.github/rulesets/`](../.github/rulesets). Apply them
once (repository admin):

```sh
gh api -X POST repos/keyshred-io/keyshred-duckdb/rulesets --input .github/rulesets/main.json
gh api -X POST repos/keyshred-io/keyshred-duckdb/rulesets --input .github/rulesets/release-tags.json
```

**Protect main** requires a pull request, no force pushes or deletion,
resolved review threads, and the format, tidy and four platform builds of
the distribution pipeline passing (from GitHub Actions only). The sanitizer
workflow is not required: it runs only when code changes. To change a
ruleset, edit the file and update it by id:

```sh
gh api repos/keyshred-io/keyshred-duckdb/rulesets --jq '.[] | "\(.id) \(.name)"'
gh api -X PUT repos/keyshred-io/keyshred-duckdb/rulesets/<id> --input .github/rulesets/main.json
```

**Protect release tags** stops `v*` tags being created, moved or deleted
except by admins.

## 1. Pin the KeyShred library

The extension builds libkeyshred from the `third_party/keyshred` submodule.
Pin it to the core release tag:

```sh
cd third_party/keyshred && git fetch --tags && git checkout v0.1.0 && cd ../..
git add third_party/keyshred
```

## 2. Tag the extension

Update `KEYSHRED_DUCKDB_VERSION` (`src/include/keyshred_client.hpp`), the
expected `keyshred_version()` output in `test/sql/keyshred.test` and
`CHANGELOG.md`, let CI pass on `main`, then tag `vX.Y.Z` and push the tag.

## 3. DuckDB Community Extensions

Community extensions are built by the
[duckdb/community-extensions](https://github.com/duckdb/community-extensions)
CI for the latest stable DuckDB release, from a commit named in
`extensions/keyshred/description.yml`. First submission: fork that
repository, add the file below with `ref` set to the full commit hash of the
release tag, and open a pull request. Updates: a pull request changing `ref`
(and `version`).

```yaml
extension:
  name: keyshred
  description: Read crypto-shredded Parquet files: per-subject decryption of personal data encrypted by KeyShred, with erased subjects reading as NULL.
  version: 0.1.0
  language: C++ & Rust
  build: cmake
  license: Apache-2.0
  excluded_platforms: "wasm_mvp;wasm_eh;wasm_threads;windows_amd64_mingw;windows_amd64_rtools"
  requires_toolchains: "rust"
  maintainers:
    - Aleksey-Movchanyuk

repo:
  github: keyshred-io/keyshred-duckdb
  ref: <full commit hash of v0.1.0>

docs:
  hello_world: |
    -- Without the extension, or without keys, encrypted columns are ciphertext.
    -- With it, and access to the key store, they decrypt; every read states a purpose.
    LOAD keyshred;
    SET keyshred_purpose = 'support case 991';
    SELECT * FROM 'customers.parquet';
    -- Values of a forgotten customer read as NULL:
    SELECT customer_id, keyshred_is_erased(email, customer_id, 'customers', 'email')
    FROM read_parquet('customers.parquet');
  extended_description: |
    KeyShred encrypts personal data with a separate key for every data subject
    and erases a person by destroying their key: every copy of their protected
    fields, in Parquet files, snapshots and backups, becomes unreadable at once.
    This extension reads files written by KeyShred (for example by its Python
    package): `SELECT * FROM 'file.parquet'` and `read_keyshred()` decrypt the
    encrypted columns for sessions that can obtain keys, writing each read to
    KeyShred's audit log. Configure the key store, audit log and KMS with the
    `keyshred_*` settings. Version 0.1.0 reads only. Early development: the
    encryption format is a draft. See https://github.com/keyshred-io/keyshred-duckdb
    and https://github.com/keyshred-io/keyshred.
```

The CI checks out the repository with its submodules and needs network
access for CMake to fetch Corrosion and for Cargo to fetch crates. If the
first community build fails on either, fix it here and update `ref`.
