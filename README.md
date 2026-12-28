# KeyShred for DuckDB

[![Build](https://github.com/keyshred-io/keyshred-duckdb/actions/workflows/MainDistributionPipeline.yml/badge.svg)](https://github.com/keyshred-io/keyshred-duckdb/actions/workflows/MainDistributionPipeline.yml)
[![Sanitizers](https://github.com/keyshred-io/keyshred-duckdb/actions/workflows/Sanitizers.yml/badge.svg)](https://github.com/keyshred-io/keyshred-duckdb/actions/workflows/Sanitizers.yml)
[![Licence: Apache-2.0](https://img.shields.io/badge/licence-Apache--2.0-blue.svg)](LICENSE)

Read crypto-shredded data in SQL. [KeyShred](https://github.com/keyshred-io/keyshred)
encrypts personal data with a separate key for every data subject and erases a
person by destroying their key. This DuckDB extension reads Parquet files
written by KeyShred: tools without keys see ciphertext, and a session that can
obtain keys sees plaintext, with every read recorded in KeyShred's audit log.

It is a thin layer over the KeyShred Rust library. Files encrypted by the
KeyShred Python package decrypt here: one implementation, one format.

> **Status: v0.1.0, early development.** The encryption format is a draft. Do
> not use it to protect production data yet.

```
$ duckdb                                # an AI agent: no keys
D SELECT * FROM 'customers.parquet';
┌─────────────┬────────────────────────────┬────────┐
│ customer_id │           email            │ amount │
│    int64    │            blob            │ double │
├─────────────┼────────────────────────────┼────────┤
│        4711 │ \x01\x01\x18Jh&4\xBA\xA5f… │   10.5 │
│        4712 │ \x01\x019\xBBo\xC5U?#\x84… │   20.0 │
└─────────────┴────────────────────────────┴────────┘

$ duckdb -init admin.sql                # an administrator who can obtain keys
D SET keyshred_purpose = 'support case 991';   -- recorded in the audit log
D SELECT * FROM 'customers.parquet';
┌─────────────┬─────────────────┬────────┐
│ customer_id │      email      │ amount │
│    int64    │     varchar     │ double │
├─────────────┼─────────────────┼────────┤
│        4711 │ ada@example.com │   10.5 │
│        4712 │ bob@example.com │   20.0 │
└─────────────┴─────────────────┴────────┘
```

where `admin.sql` loads the extension and points it at the key store:

```sql
LOAD keyshred;
SET GLOBAL keyshred_key_store = 's3://acme-keyshred-keys/prod';
SET GLOBAL keyshred_audit     = 's3://acme-keyshred-audit/prod';
SET GLOBAL keyshred_kms       = 'aws-kms://arn:aws:kms:eu-west-2:111122223333:key/...';
SET GLOBAL keyshred_actor     = 'admin@acme.example';
```

The agent and the administrator run the same query on the same file. What
differs is who can obtain keys: the key store, the KMS and cloud permissions
decide that, not SQL.

## Install

From the [DuckDB Community Extensions](https://duckdb.org/community_extensions/)
repository, in DuckDB v2.0.1:

```sql
INSTALL keyshred FROM community;
LOAD keyshred;
```

Available for Linux (amd64, arm64), macOS (Apple silicon) and Windows (amd64).
To build it yourself, see [Building](#building).

## What this release does

Version 0.1.0 **reads**. Encrypting, forgetting subjects and legal holds are
done with the KeyShred Python package and the `keyshred` command; they will
come to the extension in a later release.

- **Transparent reading.** With the extension loaded, `SELECT ... FROM
  'file.parquet'` (also globs) checks the file's KeyShred metadata. Encrypted
  columns are decrypted and returned with their original type (`VARCHAR` or
  `BLOB`); other columns and other Parquet files are read as usual.
- **`read_keyshred('path')`** does the same as a table function.
- **`read_parquet('path')`** still returns the stored ciphertext, for example
  to copy files or to call the functions below.
- **Erased subjects read as `NULL`.** Once a subject has been forgotten, their
  values decrypt to `NULL`, never to an error, so a query over many subjects
  keeps working.
- **A purpose is required.** Decrypting fails until the session sets
  `keyshred_purpose`. The purpose, actor, table, columns and the number of
  rows and subjects decrypted are written to the audit log.

Filters on clear columns are pushed into the Parquet scan, so

```sql
SELECT email FROM 'customers.parquet' WHERE customer_id = 4711;
```

uses only customer 4711's key.

## Functions

| Function | Returns | Notes |
|---|---|---|
| `read_keyshred(path)` | table | Reads Parquet files and decrypts their encrypted columns |
| `keyshred_decrypt(ciphertext, subject_id, 'table', 'column')` | `BLOB` | `NULL` when the subject has been forgotten |
| `keyshred_decrypt_varchar(...)` | `VARCHAR` | As above, for text columns |
| `keyshred_is_erased(ciphertext, subject_id, 'table', 'column')` | `BOOLEAN` | Tells an erased value from a real `NULL` |
| `keyshred_version()` | `VARCHAR` | Extension, library and format versions |

The `keyshred_decrypt*` functions are for files without KeyShred metadata, or
to check erasure:

```sql
SELECT customer_id,
       keyshred_is_erased(email, customer_id, 'customers', 'email') AS erased
FROM read_parquet('customers.parquet');
```

Rules:

- `table` and `column` are bound into every ciphertext and must be constant
  strings. A value copied to another table, column or subject fails to decrypt
  with an authentication error.
- `subject_id` may be `VARCHAR`, `BLOB` or an integer. Integers are used as
  their decimal digits, so `4711` and `'4711'` are the same subject (the same
  rule as the Python package).
- `NULL` values stay `NULL`. A non-`NULL` value with a `NULL` subject id is an
  error.

### How files are recognised

The KeyShred writers record, in the Parquet file:

- `keyshred.table` and `keyshred.subject` (file metadata): the table name
  bound into every value and the subject column;
- `keyshred.encryption` and `keyshred.original_type` (Arrow field metadata in
  the `ARROW:schema` entry): which columns are encrypted and their type
  before encryption.

All files matched by one glob must have the same encrypted columns, table and
subject column. If a tool rewrote a file and dropped this metadata, use
`read_parquet` with `keyshred_decrypt`. The metadata only says where to look:
every value is still authenticated against its table, column and subject.

## Configuration

| Setting | Default | Meaning |
|---|---|---|
| `keyshred_key_store` | empty | Key-store URL: `s3://bucket/prefix`, `file:///abs/path` |
| `keyshred_audit` | empty | Audit-log URL; must differ from the key store |
| `keyshred_kms` | empty | KMS URL: `aws-kms://<key arn>`, or `dev:///abs/path` (development only) |
| `keyshred_actor` | `duckdb` | Who is reading, recorded in every audit entry |
| `keyshred_local_dir` | `.keyshred` | Local development store, used when `keyshred_key_store` is empty |
| `keyshred_purpose` | empty | Why plaintext is needed; required to decrypt (per session) |

- The key store and audit log **must already exist**: the extension never
  creates them, so a mistyped location fails instead of every value reading as
  erased. Create them with `keyshred init` or the Python package.
- With no key store set, the extension uses a **local development store** in
  `keyshred_local_dir`: the folder the Python package's `Client.local(...)`
  creates, with an unencrypted development master key. It prints a warning.
  Never use it for real data.
- Relative `file://` and `dev://` paths are taken from the working directory.
- Cloud credentials and regions come from the standard AWS environment
  variables and configuration files. The key-store bucket must have versioning
  off; KeyShred checks this.
- One client is kept per database and shared by all threads. Changing a
  setting opens a new client on next use.
- The file metadata is read through a separate internal connection, so DuckDB
  settings needed to reach the files (for example S3 credentials) must be set
  with `SET GLOBAL` or as secrets, not as session-only settings.

## Try it

Write an encrypted file with the KeyShred Python package
([PyPI](https://pypi.org/project/keyshred/)), using a local development
store:

```sh
pip install keyshred
python - <<'PY'
import pyarrow as pa, keyshred
policy = keyshred.Policy.from_yaml("""
version: 1
tables:
  customers:
    subject: customer_id
    encrypt: [email]
""")
etl = keyshred.Client.local(".keyshred", actor="etl")   # development only
etl.write_table(pa.table({"customer_id": [4711, 4712],
                          "email": ["ada@example.com", "bob@example.com"],
                          "amount": [10.5, 20.0]}),
                "customers.parquet", policy, table_name="customers")
PY
```

Then, in DuckDB, from the same folder:

```sql
SELECT * FROM 'customers.parquet';            -- without the extension: ciphertext

INSTALL keyshred FROM community;              -- once
LOAD keyshred;                                -- uses ./.keyshred
SET keyshred_purpose = 'support case 991';
SELECT * FROM 'customers.parquet';            -- plaintext
```

The main repository's [customers example](https://github.com/keyshred-io/keyshred/tree/main/examples/customers)
goes further, to erasing a customer with `forget`.

## Building

Requirements: CMake 3.26+, a C++17 compiler, Ninja (optional) and Rust 1.95+
(`rustup`). The Rust library is built by
[Corrosion](https://github.com/corrosion-rs/corrosion), fetched by CMake.

```sh
git clone --recurse-submodules https://github.com/keyshred-io/keyshred-duckdb
cd keyshred-duckdb
GEN=ninja make            # release build
make test                 # SQL logic tests
./build/release/duckdb -unsigned   # then LOAD 'build/release/extension/keyshred/keyshred.duckdb_extension'
```

The KeyShred sources come from the `third_party/keyshred` submodule. To build
against another checkout, set `KEYSHRED_SOURCE_DIR`:

```sh
KEYSHRED_SOURCE_DIR=$HOME/src/keyshred GEN=ninja make
```

Cloud backends compiled in are chosen with the CMake cache variable
`KEYSHRED_FFI_FEATURES` (default `aws`; also `gcp`, `azure`; empty for local
only).

The test data in `test/data` (a Parquet file and a development key store
holding synthetic data only) is written by the KeyShred Python package with
`scripts/make_test_fixture.py`.

### Platforms

Built for Linux (amd64, arm64), macOS (Apple silicon) and Windows (amd64,
MSVC). Not built for:

- macOS on Intel: DuckDB's community builds leave it out unless an extension
  opts in;
- WebAssembly, until a Rust wasm build of the library is proven;
- Windows MinGW, whose CI runners have CMake older than the 3.26 required.

## Known limitations (v0.1.0)

- Read only: no encryption, forget or legal holds in SQL yet.
- One audit entry is written per chunk (2048 rows) and encrypted column.
- Transparent reading covers `'file.parquet'` table names and
  `read_keyshred`; `read_parquet` is never changed.
- Decrypted values are plaintext in DuckDB's own memory and in the Rust
  library's internal buffers; result buffers are overwritten when freed.
- No secrets-manager configuration yet.

## Licence

Apache-2.0, copyright DataToGo Limited. Security reports:
security@keyshred.io.
