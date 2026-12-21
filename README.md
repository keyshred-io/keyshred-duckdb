# KeyShred for DuckDB

Crypto-shredding in SQL. This DuckDB extension encrypts personal data with a
separate key for every data subject, decrypts it for sessions that are allowed
to, and erases a person by destroying their key: every copy of their protected
fields, in Parquet files, snapshots and backups, becomes unreadable at once.

It is a thin layer over the [KeyShred](https://github.com/keyshred-io/keyshred)
Rust SDK. Values encrypted here decrypt with the KeyShred Python package and
the other way round: one implementation, one format.

> **Status: v0.0.1, early development.** The encryption format is a draft and
> the SQL interface will change. Do not use it to protect production data yet.

```sql
LOAD keyshred;

SET keyshred_purpose = 'support case 991';   -- recorded in the audit log

COPY (
  SELECT customer_id,
         keyshred_encrypt(email, customer_id, 'customers', 'email') AS email,
         amount, created_at
  FROM customers
) TO 'customers.parquet';

SELECT customer_id,
       keyshred_decrypt_varchar(email, customer_id, 'customers', 'email') AS email
FROM 'customers.parquet';

CALL keyshred_forget(4711, 'erasure request 2026-001');   -- returns an erasure certificate
-- From now on, customer 4711's email reads as NULL everywhere.
```

## Functions

| Function | Returns | Notes |
|---|---|---|
| `keyshred_encrypt(value, subject_id, 'table', 'column')` | `BLOB` | `value` is `VARCHAR` or `BLOB`. Gets or creates the subject's key |
| `keyshred_decrypt(ciphertext, subject_id, 'table', 'column')` | `BLOB` | `NULL` when the subject has been forgotten |
| `keyshred_decrypt_varchar(...)` | `VARCHAR` | As above, for text columns |
| `keyshred_is_erased(ciphertext, subject_id, 'table', 'column')` | `BOOLEAN` | Tells an erased value from a real `NULL` |
| `CALL keyshred_forget(subject_id, 'reason')` | `certificate` (JSON text) | Fails while a legal hold is active |
| `CALL keyshred_hold(subject_id, 'reason')` | `changed` | Places a legal hold: forget is refused until released |
| `CALL keyshred_release(subject_id, 'reason')` | `changed` | Releases a legal hold |
| `keyshred_version()` | `VARCHAR` | Extension, library and format versions |

Rules:

- `table` and `column` are bound into every ciphertext. They must be constant
  strings. A value copied to another table, column or subject fails to decrypt
  with an authentication error.
- `subject_id` may be `VARCHAR`, `BLOB` or an integer. Integers are used as
  their decimal digits, so `4711` and `'4711'` are the same subject (the same
  rule as the Python package).
- `NULL` values stay `NULL`. A non-`NULL` value with a `NULL` subject id is an
  error.
- A forgotten subject's values decrypt to `NULL`, never to an error, so a query
  over many subjects keeps working.
- Decrypting, forgetting and legal holds are written to KeyShred's audit log.
  Decryption needs a stated purpose (`SET keyshred_purpose = '...'`).
  Forget and holds need a reason.
- The certificate returned by `keyshred_forget` contains no personal data: the
  subject appears only as a pseudonymous hash.
- Column names that look like card security data (CVV2/CVC2, PIN, track data)
  are refused: PCI DSS 3.3.1 forbids storing them after authorisation, even
  encrypted.
- Encryption works on one chunk (up to 2048 rows) at a time, with one call
  into the Rust library per chunk and column.

## Configuration

| Setting | Default | Meaning |
|---|---|---|
| `keyshred_key_store` | empty | Key-store URL: `s3://bucket/prefix`, `file:///abs/path` |
| `keyshred_audit` | empty | Audit-log URL; must differ from the key store |
| `keyshred_kms` | empty | KMS URL: `aws-kms://<key arn>`, or `dev:///abs/path` (development only) |
| `keyshred_actor` | `duckdb` | Who is acting, recorded in every audit entry |
| `keyshred_local_dir` | `.keyshred` | Local development store, used when `keyshred_key_store` is empty |
| `keyshred_purpose` | empty | Why plaintext is needed; required to decrypt (per session) |

With no key store set, the extension uses a **local development store** in
`keyshred_local_dir` with an unencrypted development master key, and prints a
warning. Never use it for real data.

For production, set all three locations, for example:

```sql
SET GLOBAL keyshred_key_store = 's3://acme-keyshred-keys/prod';
SET GLOBAL keyshred_audit     = 's3://acme-keyshred-audit/prod';
SET GLOBAL keyshred_kms       = 'aws-kms://arn:aws:kms:eu-west-2:111122223333:key/...';
SET GLOBAL keyshred_actor     = 'analyst@acme.example';
```

Cloud credentials and regions come from the standard AWS environment variables
and configuration files. The key-store bucket must have versioning off;
KeyShred checks this and refuses to run otherwise. See the
[main repository](https://github.com/keyshred-io/keyshred) for the key
hierarchy, threat model and erasure guarantees.

One client is kept per database and shared by all threads. Changing a setting
opens a new client on next use.

Access control is **cryptographic**: a session that cannot reach the key store
or use the KMS key fails at key access, whatever SQL it runs. DuckDB itself
has no roles that could grant or deny decryption.

Configuration through DuckDB's secrets manager (`CREATE SECRET ... TYPE
keyshred`) is planned.

## Building

Requirements: CMake 3.26+, a C++17 compiler, Ninja (optional) and Rust 1.95+
(`rustup`). The Rust library is built by [Corrosion](https://github.com/corrosion-rs/corrosion),
fetched by CMake.

```sh
git clone --recurse-submodules https://github.com/keyshred-io/keyshred-duckdb
cd keyshred-duckdb
GEN=ninja make            # release build
make test                 # SQL logic tests
./build/release/duckdb    # DuckDB shell with the extension loaded
```

The KeyShred sources come from the `third_party/keyshred` submodule. To build
against another checkout, set `KEYSHRED_SOURCE_DIR`:

```sh
KEYSHRED_SOURCE_DIR=$HOME/src/keyshred GEN=ninja make
```

Cloud backends compiled in are chosen with the CMake cache variable
`KEYSHRED_FFI_FEATURES` (default `aws`; also `gcp`, `azure`; empty for local
only).

Outputs: `./build/release/duckdb`, `./build/release/test/unittest` and
`./build/release/extension/keyshred/keyshred.duckdb_extension`.

### Platforms

Built for Linux (amd64, arm64), macOS and Windows (MSVC). Not built for
WebAssembly, until a Rust wasm build of the library is proven, nor for
Windows MinGW, whose CI runners have CMake older than the 3.26 required.

## Known limitations (v0.0.1)

- One audit entry is written per chunk (2048 rows) for each encrypting or
  decrypting call.
- A value copied to a subject that does not appear in the same chunk reads as
  erased (`NULL`) rather than failing authentication. It stays unreadable.
- The library overwrites its result buffers when they are freed, but not the
  plaintext copies in its internal Arrow buffers, nor the copies DuckDB holds
  in its own vectors.
- No secrets-manager configuration yet, and no cross-implementation test
  against Python-written data yet.

## Licence

Apache-2.0, copyright DataToGo Limited. Security reports:
security@keyshred.io.
