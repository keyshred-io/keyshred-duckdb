# Tests

SQL logic tests ([sqllogictest](https://duckdb.org/dev/sqllogictest/intro))
in `sql/`, run with:

```sh
make test          # release build
make test_debug    # debug build (with AddressSanitizer)
```

`data/` holds a Parquet file of synthetic customers encrypted by the KeyShred
Python package, and the local development key store that decrypts it (with
an unencrypted development master key: synthetic data only). Regenerate both
with:

```sh
python scripts/make_test_fixture.py test/data
```

The tests read keys from `data/keyshred/store` and copy the audit log into
the test's temporary folder first, so running them never changes `data/`.
They use no cloud resources.
