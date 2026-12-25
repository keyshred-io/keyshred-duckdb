# Copyright 2026 DataToGo Limited
# SPDX-License-Identifier: Apache-2.0
"""Write the test fixture with the KeyShred Python package: a Parquet file of
synthetic customers encrypted with Client.write_table, and the local
development key store that decrypts it, with customer 4714 forgotten.

    python scripts/make_test_fixture.py test/data

The store holds an unencrypted development master key for synthetic data
only. Lock files are removed; the tests copy the audit log to a temporary
folder before reading, so running them never changes these files.
"""

import pathlib
import shutil
import sys

import pyarrow as pa
import keyshred

POLICY = """
version: 1
tables:
  customers:
    subject: customer_id
    encrypt: [email, photo]
"""


def main() -> None:
    out = pathlib.Path(sys.argv[1])
    store = out / "keyshred"
    shutil.rmtree(store, ignore_errors=True)
    etl = keyshred.Client.local(str(store), actor="fixture")
    table = pa.table(
        {
            "customer_id": pa.array([4711, 4712, 4713, 4714], pa.int64()),
            "email": ["ada@example.com", "zoë@example.com", None, "erased@example.com"],
            "photo": pa.array([b"\xaa\x00\xff", None, b"", b"\x01"], pa.binary()),
            "amount": [10.5, 20.0, 7.25, 3.0],
        }
    )
    etl.write_table(
        table, str(out / "customers.parquet"), keyshred.Policy.from_yaml(POLICY), table_name="customers"
    )
    etl.forget(4714, reason="fixture: erased customer")
    del etl
    for lock in store.rglob("*.lock"):
        lock.unlink()


if __name__ == "__main__":
    main()
