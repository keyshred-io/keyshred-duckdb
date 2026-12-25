## What and why

<!-- What does this change, and why is it needed? Link the issue: "Closes #123". -->

## Checklist

- [ ] SQL tests cover the change (a bug fix has a test that fails without it)
- [ ] `make test`, `make test_debug` and `make format-check` pass locally
- [ ] README and `CHANGELOG.md` updated where users would notice
- [ ] New source files carry the Apache-2.0 header
- [ ] Test data is synthetic: no real personal data, and no card security codes, PINs or track data

### Only if this touches decryption, key access or the KeyShred library

- [ ] No cryptography, key handling or format parsing in C++ (it belongs in the main repository)
- [ ] One library call per chunk and column, never per row
- [ ] Nothing logs, prints or puts plaintexts, keys or wrapped keys into errors, `EXPLAIN` or profiling output
- [ ] A `third_party/keyshred` bump points at a tagged release or a reviewed commit
