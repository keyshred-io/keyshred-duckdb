# Security policy

This extension gives SQL access to data protected by KeyShred, so we treat
security reports as our highest priority.

## Reporting a vulnerability

**Please do not open a public issue, pull request or discussion.** Report
privately, in either of these ways:

- GitHub's [private vulnerability reporting](https://github.com/keyshred-io/keyshred-duckdb/security/advisories/new)
  on this repository (preferred), or
- email **security@keyshred.io**.

Please include a description of the issue and its impact, steps to reproduce
or a proof of concept, and the extension version (`SELECT keyshred_version()`),
DuckDB version, platform, key store and KMS.

Use synthetic data only. Never send real personal data, production keys or
key-store files.

If the problem is in the cryptography, key store, KMS or audit log rather
than in the extension, it belongs to the
[main repository](https://github.com/keyshred-io/keyshred/security/policy);
report it here anyway if unsure, and we will move it.

## What happens next

| Step | Target |
|---|---|
| We acknowledge your report | within 3 working days |
| We confirm whether it is a vulnerability and how severe it is | within 10 working days |
| We release a fix, for a confirmed vulnerability | within 90 days, sooner when severe |

We agree the disclosure date with you and publish a GitHub security advisory,
with a CVE where appropriate. We credit you unless you prefer not to be
named.

## Scope

In scope: everything in this repository. The following count as
vulnerabilities:

- plaintext returned to a session that cannot obtain the subject's key,
- a value decrypting under another table, column or subject without an
  authentication error,
- a decryption that is not written to the audit log, or is written without
  its purpose,
- plaintext, keys or wrapped keys in error messages, logs, `EXPLAIN` or
  profiling output,
- a crash, hang or memory-safety problem triggered by an untrusted Parquet
  file (its values or its metadata).

Out of scope, because they are documented limitations: the local
development store (an unencrypted master key, by design); plaintext held in
DuckDB's memory, spill files or query results once a session with key access
has decrypted it; and the limitations listed in the README and in the main
repository's threat model.

## Safe harbour

We will not take legal action against research done in good faith that
follows this policy: avoid privacy violations and service disruption, use
only your own accounts and synthetic data, and give us reasonable time to fix
the issue before you disclose it.

## Supported versions

Early development (0.x): only the latest release receives security fixes.

| Version | Supported |
|---|---|
| 0.1.x | yes |
| earlier | no |

The KeyShred encryption format and key hierarchy have **not yet been
independently reviewed**. Until that review is published, do not use
KeyShred to protect production data.
