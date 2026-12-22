# Security

## Reporting a vulnerability

Please do not open a public issue. Use **Security → Report a vulnerability** in
this repository, which reaches only the maintainers.

Helpful to include: the version, what an attacker needs (a copy of the vault,
write access to the backup, an old key), and steps or a test that shows it.

This is a small project. Expect a first answer within a week. We will tell you
whether we can confirm the problem and what we plan to do, and credit you in the
release notes if you like. There is no bug bounty.

## Supported versions

Fixes go into the latest release only.

## What counts

[docs/vault.md](docs/vault.md) says who a vault protects against, and
[what it does not protect](docs/vault.md#what-is-not-protected). Anything that
breaks the first list is a vulnerability. The second list is known, but a better
idea for something on it is welcome as an ordinary issue.

An AI-assisted security review was done before the first release. The code has
**not** been independently audited.
