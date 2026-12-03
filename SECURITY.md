# Security policy

## Reporting a vulnerability

Please do not open a public issue for a security problem.

Use GitHub's private reporting: **Security → Report a vulnerability** on this repository. Include what you found, how to reproduce it and what an attacker gains. You will get an answer as soon as a maintainer has read it; there is no bug bounty.

Testing against the hosted instance is welcome as long as you only touch workspaces you created yourself, do not degrade the service for others, and do not access other people's data.

## Scope

The cryptographic design, the threat model and the known limitations are described in [docs/SECURITY.md](docs/SECURITY.md). Reports that a limitation listed there exists are not vulnerabilities, but ideas for removing one are welcome as regular issues.

## Supported versions

Only the current `main` branch, which is what the hosted instance runs (see [docs/VERIFY.md](docs/VERIFY.md)).
