# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `dbcloak` (such as a token-leakage bypass, cross-tenant vault boundary issue, or ciphertext validation flaw), please **do not** open a public GitHub issue.

Email **pythondeveloper6@gmail.com** with:
- A minimal reproduction script.
- The affected `dbcloak` and Python versions.
- Expected vs. actual behavior.

We aim to acknowledge reports within 48 hours and provide a fix or mitigation plan promptly.

## Security Design Scope

Please review [docs/threat-model.md](docs/threat-model.md) for what `dbcloak` guarantees (and what is explicitly out of scope, such as SQL column aliasing or quasi-identifier re-identification).
