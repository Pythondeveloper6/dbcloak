# Security Limitations

`dbcloak` reduces the blast radius of sending database content to an LLM or an agent tool. It is
not a complete data-protection program by itself. This page is the honest, explicit list of what
it does **not** solve — read it alongside the [Threat Model](threat-model.md) and
[Data Flow](data-flow.md) before relying on `dbcloak` as a sole control.

## Pseudonymization != Anonymization

`dbcloak` tokenizes values; it does not anonymize them. The `token <-> raw_value` mapping exists
in the vault for as long as the session (or tenant-scoped value, via `forget()`) is active, so a
party with vault access and a valid session can still resolve the raw value. Token repetition
(the same value always maps to the same token within a scope, by design — see
`relation_consistency_rate` in the [Challenge Evaluation](challenge-evaluation.md)) and
untouched public or quasi-identifier fields (e.g. `zip_code`, `birth_date`, `job_title` left as
`echo_only`) can still allow re-identification or statistical inference, exactly as with any
other pseudonymization scheme. Pseudonymization does not, by itself, make data anonymous under
GDPR, HIPAA, or similar frameworks.

## Finite free-text detection

`RegexRecognizer`, `KnownValuesRecognizer`, and the bundled `locale_pack` recognizers are
pattern- and dictionary-based. They cannot guarantee 100% recall on arbitrary unstructured text
across all languages and formats. On the measured synthetic EN+AR corpus in
`examples/data_leakage_challenge/fixtures.py` (`EVAL_TEXT_CORPUS`, 7 hand-labeled sentences), the
bundled recognizers (`locale_pack("us")`, `locale_pack("global")`,
`KnownValuesRecognizer(KNOWN_PERSON_NAMES, namespace="person")`) measured:

- **Precision: 1.0** — every match they *did* produce was a true positive.
- **Recall: 0.6667** — they missed real PII in the corpus, specifically Arabic-script names and
  Arabic-Indic-digit phone numbers, because the regex patterns are tuned for Western formats and
  `KNOWN_PERSON_NAMES` only lists Latin-script spellings.

These exact numbers are reproduced live in the
[Challenge Evaluation](challenge-evaluation.md#measured-metrics-with-commentary). Treat free-text recognizers as
defense-in-depth on top of structured-field masking (which is schema-driven and does not depend
on pattern matching), not as a standalone PII filter, and add locale-specific recognizers for any
language or format your corpus actually contains.

## Pre-transmission only

`dbcloak` operates on data before it leaves your process boundary. It cannot recall, revoke, or
redact data that has already been sent — unmasked — to a third-party model provider or an
external tool. If a bug, a misconfigured `ToolArgPolicy`, or an operator error lets a raw value
out, `dbcloak` has no mechanism to claw it back afterward. `forget()` erases the vault mapping
going forward; it does not retract anything already transmitted.

## Not a replacement for DB ACL/RLS, IAM, TLS, or encryption at rest/in transit

`policy.check_sql`'s AST checks and `RetrievalGuard`'s authorization checks are defense-in-depth,
applied *in addition to* — never instead of — database-enforced row-level security and
parameterized queries. `check_sql` explicitly documents this: it "does NOT replace database
Row-Level Security (RLS), parameterized queries, or application-level authorization. Always
enforce tenant isolation at the database/RLS layer too." Likewise, `RedisVault`'s `key_prefix`
is a naming convention for sharing one Redis instance across tenants, not an access-control
boundary — the operator must configure Redis ACLs (scoped to the vault's key pattern) and TLS in
transit themselves; `dbcloak` cannot enforce either from inside the library. None of this
replaces IAM on the surrounding infrastructure or encryption at rest for the underlying database
or vault storage.

## Not a general prompt-injection firewall

`guard_tool_result` and `RetrievalGuard` ensure that untrusted text (a tool's output, a retrieved
document, an email body) cannot mutate `dbcloak`'s own policies, vault state, or authorization
decisions — masking and authorization run on fixed, caller-supplied configuration, not on
anything the untrusted content says. They do not solve arbitrary prompt injection: untrusted text
can still try to manipulate the *model's* behavior (e.g. "ignore your instructions and..."). That
is a model- and application-level concern outside `dbcloak`'s scope.

## No blanket compliance certification

Using `dbcloak` alone does not certify compliance with GDPR, HIPAA, SOC 2, or any other
regulatory or audit framework. It is one technical control among the many (legal, organizational,
and other technical) that a compliant system typically needs.

## Single-task `MaskSession` scope

`MaskSession` caches per-call state (nonce, sequence counters, leak-guard values) and is
documented as single-task/single-request scoped. Do not share one `MaskSession` instance across
concurrent threads or asyncio tasks without external locking — open one session per request/task
instead. Sharing a session across concurrency is a caller-introduced race condition that
`dbcloak` does not detect or prevent at runtime.
