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
enforce tenant isolation at the database/RLS layer too." `check_sql(params=..., tenant_id_type=
"str" | "int", strict_tenant_binding=True)` can check a bound-parameter tenant predicate against
its actual runtime value, and tracks tenant qualification across multi-table statements,
subqueries, and CTEs — but it still only validates SQL text and (optionally) its bound
parameters; it does not execute the query or see the database's own access-control layer.
`RetrievalGuard` similarly only filters and masks documents/items that have already been fetched
into process memory — it does not, and cannot, prevent the underlying retrieval call (a database
query, a vector-store lookup, a mailbox fetch) from running in the first place; that fetch-time
boundary belongs to the database/vector-store's own ACL or RLS layer. Likewise, `RedisVault`'s
`key_prefix` is a naming convention for sharing one Redis instance across tenants, not an
access-control boundary — the operator must configure Redis ACLs (scoped to the vault's key
pattern) and TLS in transit themselves; `dbcloak` cannot enforce either from inside the library.
None of this replaces IAM on the surrounding infrastructure or encryption at rest for the
underlying database or vault storage.

## Object representations, audit sinks, and tool guards trust their inputs

- **`TokenRecord.__repr__`/`__str__` redaction** keeps raw values out of ordinary logging, string
  formatting, and traceback output. It cannot stop a debugger or any privileged in-process code
  from reading the object's actual attributes directly — redacted `repr`/`str` is a
  printing-time safeguard, not memory isolation.
- **`HashChainedAuditSink`** detects tampering or truncation relative to its own recorded
  sequence, and (`on_existing="resume" | "error"`) refuses to silently reset the hash chain on
  restart. It cannot prevent a full-file rewrite by an adversary who already has write access to
  the underlying log file, unless the chain is anchored to an external, append-only store it
  does not itself provide. It is thread-safe within a single process; it does not coordinate a
  file lock across multiple processes writing the same log.
- **`guard_tool_args`/`guard_tool_result`** trust the `ToolContext` fields (`tenant_id`,
  `actor_id`, `session_id`, `destination`, `purpose`) given to them by the calling application —
  they must come from trusted application code, never be derived from LLM output, since
  `guard_tool_args` has no way to independently verify them. `guard_tool_result(..., strict=True)`
  rejects unsupported/ambiguous result shapes outright rather than guessing.
- **`RedactingFilter`** redacts sensitive dict keys (`password`, `api_key`, `ssn`, `raw_value`,
  …) recursively through a log record's `extra` attributes, and redacts `stack_info` the same
  way it redacts an exception message; it fails closed (substituting a placeholder) if filtering
  itself raises, rather than letting an unredacted record through. Removing a value from a
  session (`forget()`/`remove_session()`) stops the filter from redacting that value — or
  recognizing it at all — for *future* records; it cannot retroactively scrub a value out of log
  lines already written and shipped to an external sink.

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
