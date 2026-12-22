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

`KnownValuesRecognizer` folds Arabic spelling variants and can match single words of a listed name
(`parts=True`), but it does not transliterate between scripts or match nicknames or typos. The
`leak_guard` that replaces column values repeated in other fields is still exact: give the
recognizer your names if notes may spell them differently.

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
Its placeholder scan is comment- and dialect-aware (it skips line comments, `/* ... */` block
comments including nested ones, dollar-quoted strings, bracket-quoted identifiers on SQLite/T-SQL,
`::` casts, `@@` sysvars, and MySQL/MariaDB `@var` session variables rather than misreading them
as bind placeholders). Under `strict_tenant_binding=True` (or whenever `params` are supplied),
`check_sql` fails closed on mixed placeholder styles, dialect-unsupported parameter styles,
ambiguous bracket syntax when `dialect=None`, and any `CAST` or value-transforming expression
wrapping the tenant comparison (since database casts can change comparison affinity or truncate
values at execution time).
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
- **`HashChainedAuditSink`** detects tampering of any entry that remains in the log — each entry
  hashes the previous one, so editing or reordering an existing entry breaks the chain from that
  point forward, and `verify_chain` reports the break. **A valid remaining prefix of the chain
  cannot, by itself, prove that a valid trailing suffix was not deleted**: an adversary with write
  access to the log file can truncate the file after any entry, leaving a shorter chain that still
  verifies cleanly — the hash chain only links entries that are present, it says nothing about
  entries that used to exist and were removed. The same blind spot applies to a complete rewrite
  of the file starting from a fresh, internally-consistent chain. Detecting either silent suffix
  truncation or a full chain rewrite requires something `HashChainedAuditSink` does not itself
  provide: a **trusted external checkpoint/anchor** — e.g. periodically signing and storing the
  current head hash somewhere outside the log file (a separate system, a write-once store, a
  co-signed ledger) so a later verification can detect that the log's current head no longer
  matches the last known-good anchor — or writing to an **append-only external store** (WORM
  storage, an external log-shipping pipeline with its own retention guarantees) instead of, or in
  addition to, the local file. `dbcloak` does not ship either of these; `HashChainedAuditSink` is
  tamper-*evident* for entries it still has, not tamper-*proof*, and it is not a cryptographic or
  regulatory certification of audit-log integrity. It is thread-safe within a single process; it
  does not coordinate a file lock across multiple processes writing the same log — a second
  process writing concurrently can interleave or corrupt the chain, which `HashChainedAuditSink`
  does not detect or prevent.
- **`guard_tool_args`/`guard_tool_result`** trust the `ToolContext` fields (`tenant_id`,
  `actor_id`, `session_id`, `destination`, `purpose`) given to them by the calling application —
  they must come from trusted application code, never be derived from LLM output, since
  `guard_tool_args` has no way to independently verify them. `guard_tool_result(..., strict=True)`
  rejects unsupported/ambiguous result shapes outright rather than guessing. `max_rows` is still
  enforced on structured source-backed rows even when `recognizers=`/`scrub_patterns=` are also
  configured — the row cap and the free-text scrub compose rather than one silently disabling the
  other. `format="batch"` cannot be combined with `recognizers=`/`scrub_patterns=`: `guard_tool_result`
  and `cloak_tool` raise `PolicyError` for that combination rather than silently skipping the
  free-text scrub, because the batch envelope's shape is not one `guard_tool_result` scrubs text
  inside of. `ToolArgPolicy` blocks a known sensitive value by **exact match**, including short
  integers/floats and their exact string representation (e.g. a tenant ID of `7` or `7.0`), without
  coercing `bool` into that numeric comparison (`True`/`False` are never treated as equal to `1`/`0`
  for this check); `raw_substring_min_length` (default `4`) is a separate, configurable floor below
  which a value is only ever checked by exact match, never as a substring — this avoids `ToolArgPolicy`
  flagging every argument that happens to contain a short, low-entropy known value (e.g. a raw value
  of `"ab"`) as a match.
- **`RedactingFilter`** redacts sensitive dict keys (`password`, `api_key`, `ssn`, `raw_value`,
  …) recursively through a log record's `extra` attributes, and redacts `stack_info` the same
  way it redacts an exception message; it fails closed (substituting a placeholder) if filtering
  itself raises, rather than letting an unredacted record through. Removing a value from a
  session (`forget()`/`remove_session()`) stops the filter from redacting that value — or
  recognizing it at all — for *future* records; it cannot retroactively scrub a value out of log
  lines already written and shipped to an external sink. `RedactingFilter`/`sanitize_telemetry`
  also redact exact, known-sensitive non-bool numeric values (`int`/`float`) discovered on an
  attached session or passed explicitly via `numeric_values=`, in structured `extra`/telemetry
  payloads — but only an exact match on the literal value; it is not a general-purpose numeric PII
  detector and will not catch a sensitive number embedded in a larger string or transformed before
  logging. Unrelated numeric metrics, counts, and booleans are left untouched.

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
