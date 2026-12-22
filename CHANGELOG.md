# Changelog

All notable changes to `dbcloak` are documented in this file.

## [0.5.0] - 2026-12-22

### Added
- **Name matching:** `KnownValuesRecognizer` matches Arabic spelling variants (hamza forms, ta marbuta, alef maksura, vowel marks, tatweel). `known_values(..., parts=True)` also matches each word of a listed name, with its own token.
- **Agent frameworks and MCP:** `cloak_tool` accepts a callable for `session` and `context`, so one registered tool serves many requests; it is now exported from `dbcloak`.
- **`dbcloak check`:** command (also `python -m dbcloak`) that fails CI when live tables have columns the policy does not classify.
- **Bracket-less token repair:** `repair_near_miss=True` restores a known token the model wrote without brackets.

### Changed
- A function wrapped by `cloak_tool` now advertises `Any` (or `str | None` for `json`/`markdown`) as its return type, so framework output schemas match the masked result.
- `scrub_text(recognizers=...)` and `mask_text(recognizers=...)` accept a single recognizer.
- With `repair_near_miss=True`, a bare token-shaped string that matches a token in the session is now restored; before, it was left as written.

### Security
- Masked data breaks up any bare string carrying the session's token code, so planted values cannot be restored by the new bracket-less repair.
- With `sanitize_errors=True`, errors raised by a session provider are sanitized like tool errors.

## [0.4.0] - 2026-12-18

### Security
- **Safe object representation:** Redacted `__repr__`/`__str__` on `TokenRecord`, `_MemorySession`, `MemoryVault`, and `SQLiteVault` keep raw values out of logs, tracebacks, and debugger displays.
- **Fail-closed restoration:** `can_unmask` callback exceptions raise `UnauthorizedUnmaskError`; `Masker(strict=True)` defaults to `leak_guard=True`, `unresolved="raise"`, and `block_urls=True`. A `tag_metadata` hook attaches trusted metadata to tokens.
- **Tool argument boundary:** `ToolContext`, `ToolArgPolicy`, and `guard_tool_args` bind token restoration to a trusted destination, purpose, actor, and optional `require_session_id`; separate display unmask permission from external tool-send permission; enforce nested dot/list paths; block exact known sensitive raw values regardless of length (including short integers/floats and their exact string representations without coercing `bool`, with configurable `raw_substring_min_length=4`); and reject malformed arguments in strict mode.
- **Untrusted tool output:** `guard_tool_result(..., strict=..., max_rows=...)` scrubs structured rows, text, and nested envelopes without granting tool results authority to change policy, preserves `max_rows` when scrubbing, enforces `strict=True` across rendered source-backed formats (`dicts`, `json`, `markdown`) and via `cloak_tool(..., strict=True)`, and rejects unsupported `format="batch"` + `recognizers`/`scrub_patterns` combinations with `PolicyError`; `cloak_tool` sanitizes errors throughout the tool lifecycle.
- **Query and retrieval boundaries:** `check_sql(require_tenant_column=..., trusted_tenant_id=..., tenant_id_type=..., params=..., strict_tenant_binding=...)` uses a comment- and dialect-aware placeholder scanner (skipping line/block/nested comments, dollar-quoted strings, SQLite/T-SQL bracket-quoted identifiers, `::` casts, `@@` system variables, and MySQL/MariaDB `@var` session variables), rejects `CAST` expressions on tenant comparisons, and fails closed on mixed or dialect-unsupported parameter styles, ambiguous brackets without an explicit dialect, and missing, wrong-typed, or forged tenant predicates across multi-table queries, subqueries, and CTEs; `RetrievalGuard` authorizes content (including tenant, actor, and strict owner-private checks) before masking through `protect_documents` and `protect_emails`.

### Added
- **Vault lifecycle:** TTL/expiry and `purge(older_than=...)` on `MemoryVault` and `SQLiteVault`, including a safe `last_used_at` migration.
- **Subject erasure:** `vault.forget_value` across memory and SQL vaults, plus `MaskSession.forget()` for cross-session removal.
- **Logging and audit:** Zero-dependency `dbcloak.logging_guard` with `RedactingFilter` (recursive `extra` + top-level `sensitive_keys`, `stack_info`, and exact known sensitive numeric redaction), `sanitize_exception`, `safe_repr`, `sanitize_telemetry`, and `HashChainedAuditSink(on_existing="resume" | "error")`; `AuditEvent` now includes `request_id` and `latency_ms`.
- **Retrieval:** Zero-dependency `dbcloak.retrieval` with `RetrievalContext`, `RetrievedItem`, and `RetrievalGuard`.

### Testing & Examples
- **Security regression suite:** End-to-end T01–T48 in `tests/security/` (50 test executions), an independently designed suite informed by the published Drawerrr AI Data Leakage Safety Challenge requirements and not an official Drawerrr test suite, asserts directly on captured FakeLLM, FakeTool, and log sinks, with paired authorized controls. A further 12 captured-sink regressions from pre-release security reviews (`tests/security/test_review_regressions.py`) bring `tests/security/` to 62 test executions, out of 666 tests total at 94% coverage (4,085 statements).
- **Privacy-Aware Customer Support Agent:** Reproducible, zero-API-cost demo and deterministic evaluation runner in `examples/data_leakage_challenge/`.

### Documentation
- Expanded `docs/threat-model.md` and added `docs/data-flow.md`, `docs/security-limitations.md`, and `docs/challenge-evaluation.md`; narrowed overly absolute language around `__repr__`/`__str__` redaction, `HashChainedAuditSink` (including that a valid remaining prefix cannot detect silent suffix deletion without an external anchor or append-only store), `RetrievalGuard`, `check_sql`, tool guards, and `RedactingFilter` to describe exactly what each does and does not cover, and clarified that measured leakage/latency numbers in the challenge evaluation are scoped to the evaluated synthetic fixtures and hardware, not a universal guarantee.

## [0.3.0] - 2026-12-17

### Performance & Vault Scaling
- **Batch vault protocol (`get_or_create_tokens`, `resolve_tokens`, `max_sequences`) + in-session key caching:**
  - Masking a batch of 161 tokens now issues <= 10 SQL statements (down from 807), repeating the same batch on the same session issues 0 statements, and adding a token on a resumed session issues O(1) constant statements without probing `1..N`.
  - `unmask()`, `unmask_many()`, and `unmask_data()` resolve all unique tokens (plus near-miss repair candidates) in **1 SQL `IN` query** instead of 1 query per token.
- **Removed process-wide `RLock` on pooled `SQLAlchemyVault` connections** (keeping locking only for `StaticPool` and single-connection `DBAPIVault`).
- **Improved `purge()` & `rewrap()`:** added `last_used_at` column tracking with `purge(..., by="last_used_at" | "created_at")` using set-based SQL `DELETE`s, and batched `rewrap(..., batch_size=500)`.
- **Dialect-aware `vault_ddl(dialect=...)`:** generates native column types for `"ansi"`, `"sqlite"`, `"postgresql"`, `"mysql"`, and `"mssql"` (`VARCHAR(MAX)`).
- **Lowered `dbcloak[crypto]` bound** to `cryptography>=41.0`.

### Free-Text, Policy, Streaming & Testing Enhancements
- **Fast canonical `KnownValuesRecognizer`:** compiles to a single longest-first alternation regex (~29 ms for 5,000 names vs. 2.8 s), supports `aliases={...}`, `ttl`/`reload()`, and canonical spelling tokenization so `"alex smith"`, `"Alex Smith"`, and `"ALEX SMITH"` map to one shared token.
- **Policy serialization & `fingerprint()` with recognizers:** `Policy.to_dict()`, `Policy.to_json()`, `Policy.fingerprint()`, and `Policy.report()` now describe recognizers cleanly instead of failing; `Policy.from_dict(..., recognizers={...})` reconstructs locale packs automatically and restores named recognizers.
- **Expanded near-miss token repair & streaming parity:** `repair_near_miss=True` now repairs uppercase/mixed-case tokens, single missing brackets, single-bracket form, backslash-escaped brackets, and HTML-escaped brackets (strictly guarded by session vault lookup). Both `repair_near_miss` and `block_urls` now work in `unmask_stream()`, `aunmask_stream()`, and `unmask_many()`.
- **Reshaped column mapping & fidelity improvements:** added `column_map` to `policy.validate_database()`, added `input_format="json"` and `altered_details` to `fidelity_check()`, clarified `scan()` scope in docstring, and added the [Going to Production](docs/production.md) guide.

## [0.2.0] - 2026-12-17

### Added
- **Python 3.10 support** (`requires-python = ">=3.10"`).
- **Shared multi-host vaults:** `SQLAlchemyVault`, `DBAPIVault`, encrypted `RedisVault` (optional `dbcloak[redis]` extra), `AESGCMCipher` (native AES-256-GCM AAD), and `vault_ddl()` for DBA-managed schemas.
- **Unresolved & damaged token handling:** `unresolved="keep" | "placeholder" | "raise"`, `AuditEvent.unresolved_tokens` & `repaired_tokens`, `session.find_tokens()`, opt-in conservative `repair_near_miss=True`, and `block_urls=True` to prevent Markdown-image/URL exfiltration.
- **Output-side leak scan & faster `leak_guard`:** `session.scan(text)` returning PII-free `ScanFinding`s, plus incremental session-level leak-guard caching.
- **Dictionary-seeded free-text & user prompt masking:** pluggable `Recognizer` protocol, `known_values()` dictionary recognizer, `locale_pack("us"|"uk"|"eu"|"global")`, `t.scrub_text(recognizers=...)`, and `session.mask_text()`.
- **DB-metadata policy checks & Policy-as-Data:** `policy.validate_database(engine, tables)` (including SQL Server Always Encrypted `sys.columns` inspection), `Policy.scaffold()`, `to_dict()` / `from_dict()` / `to_json()` / `from_json()`, `policy.report()`, and `policy.fingerprint()`.
- **Token-fidelity test harness:** `fidelity_check()` & `FidelityReport` in `dbcloak.testing`.
- **Centralized agent-loop helpers & error sanitization:** `masker.register_tool()`, `session.unmask_tool_call()`, `session.mask_tool_result()`, and `cloak_tool(..., sanitize_errors=True)` (`SanitizedToolError`, OWASP LLM02).
- **Typed structured & batch unmasking:** `session.unmask_data()` (preserves original types in nested dicts/lists) and `session.unmask_many()` (at most one vault lookup per unique token).
- **Vault lifecycle & DataFrame support:** transactional `vault.purge(older_than=...)` and `vault.rewrap(new_cipher)` key rotation on `SQLAlchemyVault` & `DBAPIVault`, `Policy.override()` for multi-role inheritance, and zero-dependency duck-typed `DataFrameAdapter` (Pandas & Polars).

## [0.1.0] - 2026-12-16

### Added
- Policy-driven, fail-closed `Policy` engine (`unmapped="error" | "drop"`) with nested JSON/JSONB rules, `validate(*models)`, `validate_keys()`, and `validate_rows()`.
- Optional SQL AST Guard (`policy.check_sql()` via `dbcloak[sql]` / `sqlglot`) blocking `SELECT *`, aliased dropped columns, SQL function wrapping, CTE leaks, and non-read-only statements.
- 1-line sync & async MCP / agent tool wrapper (`@s.cloak_tool(...)`) with automatic namespace-scoped argument detokenization and return-value masking.
- Transforms: `token(namespace)`, `keep()`, `drop()`, `nested(source)`, and regex `scrub_text()`.
- Tenant- and session-scoped `MemoryVault`, durable encrypted `SQLiteVault`, and `FernetCipher` helper.
- Single shared bounded linear-time token parser powering `unmask()`, `unmask_stream()`, `aunmask_stream()`, and namespace-scoped `unmask_args(args, allow=...)`.
- Permission-aware unmask-on-read (`can_unmask` callback + `denied_placeholder`) for masked chat history storage and replay.
- Zero-import-overhead adapters for plain dicts/mappings, dataclasses, Pydantic v2, Django ORM, SQLAlchemy 2.0, and PEP 249 DB-API cursors.
- Best-effort `leak_guard`, `prompt_hint()`, `preview()`, structured `AuditEvent` hooks, and JSON/Markdown formatters.
