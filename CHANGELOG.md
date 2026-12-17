# Changelog

All notable changes to `dbcloak` are documented in this file.

## [0.2.0.dev0] - Unreleased (`release/v0.2.0`)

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
