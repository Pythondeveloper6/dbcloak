# Changelog

All notable changes to `dbcloak` are documented in this file.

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
