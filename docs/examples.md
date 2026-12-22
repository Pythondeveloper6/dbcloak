# Examples

Every example in [`examples/`](https://github.com/Pythondeveloper6/dbcloak/tree/main/examples) runs locally in seconds with **zero API keys**:

```bash
uv run python examples/01_quickstart_dicts.py
uv run python examples/02_sqlalchemy_and_joins.py
uv run python examples/03_masked_history_and_permissions.py
uv run python examples/04_streaming_and_tool_calls.py
uv run python examples/05_django_orm.py
uv run python examples/06_sql_guard_and_mcp_tool.py
uv run python examples/07_v02_production_features.py
```

## 1. Quickstart: Plain Dicts / Raw SQL (`01_quickstart_dicts.py`)
Demonstrates fail-closed masking (`unmapped="error"`), regex scrubbing in `notes`, `leak_guard=True`, `policy.validate_rows()`, `s.preview()`, `s.prompt_hint()`, and round-trip `s.unmask()`.

## 2. SQLAlchemy 2.0 & Cross-Table Joins (`02_sqlalchemy_and_joins.py`)
Keys a `Policy` directly by SQLAlchemy `User` and `Order` models, validates schema drift with `policy.validate(User, Order)`, and shares the `"user"` token namespace so `orders.user_id` matches `users.id` across tables.

## 3. Encrypted Chat History & RBAC Unmask-on-Read (`03_masked_history_and_permissions.py`)
Uses `SQLiteVault` + `FernetCipher` to store LLM replies **still tokenized** in `chat_history` (safe to replay on Turn 2), then unmasks only at render time with `can_unmask` so a doctor sees full contact details while front-desk staff see `[RESTRICTED]`.

## 4. Async Streaming & Safe Agent Tool Calls (`04_streaming_and_tool_calls.py`)
Demonstrates FastAPI-style `aunmask_stream()` when tokens are split across 3-character chunks, plus `unmask_args(args, allow={"user_id": "user"})` blocking a prompt-injected order token from being smuggled into a `user_id` parameter.

## 5. Standalone Django ORM (`05_django_orm.py`)
Uses `CaptureQueriesContext` to prove that `s.mask(Account.objects.filter(...))` executes **1 SQL query** and never even selects dropped columns (`api_secret`) from the database.

## 6. SQL AST Guard & MCP Agent Tool Loop (`06_sql_guard_and_mcp_tool.py`)
Demonstrates `policy.check_sql(...)` blocking `SELECT *`, `SELECT ssn AS status`, `HEX(ssn)`, CTE leaks, and `DELETE`, paired with `@s.cloak_tool(...)` running a safe multi-step agent loop with automatic detokenization on entry and masking on return.

## 7. v0.2 Production Features (`07_v02_production_features.py`)
Showcases `AESGCMCipher` + `SQLAlchemyVault` + `vault_ddl()`, dictionary-seeded `known_values` + `locale_pack("uk")`, `session.mask_text()` for user prompts, `masker.register_tool` centralized tool loops, `block_urls=True`, `session.scan()`, `policy.report()` / `fingerprint()`, and `fidelity_check()`.

## 8. Agent Frameworks: `examples/08_agent_frameworks.py`
One tool registration with a session per request (FastMCP, Pydantic AI, LangChain), Arabic name
matching with `known_values(..., parts=True)`, and restoring a token the model wrote without
brackets.

## Privacy-Aware Customer Support Agent Challenge Demo & Evaluator

The reproducible `examples/data_leakage_challenge/demo.py` and `evaluate.py` use synthetic customer data and local fakes; no API key or network call is needed. From the repository root, run:

```bash
uv run python examples/data_leakage_challenge/demo.py
uv run python examples/data_leakage_challenge/evaluate.py
uv run python examples/data_leakage_challenge/evaluate.py --json
```

The demo checks nine scenarios: authorized public summaries; protected model context with joins intact; authorized local restoration; unauthorized viewer denial; destination- and purpose-bound tool access; guarded tool results and retrieval; sanitized logs and a verifiable audit chain; cross-tenant and follow-up-session isolation; and a baseline that leaks without protection. The evaluator measures leakage, restoration, authorized task success, relation consistency, recognizer precision and recall, latency, and audit integrity. See the [Challenge Evaluation](challenge-evaluation.md) for results and limits.
