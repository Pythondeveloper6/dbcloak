<div align="center">

<a href="https://pythondeveloper6.github.io/dbcloak/">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/Pythondeveloper6/dbcloak/main/docs/assets/logo-dark.svg">
    <img alt="dbcloak" src="https://raw.githubusercontent.com/Pythondeveloper6/dbcloak/main/docs/assets/logo-light.svg" height="64">
  </picture>
</a>

**Schema-aware, policy-driven, reversible data-masking middleware between Python databases/ORMs and LLMs.**

[![CI](https://github.com/Pythondeveloper6/dbcloak/actions/workflows/ci.yml/badge.svg)](https://github.com/Pythondeveloper6/dbcloak/actions/workflows/ci.yml)
[![Docs](https://github.com/Pythondeveloper6/dbcloak/actions/workflows/docs.yml/badge.svg)](https://pythondeveloper6.github.io/dbcloak/)
[![PyPI](https://img.shields.io/pypi/v/dbcloak?color=4f46e5&label=pypi&logo=pypi&logoColor=white)](https://pypi.org/project/dbcloak/)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Zero Core Dependencies](https://img.shields.io/badge/core%20dependencies-0-brightgreen.svg)](pyproject.toml)
[![Sponsor](https://img.shields.io/badge/Sponsor-GitHub-EA4AAA?logo=githubsponsors&logoColor=white)](https://github.com/sponsors/Pythondeveloper6)

[**Documentation**](https://pythondeveloper6.github.io/dbcloak/) ·
[Getting Started](https://pythondeveloper6.github.io/dbcloak/getting-started/) ·
[SQL Guard & MCP Agents](https://pythondeveloper6.github.io/dbcloak/sql-and-agents/) ·
[Examples](https://pythondeveloper6.github.io/dbcloak/examples/) ·
[Threat Model](https://pythondeveloper6.github.io/dbcloak/threat-model/) ·
[Going to Production](https://pythondeveloper6.github.io/dbcloak/production/)

</div>

`dbcloak` sits between your database/ORM (Django ORM, SQLAlchemy, raw SQL / DB-API, Pydantic, or plain dicts) and any LLM SDK (OpenAI, Anthropic, Gemini, LiteLLM, LangChain, MCP). It replaces sensitive columns with session-scoped, reversible tokens before data leaves your app—and restores them safely on the way back.

---

## Without `dbcloak` vs. With `dbcloak`

### Without `dbcloak` (what actually leaves your server)

```json
[
  {
    "id": 101,
    "email": "ada.lovelace@example.com",
    "full_name": "Ada Lovelace",
    "national_id": "999-00-1234",
    "due_date": "2026-05-01",
    "amount_due": 4200,
    "notes": "Follow up with ada.lovelace@example.com before Friday."
  }
]
```
> Raw PII, national IDs, and embedded emails in free text all go straight to the LLM provider, prompt logs, and stored chat history.

### With `dbcloak` (what the LLM sees vs. what your user sees)

**1. Sent to the LLM** (`national_id` dropped; on Django QuerySets it is never even selected in SQL):
```json
[
  {
    "id": "[[customer-9jpb-1]]",
    "email": "[[email-9jpb-1]]",
    "full_name": "[[person-9jpb-1]]",
    "due_date": "2026-05-01",
    "amount_due": 4200,
    "notes": "Follow up with [[pii_email-9jpb-1]] before Friday."
  }
]
```

**2. LLM replies using tokens** *(store this tokenized reply in `chat_history` & replay it safely on Turn 2)*:
```text
Top priority follow-up: contact [[person-9jpb-1]] ([[email-9jpb-1]]) regarding
their overdue invoice due on 2026-05-01 ($4,200).
```

**3. Returned to your authorized user** via `s.unmask(reply)`:
```text
Top priority follow-up: contact Ada Lovelace (ada.lovelace@example.com) regarding
their overdue invoice due on 2026-05-01 ($4,200).
```

---

## Why `dbcloak`?

Most LLM privacy tools scan **unstructured text** with heavy NLP/NER models. When your data comes from a database, you already have a schema:

- **Policy-driven extraction (zero wasted reads):** On Django QuerySets, dropped columns like `password` or encrypted secrets are **never even selected in SQL** (`SELECT id, email, tier ... LIMIT 101`). Zero N+1 lazy loads.
- **Fail-closed schema drift guard (`unmapped="error"`):** Run `policy.validate(User, Order)` (or `policy.validate_keys(...)` for raw SQL) in pytest/CI. If a teammate adds a `tax_id` column in a migration and forgets to classify it, **CI fails before it ever reaches production**. To check the live database without writing a test: `dbcloak check myapp.privacy:policy customers=customers`.
- **Cross-table referential integrity:** Shared token namespaces (`users.id` ↔ `orders.user_id`) map `42` to the exact same token across tables so joins stay intact.
- **Safe stored chat history & RBAC unmask-on-read:** Store the LLM's reply **still tokenized** in `chat_history` (backed by an encrypted `SQLiteVault`), replay tokenized history on Turn 2, and unmask only at render time with `can_unmask=lambda ns, meta: ...`.
- **Stream-safe restoration and explicit tool boundaries:** One bounded linear-time parser powers `unmask()`, `unmask_stream()`, and async `aunmask_stream()` (handles tokens split across 1-char chunks). `ToolContext`, `ToolArgPolicy`, and `guard_tool_args()` bind external tool sends to approved destinations, purposes, and argument paths; `guard_tool_result()` masks untrusted tool output.
- **New in v0.5.0:** Arabic-aware name matching, per-request sessions for MCP and agent frameworks, a `dbcloak check` schema gate, and restoration of bracket-less tokens.
- **v0.4.0 security controls:** `Masker(strict=True)` enables stricter restoration defaults; `RetrievalGuard` authorizes retrieved documents and emails before masking; `check_sql()` can require a trusted tenant predicate, with comment-aware placeholder scanning and fail-closed rejection of ambiguous/mixed parameter styles under `strict_tenant_binding=True`. `ToolArgPolicy` blocks known sensitive values by exact match (including short numbers, without coercing `bool`) and configurable substring length; `guard_tool_result()`/`cloak_tool()` preserve `max_rows` alongside free-text scrubbing and enforce `strict=True` consistently. `RedactingFilter`, `sanitize_exception()`, and `HashChainedAuditSink` protect logs and audit trails, including exact known numeric values. Vault TTL and `MaskSession.forget()` support token lifecycle and erasure.
- **Zero core dependencies:** Pure Python (`>=3.10`), instant install, LLM-agnostic and ORM-agnostic.

---

## Installation

```bash
pip install dbcloak
```

Optional extras (only install what you use):

```bash
pip install "dbcloak[sql]"         # SQL AST Guard via sqlglot (policy.check_sql)
pip install "dbcloak[crypto]"      # AESGCMCipher & FernetCipher for encrypted vaults
pip install "dbcloak[redis]"       # Encrypted RedisVault (multi-worker TTL)
pip install "dbcloak[django]"      # Django ORM adapter
pip install "dbcloak[sqlalchemy]"  # SQLAlchemy 2.0 adapter & SQLAlchemyVault
pip install "dbcloak[pydantic]"    # Pydantic v2 adapter
```

---

## Quickstart (Works on Plain Dicts, Raw SQL, or ORMs)

```python
from dbcloak import Masker, Policy, transforms as t

policy = Policy(
    {
        "customers": {
            "id": t.token("customer"),        # Echo-only: reversible token
            "email": t.token("email"),        # Echo-only: reversible token
            "full_name": t.token("person"),   # Echo-only: reversible token
            "national_id": t.drop(),          # Never-send: dropped completely
            "due_date": t.keep(),             # Reason-over: kept real
            "amount_due": t.keep(),           # Reason-over: kept real
            "notes": t.scrub_text(),          # Regex scrubs embedded PII in free text
        }
    },
    unmapped="error",                         # Fail closed on any unclassified column
)

masker = Masker(policy, leak_guard=True)

with masker.session() as s:
    batch = s.mask(rows, source="customers", max_rows=200)

    # Send safe payload + auto-generated placeholder instructions to any LLM
    prompt = f"{s.prompt_hint()}\n\n{batch.to_markdown()}"
    llm_reply = call_any_llm(prompt)

    # Restore tokens for an authorized reader
    final_answer = s.unmask(llm_reply)
```

---

## Drop-In ORM Integration

Key your `Policy` directly by your **Django** or **SQLAlchemy** model classes—no query rewrites required:

```python
policy = Policy(
    {
        User: {
            "id": t.token("user"),
            "email": t.token("email"),
            "password": t.drop(),             # Never selected from SQL!
            "plan": t.keep(),
        },
        Order: {
            "id": t.token("order"),
            "user_id": t.token("user"),       # Same namespace -> joins preserved
            "total_usd": t.keep(),
            "status": t.keep(),
        },
    },
    unmapped="error",
)

# Add this to pytest / CI to catch schema drift on future migrations:
policy.validate(User, Order)

with masker.session() as s:
    users = s.mask(User.objects.filter(is_active=True), max_rows=200)
    orders = s.mask(db.scalars(select(Order)).all(), max_rows=500)
```

---

## Encrypted Chat History + Permission-Aware Unmask on Read

Don't turn encrypted DB columns into plaintext chat logs. Keep LLM replies **tokenized** in storage, replay the tokenized text on Turn 2, and unmask only when an authorized user reads it:

```python
from cryptography.fernet import Fernet
from dbcloak import FernetCipher, Masker, SQLiteVault

vault = SQLiteVault("conversation_vault.db", cipher=FernetCipher(Fernet.generate_key()))
masker = Masker(policy, vault=vault)

# Turn 1: store `llm_reply` STILL TOKENIZED in your chat_history table
with masker.session(session_id="conv-77", tenant_id="acme") as s:
    batch = s.mask(rows, source="customers")
    llm_reply = call_any_llm(batch.to_markdown())
    save_chat_history("conv-77", llm_reply)

# Later: unmask at render time with RBAC
with masker.session(session_id="conv-77", tenant_id="acme") as s:
    rendered = s.unmask(
        load_chat_history("conv-77"),
        can_unmask=lambda ns, _meta: current_user.can_view(ns),
        denied_placeholder="[RESTRICTED]",
    )
```

---

## Safe Text-to-SQL & MCP Database Agents

Block LLM SQL exfiltration (`SELECT *`, `SELECT ssn AS status`, `HEX(ssn)`, CTE leaks, `DELETE`) **before execution** with `policy.check_sql()`, and wrap sync or async agent tools in one line with `@s.cloak_tool()`:

```python
# 1. SQL AST Guard (install `dbcloak[sql]`)
policy.check_sql("SELECT id, email, plan FROM users", dialect="postgres")        # OK
policy.check_sql("SELECT HEX(ssn) AS status FROM users", dialect="postgres")     # Raises SQLGuardError!
policy.check_sql("WITH c AS (SELECT ssn AS x FROM users) SELECT x FROM c")       # Raises SQLGuardError!

# 2. 1-line MCP / Agent tool wrapper (auto-unmasks args on entry, auto-masks rows on return)
with masker.session() as s:

    @s.cloak_tool(source="orders", allow={"user_id": "user"}, max_rows=100)
    async def get_user_orders(user_id: int) -> list[dict]:
        # Receives real int `42` (never the token string); blocks wrong-namespace tokens!
        return await db.fetch_orders(user_id=user_id)

    masked_orders = await get_user_orders(user_id="[[user-k7q2-1]]")
```

---

## MCP Servers, Agent Frameworks & Names in Free Text

Pass `cloak_tool` a callable that returns the current request's session, and register the same
function with FastMCP, Pydantic AI or LangChain:

```python
@cloak_tool(current_session.get, source="orders", allow={"email": "email"})
def find_orders(email: str) -> list[dict]: ...
```

Names you already know can be tokenized inside notes and prompts, including Arabic spelling
variants and, with `parts=True`, first or last names on their own:
`known_values(["أحمد إبراهيم"], parts=True)`.

See [agent frameworks](docs/sql-and-agents.md#5-mcp-servers-and-agent-frameworks) and
[names in free text](docs/getting-started.md#names-in-free-text).

---

## FastAPI Async Streaming & Structured Audit Hooks

```python
def log_audit(event):
    # Structured metadata only — never contains raw sensitive values!
    logger.info("dbcloak", extra={"source": event.source, "rows": event.row_count, "actor": event.actor_id})

masker = Masker(policy, on_event=log_audit)

with masker.session(actor_id="staff-7") as s:
    # Handles tokens split across 1-character chunks without buffering unboundedly
    async for chunk in s.aunmask_stream(llm_async_chunks):
        yield chunk
```

---

## Runnable Examples (No API Key Needed)

Clone the repo and run any example locally in seconds:

```bash
uv run python examples/01_quickstart_dicts.py
uv run python examples/02_sqlalchemy_and_joins.py
uv run python examples/03_masked_history_and_permissions.py
uv run python examples/04_streaming_and_tool_calls.py
uv run python examples/05_django_orm.py
uv run python examples/06_sql_guard_and_mcp_tool.py
uv run python examples/07_v02_production_features.py
uv run python examples/08_agent_frameworks.py
```

---

## Reproducible Security Evaluation & Demo

The [Privacy-Aware Customer Support Agent demo](examples/data_leakage_challenge/demo.py) and [deterministic evaluation runner](examples/data_leakage_challenge/evaluate.py) use local fakes and require no API key. Run them with `uv run python examples/data_leakage_challenge/demo.py` and `uv run python examples/data_leakage_challenge/evaluate.py`. The [T01–T48 security suite](tests/security/) — independently designed, informed by the published [Drawerrr AI Data Leakage Safety Challenge](https://www.drawerrr.com/challenge/ai-privacy-and-data-governance/data-leakage-and-privacy-protection) requirements, and not an official Drawerrr test suite — exercises model input, restoration, tool, retrieval, and logging boundaries with captured fake sinks and authorized controls: `uv run pytest -q tests/security/`. See the full [challenge evaluation report](docs/challenge-evaluation.md) for measured numbers and their scope.

## Implemented & Tested vs. Planned

| v0.5.0 status | Capabilities |
| --- | --- |
| Implemented and tested | Strict masking defaults; destination- and purpose-bound `guard_tool_args()`; `guard_tool_result()`; pre-mask `RetrievalGuard`; tenant-bound `check_sql()`; logging and audit guards; vault TTL and `forget()`; T01–T48 security regressions. |
| Planned | Optional Presidio extra, `AsyncVault`, and KMS helpers. |

These controls depend on correct policies, trusted context, and use at each boundary. See the [threat model](docs/threat-model.md), [data flow](docs/data-flow.md), [security limitations](docs/security-limitations.md), and [challenge evaluation](docs/challenge-evaluation.md). No legal anonymity or GDPR/HIPAA compliance claim is implied.

---

## `dbcloak` vs. Alternatives

| Capability | `dbcloak` | Unstructured NER (Presidio, etc.) | DIY Regex / Dict Script |
| --- | :---: | :---: | :---: |
| Zero heavy ML dependencies | Yes | No (spaCy / models) | Yes |
| Policy-driven ORM extraction (no reading dropped fields) | Yes | No | Rarely |
| Fail-closed CI schema-drift check | Yes | No | Rarely |
| Cross-table shared token namespaces | Yes | No | Hard to maintain |
| Stream-safe `unmask_stream` / `aunmask_stream` | Yes | Partial | Bug-prone |
| Encrypted durable vault + `can_unmask` RBAC | Yes | No | Custom build |
| Best for unstructured PDFs with no schema | No | **Yes** | No |

---

## Threat Model & Honest Boundaries

`dbcloak` provides **pseudonymization, policy-driven PII controls, and auditability**. Be clear about what it does *and does not* do:
- **Does:** Keep classified echo-only fields out of prompts, logs, and stored chat history; prevent dropped ORM fields from being read/decrypted; catch unclassified columns in CI; block SQL column aliasing/exfiltration via `policy.check_sql()`; mask known prompt values via `s.mask_text()`; block cross-namespace tool-call token smuggling; emit structured `AuditEvent` records without raw PII.
- **Does not:** Make data legally anonymous on its own (quasi-identifiers like `zip + birth_date + job_title` can still re-identify); hide unknown/unlisted names typed by a user; detect SQL aliasing if `policy.check_sql()` is not used.

See the full [Threat Model](docs/threat-model.md), [Going to Production](docs/production.md), and [Documentation](https://pythondeveloper6.github.io/dbcloak/).

---

## Contributing

Contributions are welcome — bug reports, docs fixes, new ORM adapters, and pull requests alike. Start with [CONTRIBUTING.md](CONTRIBUTING.md), and please report security vulnerabilities privately via [SECURITY.md](SECURITY.md).

```bash
uv sync --group dev
uv run pytest --cov=dbcloak
uv run ruff check src tests examples
uv run mypy src
uv run --only-group docs mkdocs serve
```

---

## ❤️ Support This Project

If this project helps you or your team, consider supporting its continued development through [GitHub Sponsors](https://github.com/sponsors/Pythondeveloper6).

Your sponsorship helps support:

- Ongoing maintenance and improvements.
- New features and ORM/vault integrations.
- Documentation and examples.
- Long-term project sustainability.

Sponsorship is entirely optional. Thank you for supporting independent open-source development!

---

## License

`dbcloak` is available under the [MIT license](LICENSE). Copyright &copy; 2026 Mahmoud Ahmed.
