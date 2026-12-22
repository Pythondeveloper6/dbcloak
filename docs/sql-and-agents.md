# SQL AST Guard & MCP / Agent Tools

When an AI agent writes SQL (Text-to-SQL) or invokes database tools (MCP servers, PydanticAI, LangChain, OpenAI Agents SDK), several additional attack surfaces appear:

1. **SQL exfiltration tricks** — an LLM uses `SELECT *`, `SELECT ssn AS status`, `SELECT HEX(ssn) AS x`, or a CTE (`WITH c AS (SELECT ssn ...) SELECT ... FROM c`) to bypass output-name filters.
2. **Cross-tenant SQL** — a generated query omits or forges the tenant filter in its `WHERE` clause.
3. **Confused-deputy tool loops** — a prompt-injected model passes a token from one namespace (`[[order-...-1]]`) into an unrelated tool argument (`user_id`), or sends a token to a destination/purpose it was never authorized for.
4. **Untrusted retrieval** — a retriever, vector store, or mailbox returns a chunk/email belonging to another tenant or an unauthorized owner, which would otherwise be masked and handed straight to the model.

`dbcloak` handles all four.

---

## 1. SQL AST Guard (`policy.check_sql`)

Install the optional `sql` extra (`sqlglot`):

```bash
pip install "dbcloak[sql]"
```

Call `policy.check_sql(sql, dialect="postgres")` **before executing** any LLM-generated or dynamic SQL:

```python
from dbcloak import Policy, SQLGuardError, transforms as t

policy = Policy(
    {
        "users": {
            "id": t.token("user"),
            "email": t.token("email"),
            "ssn": t.drop(),
            "plan": t.keep(),
        }
    },
    unmapped="error",
)

# Passes: only allowed columns, read-only SELECT
policy.check_sql("SELECT id, email, plan FROM users WHERE plan = 'pro'", dialect="postgres")

# Raises SQLGuardError on all of these:
policy.check_sql("SELECT * FROM users")
policy.check_sql("SELECT ssn AS status FROM users")
policy.check_sql("SELECT HEX(ssn) AS x FROM users")
policy.check_sql("WITH c AS (SELECT ssn AS x FROM users) SELECT x FROM c")
policy.check_sql("DELETE FROM users WHERE id = 1")
```

### What `check_sql` Enforces
- **Read-only by default (`read_only=True`):** Blocks `INSERT`, `UPDATE`, `DELETE`, `DROP`, `ALTER`, `CREATE`, and multi-statement SQL.
- **Blocks `SELECT *` / `SELECT t.*`** (while allowing `COUNT(*)`).
- **Tracks column lineage through aliases, SQL functions, subqueries, `WHERE` predicates, and CTEs.**
- **Fail-closed on unknown tables/columns** under `unmapped="error"`.
- Works across dialects (`postgres`, `tsql`, `mysql`, `sqlite`, `snowflake`, `bigquery`, etc.) and supports ORM model-keyed policies.

### Binding a Tenant Predicate (`require_tenant_column`)

Pass `require_tenant_column`, `trusted_tenant_id`, and (optionally) `tenant_param_names` to additionally require that every `SELECT` branch of the statement — including subqueries and CTEs, across multi-table joins — has a top-level `WHERE ... AND` conjunct that pins the tenant column — either to a literal matching `trusted_tenant_id`, or to a trusted bind parameter:

```python
# Literal tenant id: every SELECT must have `WHERE ... tenant_id = 'acme' AND ...`
policy.check_sql(
    "SELECT id, email FROM users WHERE tenant_id = 'acme' AND plan = 'pro'",
    dialect="postgres",
    require_tenant_column="tenant_id",
    trusted_tenant_id="acme",
)

# Bind parameter: only named parameters in `tenant_param_names` are trusted as the tenant value.
policy.check_sql(
    "SELECT id, email FROM users WHERE tenant_id = %(tenant)s",
    dialect="postgres",
    require_tenant_column="users.tenant_id",   # table-qualified form is also accepted
    trusted_tenant_id="acme",
    tenant_param_names={"tenant"},
)

# Raises SQLGuardError: missing filter, wrong literal, or an untrusted/positional parameter.
policy.check_sql("SELECT id FROM users", require_tenant_column="tenant_id", trusted_tenant_id="acme")
policy.check_sql(
    "SELECT id FROM users WHERE tenant_id = 'other'",
    require_tenant_column="tenant_id",
    trusted_tenant_id="acme",
)
```

### Binding the Tenant Value's Type and Runtime Value (`tenant_id_type`, `params`, `strict_tenant_binding`)

By default, `trusted_tenant_id` is matched as an exactly-typed string literal. Pass
`tenant_id_type="int"` when the tenant column is an integer, so `check_sql` requires an
integer literal (or integer-typed bound value) rather than a string:

```python
policy.check_sql(
    "SELECT id FROM orders WHERE tenant_id = 42",
    require_tenant_column="tenant_id",
    trusted_tenant_id=42,
    tenant_id_type="int",
)
```

When the query uses a bind placeholder for the tenant column, pass the actual runtime
`params` (a mapping for named parameters, a sequence for positional ones) so `check_sql`
resolves the placeholder to its real bound value and checks *that* — not just that a
placeholder is present:

```python
policy.check_sql(
    "SELECT id FROM orders WHERE tenant_id = %(tenant)s",
    dialect="postgres",
    require_tenant_column="tenant_id",
    trusted_tenant_id="acme",
    tenant_param_names={"tenant"},
    params={"tenant": "acme"},   # Raises SQLGuardError if this were "other-tenant"
)
```

Set `strict_tenant_binding=True` to additionally require `params` whenever the tenant
predicate is a placeholder — without it, a placeholder-shaped tenant predicate is accepted on
shape alone (named-parameter membership in `tenant_param_names`) if `params` isn't supplied,
which is weaker than checking the bound value. `strict_tenant_binding=True` also fails closed on
an ambiguous or mixed parameter style — e.g. a statement that uses both a `%(name)s` placeholder
and a bare `?` — rejecting it with `SQLGuardError` instead of guessing which style the caller's
driver actually binds.

The placeholder scanner itself is comment-aware: it skips line comments (`--`, and `#` on
dialects that use it), `/* ... */` block comments (including nested block comments on dialects
that support them), and dollar-quoted strings, and it leaves `::` type casts and `@@` system
variables alone rather than misreading them as bind placeholders.

!!! warning "AST checks complement — they do not replace — DB RLS and parameterized queries"
    `check_sql` (including `require_tenant_column`, `params`, and `strict_tenant_binding`) is
    defense-in-depth AST and bound-parameter validation only. It catches queries an LLM *writes*
    with a missing or forged tenant filter, but it is not a substitute for Row-Level Security at
    the database layer or for parameterized query execution at the application layer. Always
    enforce tenant isolation at the database/RLS layer too, and always bind tenant values as
    real parameters rather than string-interpolating them into SQL.

---

## 2. 1-Line MCP / Agent Tool Wrapper (`@s.cloak_tool`)

Wrap any sync (`def`) or async (`async def`) DB tool function in a single decorator—zero third-party dependencies required:

```python
with masker.session() as s:

    @s.cloak_tool(source="orders", allow={"user_id": "user"}, max_rows=100)
    def get_user_orders(user_id: int) -> list[dict]:
        # Receives real int `42`, never the token string!
        return run_sql("SELECT id, user_id, total, status FROM orders WHERE user_id = ?", user_id)

    # LLM calls the tool with a token:
    masked_orders = get_user_orders(user_id="[[user-k7q2-1]]")
```

What `@s.cloak_tool` does automatically:
1. **On entry:** Validates and detokenizes `allow`-listed arguments via `s.unmask_args(...)` (or a full `ToolArgPolicy`, below). Wrong-namespace or disallowed tokens raise `TokenResolutionError` before your DB function ever runs.
2. **On exit:** Masks the returned DB rows (works on dicts, Django QuerySets, SQLAlchemy Results, DB-API cursors, Pydantic models) and returns JSON-ready `dicts` (or `"json"`, `"markdown"`, or `"batch"` via `output=...`).

!!! tip "Integrating with Strict-Schema Tool Frameworks (e.g., FastMCP)"
    Because `@s.cloak_tool` preserves your function's signature, annotate allowlisted parameters as `int | str` (or `str`) if your MCP/agent framework validates incoming JSON tool arguments against type hints before calling the wrapper. Also catch and sanitize DB exception messages inside your tool so raw error strings are not echoed back to the model.

### Destination- and Purpose-Bound Tool Guards

`allow={...}` only says *which namespaces* a tool argument may unmask. When you also need to restrict *where a value is allowed to be sent* — a different concern from whether it may be displayed to the current user — use `ToolContext` and `ToolArgPolicy` with `guard_tool_args` / `guard_tool_result`, or pass them straight to `cloak_tool(..., arg_policy=..., context=...)`:

!!! warning "`ToolContext` must come from trusted application code"
    `guard_tool_args` trusts `ToolContext`'s fields (`tenant_id`, `actor_id`, `destination`, `purpose`, `session_id`) as given — it has no way to verify them independently. Build `ToolContext` from your own application/session state, never from LLM output or untrusted tool arguments; an attacker who could set `destination`/`purpose` themselves would bypass the policy entirely.

```python
from dbcloak.tools import ToolArgPolicy, ToolContext, guard_tool_args, guard_tool_result

context = ToolContext(
    tenant_id="acme",
    actor_id="agent-7",
    destination="internal-crm-tool",   # where this call is going
    purpose="support-ticket",          # why it's being sent
    session_id=s.session_id,
)

policy = ToolArgPolicy(
    paths={"user_id": {"user"}, "filters.email": {"email"}},  # dotted path -> allowed namespaces
    allowed_destinations={"internal-crm-tool"},
    allowed_purposes={"support-ticket", "billing-lookup"},
    strict=True,   # unknown argument paths raise PolicyError
    # can_send may take (ctx, namespace, path) or the metadata-aware 4-arg
    # (ctx, namespace, path, metadata) form — guard_tool_args detects which by signature.
    can_send=lambda ctx, namespace, path, metadata: ctx.purpose != "billing-lookup" or namespace != "email",
    max_depth=16,
    require_session_id=True,   # also require context.session_id == session.session_id
)

clean_args = guard_tool_args(s, raw_tool_args, policy=policy, context=context)
...
safe_result = guard_tool_result(s, db_rows, source="orders", format="json", strict=True)
```

- A value may be **displayed** to a user (ordinary `s.unmask(...)` at render time, gated by `can_unmask`) without ever being eligible to **flow into a tool call** — `ToolArgPolicy`/`guard_tool_args` is the latter, separate gate, checked against `context.destination` / `context.purpose` and the optional `can_send` callback. `ToolArgPolicy(require_session_id=True)` additionally requires `context.session_id` to match the session's own `session_id`.
- In `strict` mode (the default), `guard_tool_args` also blocks a *known, already-tokenized raw value* from appearing directly in an argument string or scalar — even with no token present — so a caller can't bypass detokenization controls by passing the raw value itself. The known-value check matches **exactly**, regardless of length: a short sensitive value such as the integer `7` or the float `7.0` is blocked by its exact string representation, without coercing `bool` into that numeric comparison (so `True`/`False` are never conflated with `1`/`0`). For the separate *substring* match (a known value appearing embedded inside a longer argument string), `ToolArgPolicy.raw_substring_min_length` (default `4`) sets the minimum length a value must have before it's checked as a substring at all — this keeps very short, low-entropy known values from falsely matching inside unrelated longer arguments.
- `guard_tool_result` masks untrusted tool output before it reaches the model — either structured rows via `source=...`, or free text via `recognizers=`/`scrub_patterns=`/`text_fields=`. Pass `strict=True` to reject unsupported/ambiguous result shapes (e.g. non-string dict keys, bytes) outright instead of falling back to a `"[REDACTED]"` placeholder; `strict=True` is enforced across every rendered, source-backed format (`dicts`, `json`, `markdown`), and the same flag is available directly on `cloak_tool(..., strict=True)`. `max_rows` is still applied to the underlying rows even when `recognizers=`/`scrub_patterns=` are also configured — the row cap and the free-text scrub compose, neither silently disables the other. `format="batch"` is explicitly unsupported together with `recognizers=`/`scrub_patterns=`: passing both raises `PolicyError` rather than silently skipping the scrub, since the batch envelope isn't rendered text `guard_tool_result` can scrub.
- Wire both into `cloak_tool`: `s.cloak_tool(arg_policy=policy, context=context, ...)` runs `guard_tool_args` on entry and `guard_tool_result` on exit automatically.
- `context` fields (`tenant_id`, `actor_id`, `session_id`, `destination`, `purpose`) must come from your own trusted application/session state — never from LLM output or other untrusted input.

### Full-Lifecycle Error Sanitization

`cloak_tool` tracks which stage (`bind`, `execute`, `render`) a tool call failed in. With `sanitize_errors=True` — the default once the session's `Masker` was built with `Masker(policy, vault=vault, strict=True)` — any exception from `execute`/`render` that isn't already an authorization or policy error is passed through `dbcloak.logging_guard.sanitize_exception(...)` and re-raised as a `SanitizedToolError` carrying only `error_code` and a generic message, never the original exception text (which could echo back raw DB errors, stack traces, or unmasked values):

```python
from dbcloak import Masker

masker = Masker(policy, vault=vault, strict=True)

with masker.session() as s:

    @s.cloak_tool(source="orders", allow={"user_id": "user"}, error_code="ORDERS_TOOL_ERROR")
    def get_user_orders(user_id: int) -> list[dict]:
        return run_sql(...)  # a raw DB exception here is sanitized before it reaches the model
```

`UnauthorizedUnmaskError` and `PolicyError` are always re-raised as-is (they're already safe/intentional signals); you can also pass `sanitize_errors=False` explicitly to opt out.

---

## 3. Retrieval Guard (RAG / Mailboxes)

`dbcloak.retrieval.RetrievalGuard` authorizes retrieved documents, RAG chunks, or emails **before** any masking happens, so unauthorized content never reaches `MaskSession.mask_text` (or the model). It operates on items already fetched into process memory — it filters and masks what a retriever already returned, it is not a substitute for enforcing document/vector-store ACLs or RLS at the source so unauthorized items are never fetched in the first place:

```python
from dbcloak.retrieval import RetrievalContext, RetrievalGuard, RetrievedItem

guard = RetrievalGuard(
    authorizer=lambda ctx, item: item.owner_id == ctx.actor_id or "admin" in ctx.roles,
    require_tenant_match=True,     # drop items whose tenant_id != ctx.tenant_id
    on_unauthorized="drop",        # or "raise" to raise UnauthorizedUnmaskError instead
)

ctx = RetrievalContext(tenant_id="acme", actor_id="user-42", roles=("support",))

items = [
    RetrievedItem(item_id="doc-1", content="...", tenant_id="acme", owner_id="user-42"),
    RetrievedItem(item_id="doc-2", content="...", tenant_id="other-tenant"),  # dropped
]

with masker.session(tenant_id="acme") as s:
    safe_docs = guard.protect_documents(s, ctx, items)
```

For email-shaped input (dicts or objects with `subject`/`sender`/`body`/`attachments`-style fields), use `protect_emails`, which builds `RetrievedItem`s from common field names and also masks subject/sender/recipient metadata, not just the body:

```python
safe_emails = guard.protect_emails(s, ctx, raw_emails)
```

Both methods authorize with `filter_authorized` (which fails closed if `ctx.tenant_id`/`ctx.actor_id` are missing, or if `authorizer` raises) before masking anything, and raise `UnauthorizedUnmaskError` if the `RetrievalContext`'s tenant doesn't match the session's own `tenant_id`.

---

## 4. Logging, Telemetry & Audit Guards (`dbcloak.logging_guard`)

Masking the LLM-facing path isn't enough if raw values still leak through `logger.exception(...)`, APM breadcrumbs, or an audit trail. `dbcloak.logging_guard` is a zero-dependency module for that side:

```python
import logging
from dbcloak.logging_guard import HashChainedAuditSink, RedactingFilter, sanitize_exception, sanitize_telemetry

# Attach to any logger/handler: redacts known session values + custom patterns from every record.
redactor = RedactingFilter(sessions=[s], patterns=[r"\b\d{3}-\d{2}-\d{4}\b"])
logging.getLogger("myapp").addFilter(redactor)

# One-off exception sanitization (used internally by `cloak_tool`'s error sanitization, above).
safe_message = sanitize_exception(exc, sessions=[s], code="ORDERS_TOOL_ERROR")

# Sanitize an arbitrary telemetry payload (dict/list tree) before shipping it to an APM/metrics backend.
safe_payload = sanitize_telemetry({"user_id": 42, "password": "hunter2", "note": raw_email}, sessions=[s])
```

- `RedactingFilter` pulls known raw values live from each attached session's vault (`session._vault.list_records(...)`) on every record it filters, so newly-tokenized values are covered without re-registering them; it also strips sensitive dict keys (`password`, `api_key`, `ssn`, `raw_value`, ...) from extra log record attributes. It also redacts exact, known-sensitive non-bool numeric values (`int`/`float`) — discovered from an attached session's vault or passed explicitly via `numeric_values=` — wherever they appear in structured `extra` attributes, matching the literal value exactly rather than scanning for digits inside larger numbers or strings, while leaving unrelated numeric metrics/counts and booleans untouched. `sanitize_telemetry` accepts the same `numeric_values=` for payloads headed to a metrics/APM sink.
- `sanitize_exception` walks `__cause__`/`__context__` and returns a short redacted chain; pass `code=...` to collapse it to just `"[CODE] ExceptionType"` with no message text at all (what `cloak_tool` does by default).
- `sanitize_telemetry` recursively copies a payload, redacting sensitive keys and any known values/patterns, without mutating the original.
- `HashChainedAuditSink` appends SHA-256 hash-chained JSONL audit entries (each links to the previous entry's hash), so a tampered or deleted entry is detectable; verify a stored log with `HashChainedAuditSink.verify_chain(entries)`.

## 5. MCP Servers and Agent Frameworks

Frameworks register a tool once, but a `MaskSession` belongs to one request. Give `cloak_tool` a
callable instead of a session and it is called on every tool call. The wrapped function keeps its
parameters and docstring, and advertises the masked return type.

```python
from contextvars import ContextVar

from dbcloak import MaskSession, cloak_tool

current_session: ContextVar[MaskSession] = ContextVar("current_session")


@cloak_tool(current_session.get, source="orders", allow={"email": "email"})
def find_orders(email: str) -> list[dict]:
    """Find the orders of a customer."""
    return db.orders_for(email)
```

Set `current_session` where your request starts, then register the function as usual:

=== "FastMCP"

    ```python
    mcp.tool(find_orders)
    ```

=== "Pydantic AI"

    ```python
    agent = Agent(model, tools=[find_orders])
    ```

=== "LangChain"

    ```python
    from langchain_core.tools import tool

    agent = create_agent(model, tools=[tool(find_orders)])
    ```

In an MCP server there may be no request hook of your own. Build the session from the MCP session
id instead, with the tenant taken from your authentication, never from a tool argument:

```python
def mcp_session() -> MaskSession:
    ctx = get_context()  # fastmcp.server.dependencies.get_context
    return masker.session(session_id=ctx.session_id, tenant_id=authenticated_tenant())
```

Pass a callable as `context=` too when you use `arg_policy`. Only tool arguments and results are
covered: mask the user's prompt with `session.mask_text()` and restore the final answer with
`session.unmask()` around the agent run. A runnable version is in
`examples/08_agent_frameworks.py`.
