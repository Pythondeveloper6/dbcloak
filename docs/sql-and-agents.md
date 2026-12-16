# SQL AST Guard & MCP / Agent Tools

When an AI agent writes SQL (Text-to-SQL) or invokes database tools (MCP servers, PydanticAI, LangChain, OpenAI Agents SDK), two additional attack surfaces appear:

1. **SQL exfiltration tricks** — an LLM uses `SELECT *`, `SELECT ssn AS status`, `SELECT HEX(ssn) AS x`, or a CTE (`WITH c AS (SELECT ssn ...) SELECT ... FROM c`) to bypass output-name filters.
2. **Confused-deputy tool loops** — a prompt-injected model passes a token from one namespace (`[[order-...-1]]`) into an unrelated tool argument (`user_id`).

`dbcloak` handles both cleanly.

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
1. **On entry:** Validates and detokenizes `allow`-listed arguments via `s.unmask_args(...)`. Wrong-namespace or disallowed tokens raise `TokenResolutionError` before your DB function ever runs.
2. **On exit:** Masks the returned DB rows (works on dicts, Django QuerySets, SQLAlchemy Results, DB-API cursors, Pydantic models) and returns JSON-ready `dicts` (or `"json"`, `"markdown"`, or `"batch"` via `output=...`).

!!! tip "Integrating with Strict-Schema Tool Frameworks (e.g., FastMCP)"
    Because `@s.cloak_tool` preserves your function's signature, annotate allowlisted parameters as `int | str` (or `str`) if your MCP/agent framework validates incoming JSON tool arguments against type hints before calling the wrapper. Also catch and sanitize DB exception messages inside your tool so raw error strings are not echoed back to the model.
