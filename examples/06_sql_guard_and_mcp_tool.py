"""Example 6: SQL AST Guard (`policy.check_sql`) + 1-Line MCP / Agent Tool Wrapper (`cloak_tool`).

Run with:
    uv run python examples/06_sql_guard_and_mcp_tool.py
"""

from __future__ import annotations

import sqlite3

from dbcloak import Masker, Policy, SQLGuardError, TokenResolutionError
from dbcloak import transforms as t


def main() -> None:
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE users (id INTEGER, email TEXT, ssn TEXT, plan TEXT)")
    conn.execute("CREATE TABLE orders (id INTEGER, user_id INTEGER, total INTEGER, status TEXT)")
    conn.executemany(
        "INSERT INTO users VALUES (?, ?, ?, ?)",
        [
            (42, "alice@example.com", "123-45-6789", "enterprise"),
            (99, "bob@example.com", "987-65-4321", "starter"),
        ],
    )
    conn.executemany(
        "INSERT INTO orders VALUES (?, ?, ?, ?)",
        [
            (1001, 42, 4800, "overdue"),
            (1002, 42, 1200, "paid"),
            (1003, 99, 250, "paid"),
        ],
    )

    policy = Policy(
        {
            "users": {
                "id": t.token("user"),
                "email": t.token("email"),
                "ssn": t.drop(),
                "plan": t.keep(),
            },
            "orders": {
                "id": t.token("order"),
                "user_id": t.token("user"),
                "total": t.keep(),
                "status": t.keep(),
            },
        },
        unmapped="error",
    )

    # --- 1. SQL AST Guard: block unsafe LLM-generated SQL before execution ---
    print("=== SQL AST Guard ===")
    unsafe_queries = [
        "SELECT * FROM users",
        "SELECT ssn AS status FROM users",
        "SELECT HEX(ssn) AS x FROM users",
        "WITH c AS (SELECT ssn AS hidden FROM users) SELECT hidden FROM c",
        "DELETE FROM users WHERE id = 42",
    ]
    for sql in unsafe_queries:
        try:
            policy.check_sql(sql, dialect="sqlite")
        except SQLGuardError as exc:
            print(f"BLOCKED: {sql}\n  -> {exc}")

    safe_sql = "SELECT id, email, plan FROM users WHERE plan = 'enterprise'"
    policy.check_sql(safe_sql, dialect="sqlite")
    print(f"ALLOWED: {safe_sql}\n")

    # --- 2. 1-line MCP / Agent Tool Wrapper ---
    print("=== Safe Multi-Step Agent Tool Loop (@s.cloak_tool) ===")
    masker = Masker(policy)

    with masker.session() as s:

        @s.cloak_tool(source="users", max_rows=50)
        def list_enterprise_users() -> sqlite3.Cursor:
            policy.check_sql(safe_sql, dialect="sqlite")
            return conn.execute(safe_sql)

        @s.cloak_tool(source="orders", allow={"user_id": "user"}, max_rows=50)
        def get_user_orders(user_id: int) -> sqlite3.Cursor:
            query = "SELECT id, user_id, total, status FROM orders WHERE user_id = ?"
            policy.check_sql(query, dialect="sqlite")
            return conn.execute(query, (user_id,))

        # Step 1: Agent fetches masked users (never sees real ID 42 or email)
        masked_users = list_enterprise_users()
        print("Tool 1 (list_enterprise_users) ->", masked_users)

        # Step 2: Agent passes the USER token into Tool 2; dbcloak detokenizes 42 internally
        user_token = masked_users[0]["id"]
        masked_orders = get_user_orders(user_id=user_token)
        print("Tool 2 (get_user_orders)       ->", masked_orders)

        # Step 3: Prompt-injection attempt: agent tries to pass an ORDER token into user_id
        order_token = masked_orders[0]["id"]
        try:
            get_user_orders(user_id=order_token)
        except TokenResolutionError as exc:
            print("BLOCKED tool injection         ->", exc)

        # Step 4: Unmask final user-facing reply
        email_token = masked_users[0]["email"]
        reply = f"Enterprise user {email_token} has overdue order {order_token} ($4800)."
        print("\nFinal unmasked answer:", s.unmask(reply))


if __name__ == "__main__":
    main()
