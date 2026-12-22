"""One tool registration, one session per request: MCP servers and agent frameworks.

``cloak_tool`` accepts a callable that returns the current session, so the same wrapped function
works with FastMCP (``mcp.tool(find_orders)``), Pydantic AI (``Agent(..., tools=[find_orders])``)
and LangChain (``tool(find_orders)``). This script needs none of them.
"""

from __future__ import annotations

from contextvars import ContextVar

from dbcloak import Masker, MaskSession, Policy, cloak_tool, known_values
from dbcloak import transforms as t

ORDERS = [{"email": "alex@example.com", "note": "Alex asked for a refund", "total": 40}]
NAMES = known_values(["Alex Smith", "أحمد إبراهيم"], parts=True)

policy = Policy(
    {
        "orders": {
            "email": t.token("email"),
            "note": t.scrub_text(recognizers=NAMES),
            "total": t.keep(),
        }
    }
)
masker = Masker(policy)
current_session: ContextVar[MaskSession] = ContextVar("current_session")


@cloak_tool(current_session.get, source="orders", allow={"email": "email"})
def find_orders(email: str) -> list[dict[str, object]]:
    """Find the orders of a customer."""
    return [row for row in ORDERS if row["email"] == email]


def handle_request(tenant_id: str, session_id: str) -> None:
    with masker.session(tenant_id=tenant_id, session_id=session_id) as session:
        reset = current_session.set(session)
        try:
            prompt = session.mask_text("Did احمد ابراهيم or Alex order?", recognizers=NAMES)
            print("To the model :", prompt)

            # The model asks for the tool with the token it was given.
            email_token = session.mask([ORDERS[0]], source="orders").to_dicts()[0]["email"]
            print("Tool returns :", find_orders(email=email_token))

            # Models sometimes drop the brackets; repair restores tokens the session knows.
            reply = f"I found an order for {email_token.strip('[]')}."
            print("To the user  :", session.unmask(reply, repair_near_miss=True))
        finally:
            current_session.reset(reset)


if __name__ == "__main__":
    handle_request("acme", "chat-1")
