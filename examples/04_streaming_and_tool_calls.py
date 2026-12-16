"""Example 4: Async Streaming Unmasking (FastAPI-style) + Safe Agent Tool-Call Loops.

Run with:
    uv run python examples/04_streaming_and_tool_calls.py
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator

from dbcloak import Masker, Policy, TokenResolutionError
from dbcloak import transforms as t


async def fake_llm_stream(token_text: str) -> AsyncIterator[str]:
    """Simulate an LLM streaming 3-character chunks that split tokens mid-delimiter."""
    for i in range(0, len(token_text), 3):
        yield token_text[i : i + 3]
        await asyncio.sleep(0)


async def main() -> None:
    policy = Policy(
        {
            "users": {"id": t.token("user"), "email": t.token("email")},
            "orders": {"id": t.token("order"), "user_id": t.token("user"), "total": t.keep()},
        }
    )
    masker = Masker(policy)

    with masker.session() as s:
        users = s.mask([{"id": 42, "email": "alice@example.com"}], source="users")
        orders = s.mask([{"id": 9001, "user_id": 42, "total": 250}], source="orders")

        user_tok = users.to_dicts()[0]["id"]
        email_tok = users.to_dicts()[0]["email"]
        order_tok = orders.to_dicts()[0]["id"]

        # 1. Multi-step agent tool call: detokenize args with strict namespace allowlist
        tool_args = {"user_id": user_tok, "include_archived": False}
        real_args = s.unmask_args(tool_args, allow={"user_id": "user"})
        print("Validated tool args for DB query:", real_args)  # {'user_id': 42, ...}

        # 2. Prompt-injection defense: LLM tries to pass an ORDER token into user_id
        try:
            s.unmask_args({"user_id": order_tok}, allow={"user_id": "user"})
        except TokenResolutionError as exc:
            print("Blocked cross-namespace tool injection:", exc)

        # 3. Async streaming unmask (tokens split across 3-char chunks)
        raw_stream_text = f"Sent receipt for order {order_tok} to {email_tok}."
        print("Streamed unmasked output: ", end="")
        async for chunk in s.aunmask_stream(fake_llm_stream(raw_stream_text)):
            print(chunk, end="", flush=True)
        print()


if __name__ == "__main__":
    asyncio.run(main())
