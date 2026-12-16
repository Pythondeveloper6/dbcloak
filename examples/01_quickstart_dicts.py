"""Example 1: Quickstart with raw SQL / plain dicts and preview().

Run with:
    uv run python examples/01_quickstart_dicts.py
"""

from __future__ import annotations

from dbcloak import Masker, Policy
from dbcloak import transforms as t


def fake_llm(person_token: str, email_token: str) -> str:
    """Stand-in for any LLM SDK (OpenAI, Anthropic, Gemini, LiteLLM)."""
    return (
        f"Top priority follow-up: contact {person_token} ({email_token}) regarding "
        f"their overdue invoice due on 2026-05-01 ($4,200)."
    )


def main() -> None:
    policy = Policy(
        {
            "customers": {
                "id": t.token("customer"),
                "email": t.token("email"),
                "full_name": t.token("person"),
                "national_id": t.drop(),  # Never sent to the LLM
                "due_date": t.keep(),  # Real dates stay accurate in prose
                "amount_due": t.keep(),  # Real amounts stay accurate in prose
                "notes": t.scrub_text(),  # Regex scrubs embedded emails/phones/SSNs
            }
        },
        unmapped="error",  # Fail closed if a new column appears unexpectedly
    )

    rows = [
        {
            "id": 101,
            "email": "ada.lovelace@example.com",
            "full_name": "Ada Lovelace",
            "national_id": "999-00-1234",
            "due_date": "2026-05-01",
            "amount_due": 4200,
            "notes": "Follow up with ada.lovelace@example.com before Friday.",
        },
        {
            "id": 102,
            "email": "grace.hopper@example.com",
            "full_name": "Grace Hopper",
            "national_id": "888-00-5678",
            "due_date": "2026-06-15",
            "amount_due": 1850,
            "notes": "Annual renewal confirmed.",
        },
    ]

    # CI drift check for raw-SQL / plain-dict tool outputs
    policy.validate_rows("customers", rows)

    masker = Masker(policy, leak_guard=True)

    with masker.session() as s:
        print("=== Local Developer Preview ===")
        print(s.preview(rows, source="customers"))
        print()

        batch = s.mask(rows, source="customers", max_rows=100)
        prompt = f"{s.prompt_hint()}\n\n{batch.to_markdown()}"

        print("=== Sent to LLM ===")
        print(prompt)
        print()

        first = batch.to_dicts()[0]
        llm_reply = fake_llm(first["full_name"], first["email"])
        print("=== Raw LLM Reply (still tokenized) ===")
        print(llm_reply)
        print()

        print("=== Unmasked for Authorized User ===")
        print(s.unmask(llm_reply))


if __name__ == "__main__":
    main()
