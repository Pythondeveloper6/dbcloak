"""Example 3: Durable Masked Chat History + Safe Replay + Permission-Aware Unmask on Read.

Demonstrates how to keep encrypted DB data out of plaintext `chat_history` tables:
1. Store the LLM's reply *still tokenized* in your history table.
2. Replay the *tokenized* history to the LLM on Turn 2 (no Turn 2 leakage!).
3. Unmask *only at render time* with a `can_unmask` permission check backed by
   an encrypted `SQLiteVault` (FernetCipher).

Run with:
    uv run python examples/03_masked_history_and_permissions.py
"""

from __future__ import annotations

import tempfile
from pathlib import Path

from cryptography.fernet import Fernet

from dbcloak import FernetCipher, Masker, Policy, SQLiteVault
from dbcloak import transforms as t


def main() -> None:
    policy = Policy(
        {
            "patients": {
                "id": t.token("patient"),
                "full_name": t.token("person"),
                "email": t.token("email"),
                "phone": t.token("phone"),
                "appointment_date": t.keep(),
            }
        }
    )

    with tempfile.TemporaryDirectory() as tmp:
        vault_path = Path(tmp) / "conversation_vault.db"
        cipher = FernetCipher(Fernet.generate_key())
        vault = SQLiteVault(vault_path, cipher=cipher)

        masker = Masker(policy, vault=vault)
        chat_history: list[dict[str, str]] = []

        # --- Turn 1: Fetch DB data, mask, call LLM, store TOKENIZED reply ---
        with masker.session(session_id="conv-77", tenant_id="clinic-a", actor_id="dr-lee") as s:
            batch = s.mask(
                [
                    {
                        "id": 501,
                        "full_name": "Maya Lin",
                        "email": "maya.lin@example.com",
                        "phone": "+1-555-0199",
                        "appointment_date": "2026-07-10",
                    }
                ],
                source="patients",
            )
            row = batch.to_dicts()[0]
            # Simulated LLM reply referencing the tokens
            tokenized_reply = (
                f"Reminder for {row['full_name']} ({row['email']}, {row['phone']}): "
                f"appointment confirmed for {row['appointment_date']}."
            )
            # Store STILL TOKENIZED in chat_history — zero plaintext PII at rest!
            chat_history.append({"role": "assistant", "content": tokenized_reply})

        print("=== Stored in chat_history (safe to store & replay on Turn 2) ===")
        print(chat_history[0]["content"])
        print()

        # --- Later: Resume conversation & unmask on read with RBAC ---
        with masker.session(session_id="conv-77", tenant_id="clinic-a") as s:
            stored = chat_history[0]["content"]

            # Doctor has permission to view person, email, and phone
            doctor_view = s.unmask(
                stored,
                can_unmask=lambda ns, _meta: ns in {"person", "email", "phone"},
            )
            print("=== Rendered for Doctor (full access) ===")
            print(doctor_view)
            print()

            # Front-desk viewer can see name, but NOT email or phone
            desk_view = s.unmask(
                stored,
                can_unmask=lambda ns, _meta: ns == "person",
                denied_placeholder="[RESTRICTED]",
            )
            print("=== Rendered for Front Desk (restricted) ===")
            print(desk_view)


if __name__ == "__main__":
    main()
