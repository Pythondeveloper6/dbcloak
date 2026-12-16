# Masked History & Vaults

## Why Store Tokenized History?

If your database encrypts sensitive columns at rest, unmasking an LLM answer and writing it in clear into a `chat_history` table creates two exposures:

1. Decrypted PII now sits in plaintext in `chat_history`.
2. Replaying that history to the LLM on Turn 2 leaks the unmasked values back to the model.

## The `dbcloak` Pattern

1. Use a durable, encrypted `SQLiteVault` (with `FernetCipher` or your own KMS envelope `Cipher`).
2. Pass an explicit `session_id` (conversation ID) and `tenant_id`.
3. Store the LLM's **tokenized** reply directly in `chat_history` and replay the tokenized form on future turns.
4. Call `s.unmask(text, can_unmask=...)` **only at render time** so every reader is checked against their current permissions.

```python
from cryptography.fernet import Fernet
from dbcloak import FernetCipher, Masker, SQLiteVault

vault = SQLiteVault("vault.db", cipher=FernetCipher(Fernet.generate_key()))
masker = Masker(policy, vault=vault)

with masker.session(session_id="conv-77", tenant_id="acme") as s:
    rendered = s.unmask(
        stored_tokenized_reply,
        can_unmask=lambda ns, _meta: current_user.can_view(ns),
        denied_placeholder="[RESTRICTED]",
    )
```

!!! note "Authorize on Namespace"
    Because identical values in the same namespace share one token, `can_unmask` metadata reflects the source/field where the value was first seen. Always base authorization decisions on the **namespace** (e.g., `"email"`, `"phone"`, `"person"`).
