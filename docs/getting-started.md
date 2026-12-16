# Getting Started

## Installation

```bash
pip install dbcloak
```

Install optional extras only if you need them:

```bash
pip install "dbcloak[crypto]"      # FernetCipher for encrypted SQLiteVault
pip install "dbcloak[django]"      # Django ORM adapter
pip install "dbcloak[sqlalchemy]"  # SQLAlchemy 2.0 adapter
pip install "dbcloak[pydantic]"    # Pydantic v2 adapter
```

## Core Concepts

1. **`Policy`** classifies every column into one of three clear roles:
   - `t.token("namespace")` — **Echo-only** sensitive identifiers (emails, phones, names, IDs). Replaced with session-nonce tokens like `[[email-k7q2-1]]`.
   - `t.keep()` — **Reason-over** fields (dates, totals, statuses) kept real so LLM answers stay accurate.
   - `t.drop()` — **Never-send** secrets (passwords, national IDs, API keys).
   - Plus `t.nested(source)` for related models and `t.scrub_text()` for regex scrubbing in free-text columns.
2. **`Masker`** holds your `Policy`, `Vault`, adapter registry, optional `leak_guard`, and `on_event` audit hook.
3. **`MaskSession`** (`with masker.session() as s:`) scopes tokens, enforces `max_rows`, and provides `mask()`, `unmask()`, `unmask_stream()`, `aunmask_stream()`, `unmask_args()`, `prompt_hint()`, and `preview()`.

## Quick Example

```python
from dbcloak import Masker, Policy, transforms as t

policy = Policy(
    {
        "customers": {
            "id": t.token("customer"),
            "email": t.token("email"),
            "national_id": t.drop(),
            "amount_due": t.keep(),
        }
    },
    unmapped="error",
)

masker = Masker(policy)
with masker.session() as s:
    batch = s.mask(rows, source="customers", max_rows=200)
    prompt = f"{s.prompt_hint()}\n\n{batch.to_markdown()}"
    reply = call_any_llm(prompt)
    print(s.unmask(reply))
```
