# Going to Production

Seven checks, in the order you usually hit them.

## 1. Create the vault tables in a migration

The application role should not need DDL rights. Generate the statements once, apply them with your migration tool, and turn off table creation at runtime.

```python
from dbcloak import SQLAlchemyVault, vault_ddl

print(vault_ddl(dialect="postgresql"))  # paste into a migration

vault = SQLAlchemyVault(engine, cipher=cipher, create_tables=False)
```

`DBAPIVault` takes the same `create_tables=False`. Use a shared vault (`SQLAlchemyVault`, `DBAPIVault` or `RedisVault`) as soon as more than one process or host serves the same conversations.

## 2. Scope every session, and keep the key out of the database

- Pass `session_id=conversation_id` **and** `tenant_id`, both taken from the authenticated request and never from the client payload or the model.
- Load the cipher key from your KMS or key vault. Use `AESGCMCipher` (`pip install 'dbcloak[crypto]'`) or implement the `Cipher` protocol on top of envelope encryption.
- A key stored next to the vault tables protects nothing from someone who can read those tables.

```python
from dbcloak import AESGCMCipher, Masker

cipher = AESGCMCipher(load_key_from_kms())
masker = Masker(policy, vault=vault)

with masker.session(session_id=conversation_id, tenant_id=tenant_id) as s:
    ...
```

## 3. Store tokenized history, unmask on read

Persist the model's reply **as it came back, with tokens**, and replay that form on later turns. Unmask only while rendering for a specific reader:

```python
rendered = s.unmask_many(
    [message.content for message in page],
    can_unmask=lambda namespace, _meta: reader.can_view(namespace),
    denied_placeholder="[RESTRICTED]",
    unresolved="placeholder",
    block_urls=True,
)
```

`unmask_many()` looks each unique token up once and emits one audit event for the page. Never write its output back to history.

## 4. Harden user-facing output

| Option | What it does |
|--------|--------------|
| `block_urls=True` | Tokens inside URLs and Markdown link or image targets are not restored, so a rendered answer cannot send values to another host. |
| `unresolved="placeholder"` | A token the model invented, or one that was purged, renders as `[UNRESOLVED]` and not as raw token syntax. |
| `repair_near_miss=True` | A known token that the model slightly damaged (spaces, case, escaped or missing brackets) is still restored. |

!!! warning "Single-bracket repair is a tradeoff"
    Repair also accepts `[person-ab12-1]`, with single brackets, and a bare `person-ab12-1`. It only fires for a token that exists in the current session, but text that happens to quote such a string (a log excerpt, documentation about tokens) will be restored to the real value. Leave repair off where replies may legitimately contain that shape.

`block_urls` is lexical. Keep your renderer's own link and image allowlist.

## 5. Back up the vault with the database it protects

Tokenized history is unreadable without its vault. **If the vault is lost, stored history cannot be restored.** Back up the vault on the same schedule as the history it belongs to, restore the two to the same point in time, and back up the cipher key separately. Test the restore.

## 6. Set retention and rehearse key rotation

```python
from datetime import timedelta

vault.purge(older_than=timedelta(days=90), by="last_used_at")
```

Run it on a schedule, and match the window to how long you keep the history itself. `last_used_at` moves on token writes, not on reads, so an old conversation that is only being viewed can still expire.

```python
vault.rewrap(AESGCMCipher(load_key_from_kms(version="next")))
```

`rewrap()` runs in one transaction. Pause other users of the vault during the rotation, then reopen them with the new cipher. Take a backup first and keep the old key until you have verified reads.

## 7. Gate the release in CI

Check that the policy still matches the live schema, and that your actual model returns tokens intact:

```python
from dbcloak import fidelity_check


def test_policy_matches_schema():
    policy.validate_database(engine, {"customers": "customers"})


def test_model_keeps_tokens():
    with masker.session() as s:
        report = fidelity_check(
            s,
            sample_rows,
            source="customers",
            call_model=call_your_model,  # (system_prompt, user_prompt) -> reply
            prompts=["Summarize these customers.", "Draft a reply to the first one."],
            runs=5,
        )
    assert report.fidelity_rate >= 0.95, report
```

Without a test suite, run the schema check as its own CI step. It needs the `sqlalchemy` extra and
the database driver, and reads the URL from the environment:

```bash
export DATABASE_URL=postgresql+psycopg://...   # or --url-env OTHER_NAME
dbcloak check myapp.privacy:policy customers=public.customers orders=orders
```

It exits `0` when in sync, `1` when a column has no rule, and `2` when it could not run. It imports
your policy module, so run it only on code you trust. For `column_map` or encrypted columns, call
`policy.validate_database()` yourself.

Use synthetic `sample_rows`. Re-run the fidelity check whenever you change the model, the system prompt or the output format.
