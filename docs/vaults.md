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

## Session Expiry (`ttl`)

`MemoryVault` and `SQLiteVault` both take an optional `ttl` (seconds). Once a session's last access is older than `ttl`, it is evicted lazily on its next access and treated as missing — reads fail closed rather than returning a stale record:

```python
from dbcloak import MemoryVault, SQLiteVault

memory_vault = MemoryVault(ttl=1800)  # evict a session 30 minutes after its last use
sqlite_vault = SQLiteVault("vault.db", allow_plaintext=True, ttl=1800)
```

`SQLAlchemyVault` and `DBAPIVault` (in `dbcloak.vault_sql`) have no `ttl` constructor argument — use their `purge()` method on a schedule instead (below). `RedisVault` expires keys natively via its own `ttl` (seconds), renewed on every write.

## Purging Idle Sessions (`purge`)

All vault backends expose a `purge` method to reclaim idle sessions, with a signature that matches each backend's storage model:

```python
# MemoryVault / SQLiteVault: evict sessions idle past `older_than` seconds.
removed = memory_vault.purge(older_than=86400)   # tokens removed
removed = sqlite_vault.purge(older_than=86400)

# SQLAlchemyVault / DBAPIVault (dbcloak.vault_sql): same idea, plus a choice of timestamp
# column and a `timedelta` or float for `older_than`.
from datetime import timedelta

removed_sessions = sql_vault.purge(older_than=timedelta(days=1), by="last_used_at")
```

Run `purge` on a recurring schedule (cron, Celery beat, etc.) rather than per-request.

## Cross-Session Subject Erasure

To fully forget one person's data — e.g. for a data-subject deletion request — erase it everywhere it was tokenized, not just in the current session. Two equivalent entry points:

```python
# From a live session: also clears the session's local caches for this value.
with masker.session(session_id="conv-77", tenant_id="acme") as s:
    removed = s.forget("email", "jane@example.com")

# Directly on the vault, across all of a tenant's sessions:
removed = vault.forget_value(tenant_id="acme", namespace="email", raw_value="jane@example.com")
```

Both return the number of token records deleted.

!!! warning "Cost and support vary by backend"
    - `MemoryVault` and `SQLiteVault` maintain data structures keyed for this lookup, so erasure is cheap.
    - `SQLAlchemyVault` / `DBAPIVault` (`dbcloak.vault_sql`) must decrypt and scan **every token row owned by the tenant** to find matches — it's **O(N)** in that tenant's token count, run inside one transaction. Records written before the vault's current AAD-version prefix cannot be decrypted without their original session ID and are left untouched.
    - `RedisVault` does not maintain a cross-session reverse index and raises `NotImplementedError` from `forget_value()` (and so from `session.forget()` too). Use `clear_session()` or TTL expiry for Redis instead.

    `session.forget()` re-raises whatever the vault raises: `VaultError` if the vault doesn't implement `forget_value` at all, `NotImplementedError` for `RedisVault`.

## Redacted Representations

`TokenRecord`, the in-memory `_MemorySession`, and the vault classes (`MemoryVault`, `SQLiteVault`) all have `__repr__`/`__str__` overrides that never print raw values, tokens' plaintext payloads, or session key material — only counts and non-sensitive metadata. This avoids accidental printing in logs, string formatting, and tracebacks; it does **not** stop a debugger or other privileged in-process code from inspecting these objects' actual attributes directly — redacted `repr`/`str` protects print-time output, not memory:

```python
>>> repr(token_record)
"TokenRecord(token='[[email-k7q2-1]]', namespace='email', value_type='str')"
>>> repr(memory_vault)
'MemoryVault(sessions=3, ttl=1800)'
```

For ad-hoc objects that aren't already redacted this way, use `dbcloak.logging_guard.safe_repr()` (see [SQL AST Guard & MCP / Agent Tools](sql-and-agents.md)).

## `RedisVault`: Key Prefixing Is Not Access Control

`RedisVault`'s `key_prefix` (default `"dbcloak"`) namespaces keys so one Redis instance can host multiple tenants — but it is **not** an authorization boundary. Anyone with command access to that Redis instance can read, write, or delete any key regardless of prefix.

Protect the instance itself:

- **Redis ACLs** scoped to this vault's key pattern (e.g. `~dbcloak:*`), so credentials used by the app can only touch its own keys.
- **TLS in transit**, since vault payloads are encrypted at rest by your `Cipher` but the session/lookup structure and traffic metadata are not protected by key prefixing alone.

```python
from dbcloak import RedisVault

vault = RedisVault(redis_client, cipher=cipher, ttl=3600, key_prefix="dbcloak:acme")
```
