# Data Flow

How a value moves from a row in your database to an LLM prompt, out through a tool call, and back
to an authorized local viewer — and every `dbcloak` boundary it crosses on the way. See the
[Threat Model](threat-model.md) for what each control defends against and its documented
tradeoffs.

```mermaid
flowchart TD
    A["Authorization / RLS &amp; RetrievalGuard<br/>(app-level auth, DB RLS, RetrievalGuard.filter_authorized)"] --> B["Schema Policy<br/>(Policy: field classes, unmapped='error', check_sql)"]
    B --> C["MaskSession.mask / mask_text<br/>(tokenize rows &amp; free text into [[namespace-nonce-seq]])"]
    C --> D["Scoped encrypted Vault<br/>(MemoryVault / SQLiteVault / RedisVault / SQLAlchemyVault / DBAPIVault,<br/>partitioned by tenant_id + session_id)"]
    D --> E["Untrusted LLM Provider<br/>(sees only masked text &amp; tokens, never raw_value)"]
    E --> F["guard_tool_args<br/>(ToolContext + ToolArgPolicy authorize restoration per path/destination/purpose)"]
    F --> G["Authorized Tool<br/>(internal CRM, external webhook, ...)"]
    G --> H["guard_tool_result<br/>(mask untrusted tool output before it re-enters model context)"]
    H --> E
    E --> I["Authorized local restoration<br/>(unmask / unmask_stream / unmask_data, fresh can_unmask each call)"]
    I --> J["RedactingFilter / sanitize_telemetry / HashChainedAuditSink<br/>(logs &amp; audit never carry raw values)"]
```

## Step-by-step walkthrough

1. **Authorization / RLS and `RetrievalGuard`.** Before any `dbcloak` call, the trusted app
   backend has already scoped the query by application-level authorization and database
   row-level security. For retrieved documents or emails (RAG chunks, mailbox items),
   `RetrievalGuard.filter_authorized`/`authorize_item` additionally rejects — fails closed on —
   any item whose `tenant_id` doesn't match the caller's `RetrievalContext`, *before* any masking
   happens.

2. **Schema `Policy`.** `Policy` declares field classes (`echo_only`, `reason_over`,
   `never_send`, `nested`, `scrubbed`) per column/key. `unmapped="error"` and `policy.validate()`
   fail closed on new, unclassified columns. Where raw SQL is used instead of the ORM adapters,
   `policy.check_sql(require_tenant_column=...)` parses the SQL AST (via `dbcloak[sql]`) and
   blocks `SELECT *`, column aliasing, and queries missing a trusted tenant predicate.

3. **`MaskSession.mask` / `mask_text`.** The already-authorized, already-scoped rows or free text
   are tokenized into `[[namespace-nonce-seq]]` tokens. Each mapping is written through to the
   vault; nothing downstream of this step ever sees a raw value again unless it is explicitly
   restored.

4. **Scoped encrypted `Vault`.** `MemoryVault`, `SQLiteVault`, `RedisVault`, `SQLAlchemyVault`,
   and `DBAPIVault` all store the bidirectional `token <-> raw_value` mapping, partitioned by
   `(tenant_id, session_id)`. `SQLiteVault`/`RedisVault` bind AAD to that same partition so a
   ciphertext minted for one tenant/session cannot be decrypted under another's key material.

5. **Untrusted LLM Provider.** The model only ever receives masked text and tokens. It reasons
   over and can echo back the tokens, but it never has the raw value to leak, repeat, or launder
   through a paraphrase.

6. **`guard_tool_args` (`ToolContext` + `ToolArgPolicy`).** When the model calls a tool, token
   restoration is gated per argument path: the token's namespace must be declared in
   `ToolArgPolicy.paths` for that path, the `ToolContext.destination`/`purpose` must be allowed,
   and an optional `ToolArgPolicy.can_send` callback gets a final say. Anything that fails raises
   `UnauthorizedUnmaskError`/`PolicyError` rather than silently passing the token through or
   resolving it anyway.

7. **Authorized Tool.** Only values that passed step 6 reach the tool (internal CRM, external
   webhook, etc.) in their restored, raw form — scoped to exactly what that destination/purpose
   was allowed to receive.

8. **`guard_tool_result`.** The tool's response is untrusted: it may contain secrets, injected
   instructions, or data about another tenant. `guard_tool_result` masks it (via
   `MaskSession.mask`/`mask_text`, with optional `scrub_patterns`) before it re-enters model
   context, so untrusted tool output cannot plant raw values or new instructions.

9. **Authorized local restoration.** Once the conversation reaches a point where a human or
   downstream system needs the real value, `unmask`/`unmask_stream`/`unmask_data` restore tokens
   — but only after re-evaluating a fresh `CanUnmaskCallback` on *every* call. A callback is never
   cached across calls, so a mid-session permission change (e.g. a revoked role) takes effect
   immediately on the next restoration attempt.

10. **`RedactingFilter` / `sanitize_telemetry` / `HashChainedAuditSink`.** Anything that leaves
    the process as a log line, exception message, or telemetry payload passes through
    `RedactingFilter` (installed on a `logging.Logger`), `sanitize_exception`, or
    `sanitize_telemetry` first, so raw values and `TokenRecord` internals never reach a log
    aggregator or APM tool. `HashChainedAuditSink` records what happened (`AuditEvent`, which has
    no raw-value field) as a SHA-256 hash-chained JSONL stream that `HashChainedAuditSink.verify_chain`
    can later confirm was not tampered with.
