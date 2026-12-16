# dbcloak

**Schema-aware, policy-driven, reversible data-masking middleware between Python databases/ORMs and LLMs.**

`dbcloak` protects sensitive database data across the full AI lifecycle:

1. **DB → LLM:** Policy-driven extraction that drops sensitive columns before they leave your app (and on Django QuerySets, never even selects them in SQL).
2. **LLM → History → Replay:** Store tokenized LLM replies in your chat history and replay them safely on later turns.
3. **History → Reader:** Permission-aware unmask-on-read (`can_unmask`) backed by durable encrypted vaults.
4. **Compliance & CI:** Fail-closed `unmapped="error"` mode, `policy.validate()` schema-drift checks, and structured `AuditEvent` hooks.

## Next Steps

- [Getting Started](getting-started.md)
- [ORM & Raw SQL Adapters](adapters.md)
- [Masked History & Vaults](vaults.md)
- [Threat Model](threat-model.md)
