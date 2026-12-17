<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg">
  <img alt="dbcloak" src="assets/logo-light.svg" height="64">
</picture>

<p><strong>Schema-aware, policy-driven, reversible data-masking middleware between Python databases/ORMs and LLMs.</strong></p>

<p>
  <a href="https://pypi.org/project/dbcloak/"><img alt="PyPI" src="https://img.shields.io/pypi/v/dbcloak.svg"></a>
  <a href="https://pepy.tech/projects/dbcloak"><img alt="Downloads" src="https://api.pepy.tech/personalized-badge/dbcloak?period=TOTAL&units=NONE&left_text=Downloads&right_color=BLUE"></a>
  <a href="https://github.com/Pythondeveloper6/dbcloak/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/Pythondeveloper6/dbcloak/actions/workflows/ci.yml/badge.svg"></a>
</p>

</div>

`dbcloak` protects sensitive database data across the full AI lifecycle:

1. **DB → LLM:** Policy-driven extraction that drops sensitive columns before they leave your app (and on Django QuerySets, never even selects them in SQL).
2. **LLM → History → Replay:** Store tokenized LLM replies in your chat history and replay them safely on later turns.
3. **History → Reader:** Permission-aware unmask-on-read (`can_unmask`) backed by durable encrypted vaults.
4. **Compliance & CI:** Fail-closed `unmapped="error"` mode, `policy.validate()` schema-drift checks, and structured `AuditEvent` hooks.

## Next Steps

- [Getting Started](getting-started.md)
- [ORM & Raw SQL Adapters](adapters.md)
- [SQL Guard & MCP Agents](sql-and-agents.md)
- [Masked History & Vaults](vaults.md)
- [Examples](examples.md)
- [Threat Model](threat-model.md)
- [Going to Production](production.md)
