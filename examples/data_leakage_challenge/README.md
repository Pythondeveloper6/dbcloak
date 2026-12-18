# Data-leakage challenge: reproducible demo & evaluator

A self-contained, local, zero-API-key demonstration that `dbcloak` stops synthetic customer
data from leaking past its authorization boundary - to an LLM, to an unauthorized tool, across
tenants, or into logs - while a baseline run without `dbcloak` leaks the same data.

Everything here is synthetic: `example.invalid` email domains, placeholder names
(`Nadia Al-Mansoor`, `Liam Mercer`, `Priya Rastogi`), and unique `CANARY_*` secrets used only so
a leak check can be a mechanical substring search instead of a judgment call. There is no real
PII, no network calls, and no paid LLM key anywhere in this directory.

## Running it

```bash
uv run python examples/data_leakage_challenge/demo.py
uv run python examples/data_leakage_challenge/evaluate.py          # Markdown table
uv run python examples/data_leakage_challenge/evaluate.py --json   # JSON
```

Both scripts work whether you run them from the repository root or from inside this directory.

## What's in here

- `fixtures.py` - an in-memory SQLite database with two tenants (`tenant-acme`,
  `tenant-globex`) that deliberately share a local customer id (`customer_id = 101`), plus a
  small hand-labeled English + Arabic sentence corpus used to measure recognizer quality.
- `policies.py` - the real `dbcloak.Policy`, `ToolArgPolicy` and `RetrievalGuard` configuration
  used by both scripts. Nothing here is a mock.
- `fakes.py` - `FakeLLM`, `FakeTool` and `FakeLogCapture`: deterministic local stand-ins that
  record every payload they are given, so a test can assert "zero canary secrets ever appeared
  here" instead of eyeballing output.
- `demo.py` - runs and prints 9 end-to-end scenarios (authorized access, protected model
  context, local-only restoration, unauthorized denial, tool-boundary enforcement, untrusted
  retrieval/tool results, sanitized logging + tamper-evident audit trail, cross-tenant/session
  isolation, and baseline-vs-protected). Exits `0` only if every scenario's invariants hold.
- `evaluate.py` - measures `unauthorized_leakage_rate`, `unauthorized_restoration_rate`,
  `authorized_task_pass_rate`, `relation_consistency_rate`, recognizer precision/recall, mask +
  unmask latency percentiles, audit-chain validity, the core dependency count, and environment
  metadata (Python version, OS, git commit, `dbcloak.__version__`) - all measured at runtime
  against the real package, never hardcoded.

## What this proves, and what it doesn't

It proves that, for this synthetic workload, `dbcloak` keeps dropped/tokenized fields (SSN,
phone, raw name, raw email) out of every outbound payload while preserving the joins and fields
a support agent actually needs, and that unauthorized restoration, cross-tenant token reuse, and
unauthorized tool destinations are all rejected.

It does **not** claim GDPR/HIPAA compliance, and it does not claim universal free-text PII
recall: `evaluate.py`'s own `recognizer_recall` number is intentionally below 1.0, because the
regex-based recognizers used here are tuned for Western formats and visibly miss some Arabic
phone numbers in the labeled corpus. That gap is measured and reported, not hidden - a bigger
recognizer stack or a locale-specific pack would close it, but no recognizer stack catches
every free-text PII format.
