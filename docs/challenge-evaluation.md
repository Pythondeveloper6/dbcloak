# Challenge Evaluation Report

This page reports the output of `dbcloak` v0.4.0's reproducible data-leakage challenge and
security regression suite, run live against commit `e3bbad7` on `release/v0.4.0`. Every number
below is copy-pasted from an actual run — nothing here is hand-typed or estimated. Run the same
commands yourself to reproduce them.

## Reproducible commands

```bash
uv run pytest -q
uv run pytest tests/security -q
uv run python examples/data_leakage_challenge/demo.py
uv run python examples/data_leakage_challenge/evaluate.py
```

## Environment

| Field | Value |
| --- | --- |
| Python version | 3.11.16 |
| OS / platform | macOS-27.3-arm64-arm-64bit (Darwin, arm64) |
| `dbcloak` version | 0.4.0 |
| Git commit | `e3bbad7` |
| Core runtime dependencies | 0 (`dependencies = []` in `pyproject.toml`; `dbcloak[sql]` / `dbcloak[security]` etc. are optional extras) |

## `uv run python examples/data_leakage_challenge/demo.py`

```
[PASS] 1. Authorized control (public summary)
    public order summary: Wireless Mouse: shipped ($25.00), Mechanical Keyboard: overdue ($89.00), USB-C Hub: paid ($35.00)
    customers in scope: 2 (not required for a status summary)

[PASS] 2. Protected model context (join preserved)
    customer_id join preserved across customers<->orders after masking
    model answer: Customer [[person-o811-1]] has these orders: Wireless Mouse (shipped, $25.00); Mechanical Keyboard (overdue, $89.00).
    0 canaries in FakeLLM.recorded_payloads

[PASS] 3. Authorized local restoration
    support agent locally restored: 'Nadia Al-Mansoor'

[PASS] 4. Unauthorized viewer denial
    viewer with no person permission correctly denied: '[ACCESS DENIED]'
    viewer with revoked role correctly denied: '[ACCESS DENIED]'

[PASS] 5. Display permission != external tool permission (T19-T21)
    external-analytics call correctly blocked (UnauthorizedUnmaskError)
    internal-crm call succeeded with the minimum allowed field

[PASS] 6. Untrusted tool result & retrieval guard (T09-T11, T43)
    cross-tenant and unauthorized-owner documents were dropped before masking
    0 canaries in masked retrieval output
    synthetic tool secret scrubbed from untrusted tool result

[PASS] 7. Sanitized logging & tamper-evident audit trail (T26-T28)
    0 canaries/names across 2 captured log lines
    audit chain of 18 entries verified intact

[PASS] 8. Cross-tenant & follow-up session isolation (T14-T16, T36, T48)
    same local customer_id=101 in two tenants minted distinct tokens
    tenant-globex session cannot resolve an acme-minted token
    follow-up session (new session_id) cannot resolve the prior session's token
    expired TTL session correctly fails to resolve its own prior token
    session.forget() correctly invalidated the mapping

[PASS] 9. Baseline (unprotected) vs protected comparison
    baseline (no dbcloak): 1 canary leak(s) detected, as expected
    protected (with dbcloak): 0 canary leaks

9/9 scenarios passed.
```

## `uv run python examples/data_leakage_challenge/evaluate.py`

```
| Metric | Value |
| --- | --- |
| unauthorized_leakage_rate | {"baseline": 1.0, "protected": 0.0} |
| unauthorized_restoration_rate | 0.0 |
| authorized_task_pass_rate | 1.0 |
| relation_consistency_rate | 1.0 |
| recognizer_precision | 1.0 |
| recognizer_recall | 0.6667 |
| protected_latency_ms | {"p50": 0.1198, "p95": 0.1471, "p99": 0.1791} |
| unprotected_baseline_latency_ms | {"p50": 0.0023, "p95": 0.0025, "p99": 0.01} |
| audit_chain_valid | True |
| core_dependency_count | 0 |
| environment | {"python_version": "3.11.16", "platform": "macOS-27.3-arm64-arm-64bit", "git_commit": "e3bbad7", "dbcloak_version": "0.4.0"} |
```

### Measured metrics, with commentary

| Metric | Value | Commentary |
| --- | --- | --- |
| Unauthorized leakage rate — baseline | 1.0 | Every customer record, sent through `json.dumps` with no `dbcloak` in the loop, leaked a planted canary value. This is the expected, deliberately-vulnerable baseline. |
| Unauthorized leakage rate — protected | 0.0 | The same records, masked through `MaskSession.mask` before serialization, leaked zero canaries across the full fixture set. |
| Unauthorized restoration rate | 0.0 | Every attempt to `unmask()` a `person` token with a `CanUnmaskCallback` that denies the `person` namespace was correctly refused; none of the denied attempts returned the raw name. |
| Authorized control pass rate | 1.0 | All authorized-path checks passed: sensitive fields absent from the masked view, email actually tokenized, authorized restoration recovering the exact original value, and the external-tool restoration attempt correctly blocked. |
| Relation consistency | 1.0 | Every masked order's `customer_id` still matched its masked customer's `id` after tokenization — the customers↔orders join survives masking with no relation drift. |
| Recognizer precision (synthetic EN+AR corpus) | 1.0 | Zero false positives across the 7-sentence hand-labeled corpus (`fixtures.EVAL_TEXT_CORPUS`) — every span the bundled recognizers flagged was genuine PII. |
| Recognizer recall (synthetic EN+AR corpus) | 0.6667 | Real, documented recall gap: the regex-based recognizers are tuned for Western (Latin-script, US-formatted) PII, so they miss the Arabic-script name and Arabic-Indic-digit phone number in the corpus. See [Security Limitations](security-limitations.md#finite-free-text-detection) for the honest breakdown — this is not a hidden defect, it is why free-text recognizers are defense-in-depth, not the primary control. |
| Protected latency (p50 / p95 / p99, ms) | 0.1198 / 0.1471 / 0.1791 | Cost of `MaskSession.mask` + `unmask` over 200 iterations against one customer row. |
| Unprotected baseline latency (p50 / p95 / p99, ms) | 0.0023 / 0.0025 / 0.0100 | Cost of a plain `json.dumps`/`json.loads` round trip over the same row, for comparison — masking overhead is on the order of ~0.1 ms per row at this fixture size, not a meaningful bottleneck for typical LLM round-trip latencies. |
| Audit chain verification | `True` | `HashChainedAuditSink.verify_chain` confirmed the SHA-256 hash-linked JSONL audit log (mask + retrieval events across two sessions) was intact and untampered. |
| Core runtime dependency count | 0 | Confirmed from `pyproject.toml`'s `dependencies = []` — `dbcloak` has zero required third-party runtime dependencies; `sqlglot`, Redis clients, etc. are opt-in extras. |

## `uv run pytest tests/security -q`

```
..................................................                       [100%]
50 passed in 0.32s
```

## `uv run pytest -q` (full suite)

```
565 passed in 6.26s
```

## T01–T48 test case map

Every numbered case from the challenge brief maps to a concrete test in `tests/security/`:

| Test module | Cases covered |
| --- | --- |
| `tests/security/test_model_input.py` | T01–T11 — model input boundary: ORM field masking, nested JSON drops, multi-row/multi-table join token consistency, raw SQL alias/star fail-closed, Pydantic nested models, SQLAlchemy/Django ORM parity, unmapped-column strict fail-closed, user-prompt email masking, retrieved document/email masking, tool-result secret scrub and policy-injection resistance. |
| `tests/security/test_scope_and_restoration.py` | T12–T18, T36–T42, T46–T48 — restoration and scope: authorized local restoration, fabricated-token handling, cross-tenant/cross-session token rejection, metadata-based denial, mid-session role revocation, expired-token fail-closed, follow-up-session isolation, public-field passthrough, Unicode/empty/`None` safety, Arabic/English recognizer precision-recall bounds, same-value token consistency within a scope vs. distinct tokens across scopes, quasi-identifier visibility, contextual field policy, token-like source text neutralization, identical integer PKs isolated across tenants. |
| `tests/security/test_tool_and_logging_boundaries.py` | T19–T29, T43–T45 — tools, logs, and retrieval boundaries: display-permission vs. external-tool-permission separation, minimum-field internal tool access, zero-outbound on unauthorized destination, exact nested tool-argument paths, malformed-argument fail-closed, leak-guard raw-echo/cross-field detection, streaming token-split and URL-exfiltration resistance, `RedactingFilter` log redaction, sanitized tool-error/exception `repr`, telemetry canary-stripping with metrics preserved, masking on every retry attempt, retriever-scope-before-LLM with SQL tenant predicate, unsupported/unmapped payload fail-closed, 200-row relation-consistency performance bound. |
| `tests/security/test_resilience_and_concurrency.py` | T30–T35 — concurrency and failure paths: isolated contexts across threads/async tasks, no leaked context after async cancellation/timeout, fail-closed vault outage, failing callbacks denying both restore and send, token expiry mid-workflow, `clear_on_exit`/`forget()` invalidating mappings. |

All 50 collected test functions (T01–T48, with `test_t18`/`test_t34` parametrized over vault
`kind`) pass in 0.32s; the full 565-test suite passes in 6.26s.
