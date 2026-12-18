# Challenge Evaluation Report

This page reports the output of `dbcloak` v0.4.0's reproducible data-leakage demo and security
regression suite, run live against commit `983dde7` on `release/v0.4.0`. Every number below is
copy-pasted from an actual run — nothing here is hand-typed or estimated. Run the same commands
yourself to reproduce them.

## Attribution

Our independently designed T01–T48 regression suite is informed by the published
[Drawerrr AI Data Leakage Safety Challenge](https://www.drawerrr.com/challenge/ai-privacy-and-data-governance/data-leakage-and-privacy-protection)
requirements and covers the documented supported data boundaries. **It is not an official
Drawerrr test suite**, and passing it is not a certification of `dbcloak` by Drawerrr or anyone
else. We cite the published challenge only as the source of the evaluation goals and categories
(unauthorized leakage, authorized restoration, cross-tenant isolation, tool/retrieval boundaries,
logging/audit) that shaped how we designed our own cases.

In addition to the 48 named T01–T48 cases (50 test executions, since `test_t18`/`test_t34` are
parametrized over vault `kind`), a separate pre-release security review added the captured-sink
regression module `tests/security/test_review_regressions.py` (10 test executions), bringing
`tests/security/` to 60 test executions in total, out of 662 tests in the full suite at 94%
statement coverage.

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
| Git commit | `983dde7` |
| Core runtime dependencies | 0 (`dependencies = []` in `pyproject.toml`; `dbcloak[sql]` / `dbcloak[security]` etc. are optional extras) |
| Sample sizes | `customers=3`, `orders=4`, `documents=3`, `eval_sentences=7`, `latency_iterations=200` |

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
    audit chain of 25 entries verified intact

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
| protected_latency_ms | {"p50": 0.1204, "p95": 0.1515, "p99": 0.1778} |
| unprotected_baseline_latency_ms | {"p50": 0.0023, "p95": 0.003, "p99": 0.0053} |
| added_overhead_ms | {"p50": 0.1181, "p95": 0.1485, "p99": 0.1725} |
| audit_chain_valid | True |
| core_dependency_count | 0 |
| environment | {"python_version": "3.11.16", "platform": "macOS-27.3-arm64-arm-64bit", "git_commit": "983dde7", "dbcloak_version": "0.4.0"} |
```

### Measured metrics, with commentary

| Metric | Value | Commentary |
| --- | --- | --- |
| Unauthorized leakage rate — baseline | 1.0 | Every customer record, sent through `json.dumps` with no `dbcloak` in the loop, leaked a planted canary value. This is the expected, deliberately-vulnerable baseline. |
| Unauthorized leakage rate — protected | 0.0 | The same records, masked through `MaskSession.mask` before serialization, leaked zero canaries across the full fixture set. This `0.0` applies **only** to these evaluated synthetic fixtures/canaries, under the policies and guards configured in `examples/data_leakage_challenge/policies.py` — it is not a universal leakage guarantee for arbitrary data, policies, or deployments. |
| Unauthorized restoration rate | 0.0 | Every attempt to `unmask()` a `person` token with a `CanUnmaskCallback` that denies the `person` namespace was correctly refused; none of the denied attempts returned the raw name. |
| Authorized control pass rate | 1.0 | All authorized-path checks passed: sensitive fields absent from the masked view, email actually tokenized, authorized restoration recovering the exact original value, and the external-tool restoration attempt correctly blocked. |
| Relation consistency | 1.0 | Every masked order's `customer_id` still matched its masked customer's `id` after tokenization — the customers↔orders join survives masking with no relation drift. |
| Recognizer precision (synthetic EN+AR corpus) | 1.0 | Zero false positives across the 7-sentence hand-labeled corpus (`fixtures.EVAL_TEXT_CORPUS`) — every span the bundled recognizers flagged was genuine PII. |
| Recognizer recall (synthetic EN+AR corpus) | 0.6667 | Real, documented recall gap on a 7-sentence synthetic corpus: the regex-based recognizers are tuned for Western (Latin-script, US-formatted) PII, so they miss the Arabic-script name and Arabic-Indic-digit phone number in the corpus. This is a finite free-text detection limitation, kept transparent and reported separately from schema-driven structured masking, which does not depend on pattern matching. See [Security Limitations](security-limitations.md#finite-free-text-detection) for the full breakdown — this is not a hidden defect, it is why free-text recognizers are defense-in-depth, not the primary control. |
| Protected latency (p50 / p95 / p99, ms) | 0.1204 / 0.1515 / 0.1778 | **Elapsed wall-clock time** for `MaskSession.mask` + `unmask`, averaged over 200 iterations against **one** synthetic customer row on the stated hardware (see Environment above). This is a microbenchmark data point, not a general production latency guarantee — real latency depends on row count, policy shape, vault backend, and hardware. |
| Unprotected baseline latency (p50 / p95 / p99, ms) | 0.0023 / 0.003 / 0.0053 | Cost of a plain `json.dumps`/`json.loads` round trip over the same single row, for comparison. |
| Added overhead (p50 / p95 / p99, ms) | 0.1181 / 0.1485 / 0.1725 | Protected latency minus unprotected baseline latency, i.e. the overhead `dbcloak` itself added for one synthetic row across 200 iterations on this hardware — roughly ~0.1 ms/row at this fixture size, not a meaningful bottleneck for typical LLM round-trip latencies, but not a claim about larger batches or different hardware either. |
| Audit chain verification | `True` | `HashChainedAuditSink.verify_chain` confirmed the SHA-256 hash-linked JSONL audit log (mask + retrieval events across two sessions) was intact and untampered. |
| Core runtime dependency count | 0 | Confirmed from `pyproject.toml`'s `dependencies = []` — `dbcloak` has zero required third-party runtime dependencies; `sqlglot`, Redis clients, etc. are opt-in extras. |

## `uv run pytest tests/security -q`

```
............................................................             [100%]
60 passed in 0.31s
```

## `uv run pytest -q` (full suite)

```
662 passed in 6.35s
```

Measured with `uv run pytest --cov=dbcloak --cov-report=term -q`: 662 tests pass at 94%
statement coverage of `src/dbcloak/` (4,048 statements, 245 missed).

## T01–T48 test case map

> Our independently designed T01–T48 regression suite is informed by the published
> [Drawerrr AI Data Leakage Safety Challenge](https://www.drawerrr.com/challenge/ai-privacy-and-data-governance/data-leakage-and-privacy-protection)
> requirements and covers the documented supported data boundaries. It is not an official
> Drawerrr test suite.

Each numbered case below is a `dbcloak`-authored test informed by the challenge's published
goals and categories, mapped to a concrete test in `tests/security/`:

| Test module | Cases covered |
| --- | --- |
| `tests/security/test_model_input.py` | T01–T11 — model input boundary: ORM field masking, nested JSON drops, multi-row/multi-table join token consistency, raw SQL alias/star fail-closed, Pydantic nested models, SQLAlchemy/Django ORM parity, unmapped-column strict fail-closed, user-prompt email masking, retrieved document/email masking, tool-result secret scrub and policy-injection resistance. |
| `tests/security/test_scope_and_restoration.py` | T12–T18, T36–T42, T46–T48 — restoration and scope: authorized local restoration, fabricated-token handling, cross-tenant/cross-session token rejection, metadata-based denial, mid-session role revocation, expired-token fail-closed, follow-up-session isolation, public-field passthrough, Unicode/empty/`None` safety, Arabic/English recognizer precision-recall bounds, same-value token consistency within a scope vs. distinct tokens across scopes, quasi-identifier visibility, contextual field policy, token-like source text neutralization, identical integer PKs isolated across tenants. |
| `tests/security/test_tool_and_logging_boundaries.py` | T19–T29, T43–T45 — tools, logs, and retrieval boundaries: display-permission vs. external-tool-permission separation, minimum-field internal tool access, zero-outbound on unauthorized destination, exact nested tool-argument paths, malformed-argument fail-closed, leak-guard raw-echo/cross-field detection, streaming token-split and URL-exfiltration resistance, `RedactingFilter` log redaction, sanitized tool-error/exception `repr`, telemetry canary-stripping with metrics preserved, masking on every retry attempt, retriever-scope-before-LLM with SQL tenant predicate, unsupported/unmapped payload fail-closed, 200-row relation-consistency performance bound. |
| `tests/security/test_resilience_and_concurrency.py` | T30–T35 — concurrency and failure paths: isolated contexts across threads/async tasks, no leaked context after async cancellation/timeout, fail-closed vault outage, failing callbacks denying both restore and send, token expiry mid-workflow, `clear_on_exit`/`forget()` invalidating mappings. |
| `tests/security/test_review_regressions.py` | 10 additional captured-sink regressions added during a pre-release security review — not part of the T01–T48 numbering, but exercising the same captured-sink style (`FakeLLM`, `FakeTool`, log capture) against findings from that review. |

All 50 collected T01–T48 test functions (with `test_t18`/`test_t34` parametrized over vault
`kind`) plus the 10 `test_review_regressions.py` cases bring `tests/security/` to 60 passing test
executions; the full 662-test suite passes at 94% statement coverage (4,048 statements, 245
missed).
