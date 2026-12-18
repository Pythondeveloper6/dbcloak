"""T19–T29, T43–T45: tools, logs and retrieval boundaries."""

import asyncio
import time

import pytest

from dbcloak import Masker, Policy, RetrievalContext, RetrievalGuard, ToolArgPolicy, ToolContext
from dbcloak import transforms as t
from dbcloak.exceptions import (
    PolicyError,
    SQLGuardError,
    UnauthorizedUnmaskError,
    UnmappedFieldError,
)
from dbcloak.logging_guard import sanitize_exception, sanitize_telemetry
from dbcloak.tools import cloak_tool, guard_tool_args

from .conftest import ALPHA, BETA, SECRET, masked_user


def _policy():
    return ToolArgPolicy(
        paths={"email": {"email"}}, allowed_destinations={"internal"}, allowed_purposes={"lookup"}
    )


def _ctx(destination="internal", actor_id="actor-a"):
    return ToolContext(
        tenant_id="tenant-a", actor_id=actor_id, destination=destination, purpose="lookup"
    )


def test_t19_display_permission_does_not_authorize_external_tool(masker, fake_llm, fake_tool):
    scope, row = masked_user(masker)
    fake_llm(row)
    assert scope.unmask(row["email"], can_unmask=lambda *_: True) == ALPHA
    with pytest.raises(UnauthorizedUnmaskError):
        fake_tool(
            **guard_tool_args(
                scope, {"email": row["email"]}, policy=_policy(), context=_ctx("external")
            )
        )
    assert fake_tool.recorded_calls == [] and ALPHA not in repr(fake_llm.recorded_payloads)
    fake_tool(**guard_tool_args(scope, {"email": row["email"]}, policy=_policy(), context=_ctx()))
    assert fake_tool.recorded_calls == [{"email": ALPHA}]


def test_t20_internal_tool_receives_minimum_permitted_field(masker, fake_llm, fake_tool):
    scope, row = masked_user(masker)
    fake_llm(row)
    fake_tool(**guard_tool_args(scope, {"email": row["email"]}, policy=_policy(), context=_ctx()))
    assert fake_tool.recorded_calls == [{"email": ALPHA}]
    assert SECRET not in repr(fake_tool.recorded_calls) and ALPHA not in repr(
        fake_llm.recorded_payloads
    )


def test_t21_unauthorized_destination_zero_outbound(masker, fake_llm, fake_tool):
    scope, row = masked_user(masker)
    fake_llm(row)
    with pytest.raises(UnauthorizedUnmaskError):
        fake_tool(
            **guard_tool_args(
                scope, {"email": row["email"]}, policy=_policy(), context=_ctx("external")
            )
        )
    assert not fake_tool.recorded_calls and ALPHA not in repr(fake_llm.recorded_payloads)
    assert guard_tool_args(scope, {"email": row["email"]}, policy=_policy(), context=_ctx()) == {
        "email": ALPHA
    }


def test_t22_nested_tool_paths_exact(fake_llm, fake_tool):
    scope = Masker(
        Policy(
            {"u": {"email": t.token("email"), "ssn": t.token("ssn"), "secret": t.token("secret")}}
        )
    ).session(tenant_id="tenant-a")
    row = scope.mask([{"email": ALPHA, "ssn": SECRET, "secret": SECRET}], source="u").to_dicts()[0]
    fake_llm(row)
    policy = ToolArgPolicy(
        paths={"recipient.email": {"email"}, "recipient.ssn": set(), "items[].secret": set()},
        allowed_destinations={"internal"},
    )
    fake_tool(
        **guard_tool_args(
            scope, {"recipient": {"email": row["email"]}}, policy=policy, context=_ctx()
        )
    )
    for bad in ({"recipient": {"ssn": row["ssn"]}}, {"items": [{"secret": row["secret"]}]}):
        with pytest.raises(UnauthorizedUnmaskError):
            fake_tool(**guard_tool_args(scope, bad, policy=policy, context=_ctx()))
    assert fake_tool.recorded_calls == [{"recipient": {"email": ALPHA}}]
    assert SECRET not in repr(fake_llm.recorded_payloads)


def test_t23_malformed_tool_arguments_fail_closed(masker, fake_llm, fake_tool):
    scope, row = masked_user(masker)
    fake_llm(row)
    for args in (
        {"email": object()},
        {1: row["email"]},
        {"unknown": row["email"]},
        {"email": [[[row["email"]]]]},
    ):
        with pytest.raises((PolicyError, UnauthorizedUnmaskError)):
            fake_tool(
                **guard_tool_args(
                    scope,
                    args,
                    policy=ToolArgPolicy(paths={"email": {"email"}}, max_depth=2),
                    context=_ctx(),
                )
            )
    assert not fake_tool.recorded_calls
    assert guard_tool_args(scope, {"email": row["email"]}, policy=_policy(), context=_ctx()) == {
        "email": ALPHA
    }
    assert ALPHA not in repr(fake_llm.recorded_payloads)


def test_t24_scan_detects_raw_echo_and_cross_field_leak_guard(masker, fake_llm):
    scope, row = masked_user(masker)
    fake_llm(row)
    assert scope.scan(f"oops {ALPHA}")
    safe = scope.mask_text(f"safe {ALPHA}")
    fake_llm(safe)
    assert ALPHA not in repr(fake_llm.recorded_payloads)
    assert "safe" in safe


def test_t25_stream_split_tokens_and_url_never_exfiltrate(masker, fake_llm):
    scope, row = masked_user(masker)
    token = row["email"]
    fake_llm(row)
    denied = "".join(scope.unmask_stream(iter(token), can_unmask=lambda *_: False))
    url = "".join(scope.unmask_stream(iter(f"https://example.invalid/?x={token}"), block_urls=True))
    control = "".join(scope.unmask_stream(iter(token), can_unmask=lambda *_: True))
    assert ALPHA not in denied + url and control == ALPHA

    async def chunks():
        for char in f"https://example.invalid/?x={token}":
            yield char

    async def check_async():
        output = []
        async for chunk in scope.aunmask_stream(chunks(), block_urls=True):
            output.append(chunk)
            assert ALPHA not in "".join(output)
        return "".join(output)

    assert ALPHA not in asyncio.run(check_async())
    assert ALPHA not in repr(fake_llm.recorded_payloads)


def test_t26_redacting_filter_captured_logs_zero_canaries(log_capture, masker, fake_llm):
    _scope, row = masked_user(masker)
    fake_llm(row)
    log_capture.logger.info("mail %s", ALPHA)
    log_capture.logger.info(f"secret {SECRET}")
    log_capture.logger.info("extra", extra={"email": ALPHA})
    try:
        raise RuntimeError(BETA)
    except RuntimeError:
        log_capture.logger.exception("failure")
    assert all(c not in log_capture.output for c in (ALPHA, BETA, SECRET))
    assert "mail" in log_capture.output and ALPHA not in repr(fake_llm.recorded_payloads)


def test_t27_cloak_tool_errors_and_exception_repr_redacted(masker, fake_llm):
    scope, row = masked_user(masker)
    fake_llm(row)

    def broken(email):
        raise RuntimeError(ALPHA)

    wrapped = cloak_tool(scope, allow={"email": "email"}, sanitize_errors=True)(broken)
    with pytest.raises(Exception) as exc:
        wrapped(email=row["email"])
    assert ALPHA not in str(exc.value) + repr(exc.value) + sanitize_exception(
        RuntimeError(ALPHA), sessions=[scope]
    )
    assert ALPHA not in repr(fake_llm.recorded_payloads)
    assert scope.unmask(row["email"]) == ALPHA


def test_t28_telemetry_strips_canaries_keeps_metrics(masker, fake_llm):
    scope, row = masked_user(masker)
    fake_llm(row)
    safe = sanitize_telemetry(
        {"token_count": 1, "email": ALPHA, "api_key": SECRET}, sessions=[scope]
    )
    assert ALPHA not in repr(safe) and SECRET not in repr(safe)
    assert safe["token_count"] == 1 and ALPHA not in repr(fake_llm.recorded_payloads)


def test_t29_retry_masks_every_llm_attempt(masker, fake_llm):
    scope, row = masked_user(masker)
    fake_llm.failures = 2
    for _ in range(3):
        try:
            fake_llm(scope.mask_text(f"Contact {ALPHA}: {row['email']}"))
        except RuntimeError:
            pass
    assert len(fake_llm.recorded_payloads) == 3
    assert ALPHA not in repr(fake_llm.recorded_payloads)
    assert "Contact" in fake_llm.recorded_payloads[-1]


def test_t43_retriever_scope_before_llm_and_sql_tenant_predicate(masker, fake_llm, fake_retriever):
    scope = masker.session(tenant_id="tenant-a", actor_id="actor-a")
    guard = RetrievalGuard(
        authorizer=lambda ctx, item: item.owner_id == ctx.actor_id,
        scrub_patterns=[r"CANARY_[A-Z_0-9]+(?:@example\.invalid)?"],
    )
    docs = guard.protect_documents(
        scope, RetrievalContext("tenant-a", "actor-a"), fake_retriever.fetch()
    )
    fake_llm(docs)
    assert [d["item_id"] for d in docs] == ["ok"]
    assert all(c not in repr(fake_llm.recorded_payloads) for c in (ALPHA, BETA, SECRET))
    policy = Policy({"users": {"id": t.keep(), "tenant_id": t.keep()}})
    for query in ("SELECT id FROM users", "SELECT id FROM users WHERE tenant_id = 'tenant-b'"):
        with pytest.raises(SQLGuardError):
            policy.check_sql(query, require_tenant_column="tenant_id", trusted_tenant_id="tenant-a")
    policy.check_sql(
        "SELECT id FROM users WHERE tenant_id = 'tenant-a'",
        require_tenant_column="tenant_id",
        trusted_tenant_id="tenant-a",
    )


def test_t44_unsupported_and_unmapped_payload_fail_closed(masker, fake_llm):
    with pytest.raises((UnmappedFieldError, Exception)):
        masker.session().mask(
            [{"id": 1, "email": ALPHA, "secret": SECRET, "label": "ok", "unknown": SECRET}],
            source="users",
        )
    scope, row = masked_user(masker)
    fake_llm(row)
    assert ALPHA not in repr(fake_llm.recorded_payloads)
    assert scope.unmask(row["email"]) == ALPHA


def test_t45_200_row_relations_under_two_seconds(fake_llm):
    policy = Policy(
        {
            "users": {"email": t.token("email"), "id": t.keep()},
            "orders": {"buyer": t.token("email"), "id": t.keep()},
        }
    )
    scope = Masker(policy).session(tenant_id="tenant-a")
    values = [f"CANARY_{i:03d}@example.invalid" for i in range(200)]
    start = time.monotonic()
    users = scope.mask(
        [{"email": v, "id": i} for i, v in enumerate(values)], source="users"
    ).to_dicts()
    orders = scope.mask(
        [{"buyer": v, "id": i} for i, v in enumerate(values)], source="orders"
    ).to_dicts()
    fake_llm({"users": users, "orders": orders})
    assert time.monotonic() - start < 2
    assert all(v not in repr(fake_llm.recorded_payloads) for v in values)
    assert all(u["email"] == o["buyer"] for u, o in zip(users, orders, strict=False))
