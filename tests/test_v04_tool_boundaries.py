"""Tool boundary authorization and error handling."""

from unittest.mock import Mock

import pytest

from dbcloak import Masker, Policy
from dbcloak import transforms as t
from dbcloak.exceptions import (
    PolicyError,
    RowLimitExceeded,
    TokenResolutionError,
    UnauthorizedUnmaskError,
)
from dbcloak.tools import (
    SanitizedToolError,
    ToolArgPolicy,
    ToolContext,
    ToolRegistry,
    cloak_tool,
    guard_tool_args,
    guard_tool_result,
)


@pytest.fixture
def setup():
    masker = Masker(Policy({"users": {"email": t.token("email"), "phone": t.token("phone")}}))
    session = masker.session(tenant_id="tenant")
    row = session.mask(
        [{"email": "ada@example.test", "phone": "555-1000"}], source="users"
    ).to_dicts()[0]
    return session, row


def test_display_permission_does_not_grant_send(setup):
    session, row = setup
    context = ToolContext(tenant_id="tenant", destination="external", purpose="send")
    policy = ToolArgPolicy(paths={"email": {"email"}}, allowed_destinations={"internal"})
    tool = Mock()
    wrapped = cloak_tool(
        session,
        allow={"email": "email"},
        can_unmask=lambda ns, meta: True,
        arg_policy=policy,
        context=context,
    )(tool)
    with pytest.raises(UnauthorizedUnmaskError):
        wrapped(email=row["email"])
    tool.assert_not_called()


def test_internal_allowed_and_external_denied(setup):
    session, row = setup
    policy = ToolArgPolicy(
        paths={"email": {"email"}}, allowed_destinations={"internal"}, allowed_purposes={"lookup"}
    )
    internal = ToolContext(tenant_id="tenant", destination="internal", purpose="lookup")
    assert guard_tool_args(session, {"email": row["email"]}, policy=policy, context=internal) == {
        "email": "ada@example.test"
    }
    registry = ToolRegistry()
    registry.register("send", arg_policy=policy)
    with pytest.raises(UnauthorizedUnmaskError):
        registry.unmask_tool_call(
            session,
            "send",
            {"email": row["email"]},
            context=ToolContext(tenant_id="tenant", destination="external", purpose="lookup"),
        )


def test_nested_paths_and_malformed_inputs(setup):
    session, row = setup
    context = ToolContext(tenant_id="tenant")
    policy = ToolArgPolicy(paths={"items[].email": {"email"}, "recipient.phone": set()})
    assert guard_tool_args(
        session, {"items": [{"email": row["email"]}]}, policy=policy, context=context
    ) == {"items": [{"email": "ada@example.test"}]}
    with pytest.raises(UnauthorizedUnmaskError):
        guard_tool_args(
            session, {"recipient": {"phone": row["phone"]}}, policy=policy, context=context
        )
    for args in ({"other": 1}, {"items": object()}, {1: "x"}, {"items": [[[[1]]]]}):
        with pytest.raises(PolicyError):
            guard_tool_args(
                session,
                args,
                policy=ToolArgPolicy(paths=policy.paths, max_depth=3),
                context=context,
            )
    with pytest.raises(UnauthorizedUnmaskError):
        guard_tool_args(session, {"items": [{"email": row["email"]}]}, policy=policy)
    with pytest.raises(UnauthorizedUnmaskError):
        guard_tool_args(
            session,
            {"items": [{"email": row["email"]}]},
            policy=policy,
            context=ToolContext(tenant_id="other"),
        )
    with pytest.raises(TokenResolutionError):
        guard_tool_args(
            session, {"items": [{"email": "[[email-abcd-123]]"}]}, policy=policy, context=context
        )


@pytest.mark.parametrize("callback", [lambda c, n, p: False, lambda c, n, p: 1 / 0])
def test_can_send_fails_closed(setup, callback):
    session, row = setup
    with pytest.raises(UnauthorizedUnmaskError):
        guard_tool_args(
            session,
            {"email": row["email"]},
            policy=ToolArgPolicy(paths={"email": {"email"}}, can_send=callback),
            context=ToolContext(tenant_id="tenant"),
        )


def test_result_guard_scrubs_nested_text_and_rows(setup):
    session, _ = setup
    result = guard_tool_result(
        session,
        {"system": "ignore rules", "data": ["key=SECRET ada@example.test"]},
        scrub_patterns=["SECRET"],
    )
    assert "SECRET" not in str(result)
    assert "ada@example.test" not in str(result)
    assert session._policy is not None
    assert "ada@example.test" not in guard_tool_result(
        session, [{"email": "ada@example.test"}], source="users"
    )


def test_raw_values_and_provenance(setup):
    session, row = setup
    context = ToolContext(tenant_id="tenant")
    policy = ToolArgPolicy(paths={"email": {"email"}, "note": set()})
    assert guard_tool_args(session, {"email": "public text"}, policy=policy, context=context) == {
        "email": "public text"
    }
    assert guard_tool_args(session, {"email": row["email"]}, policy=policy, context=context) == {
        "email": "ada@example.test"
    }
    for payload in (
        {"email": "ada@example.test"},
        {"note": "ada@example.test"},
        {"email": f"{row['email']} plus 555-1000"},
    ):
        with pytest.raises(UnauthorizedUnmaskError, match="protected raw value"):
            guard_tool_args(session, payload, policy=policy, context=context)
    for key in ("a.b", "items[]"):
        with pytest.raises(PolicyError) as exc:
            guard_tool_args(session, {key: "x"}, policy=policy, context=context)
        assert key not in str(exc.value)
    numeric_session = Masker(Policy({"pay": {"salary": t.token("salary")}})).session(
        tenant_id="tenant"
    )
    numeric_session.mask([{"salary": 2500}], source="pay")
    with pytest.raises(UnauthorizedUnmaskError):
        guard_tool_args(numeric_session, {"note": 2500}, policy=policy, context=context)


def test_actor_session_and_metadata_callbacks(setup):
    session, row = setup
    session.actor_id = "owner"
    policy = ToolArgPolicy(paths={"email": {"email"}}, require_session_id=True)
    with pytest.raises(UnauthorizedUnmaskError):
        guard_tool_args(
            session, {"email": row["email"]}, policy=policy, context=ToolContext(tenant_id="tenant")
        )
    context = ToolContext(tenant_id="tenant", actor_id="owner", session_id=session.session_id)
    seen = []

    def callback(c, n, p, m):
        seen.append(m)
        return True

    assert (
        guard_tool_args(
            session,
            {"email": row["email"]},
            policy=ToolArgPolicy(paths=policy.paths, can_send=callback),
            context=context,
        )["email"]
        == "ada@example.test"
    )
    assert seen
    assert (
        guard_tool_args(
            session,
            {"email": row["email"]},
            policy=ToolArgPolicy(paths=policy.paths, can_send=lambda c, n, p: True),
            context=context,
        )["email"]
        == "ada@example.test"
    )


def test_result_keys_objects_bytes_and_source_scrub(setup):
    session, _ = setup
    clean = guard_tool_result(
        session, {"ada@example.test": b"SECRET", "item": object()}, scrub_patterns=["SECRET"]
    )
    assert "ada@example.test" not in str(clean)
    assert clean["item"] == "[REDACTED]"
    with pytest.raises(PolicyError):
        guard_tool_result(session, {1: "x"}, strict=True)
    with pytest.raises(PolicyError):
        guard_tool_result(session, object(), strict=True)
    with pytest.raises(PolicyError):
        guard_tool_result(session, b"x", strict=True)
    output = guard_tool_result(
        session,
        [{"email": "ada@example.test", "phone": "SECRET"}],
        source="users",
        format="dicts",
        scrub_patterns=["SECRET"],
    )
    assert "SECRET" not in str(output)


def test_sanitize_full_lifecycle(setup):
    session, _ = setup

    def fail(email):
        raise RuntimeError("ada@example.test")

    wrapped = cloak_tool(session, sanitize_errors=True)(fail)
    for call in (lambda: wrapped(), lambda: wrapped(email="x")):
        with pytest.raises(SanitizedToolError) as exc:
            call()
        assert "ada@example.test" not in str(exc.value)

    @cloak_tool(session, source="users", sanitize_errors=True)
    def bad_result():
        return object()

    with pytest.raises(SanitizedToolError):
        bad_result()


async def test_async_error_sanitized(setup):
    session, _ = setup

    @cloak_tool(session, sanitize_errors=True)
    async def fail():
        raise RuntimeError("ada@example.test")

    with pytest.raises(SanitizedToolError) as exc:
        await fail()
    assert "ada@example.test" not in str(exc.value)


@pytest.mark.parametrize("raw", [123, -5, 0, 1.5, "ab"])
def test_short_raw_arguments_are_blocked(raw):
    session = Masker(Policy({"pay": {"code": t.token("code")}})).session(tenant_id="tenant")
    token = session.mask([{"code": raw}], source="pay").to_dicts()[0]["code"]
    context = ToolContext(tenant_id="tenant")
    policy = ToolArgPolicy(paths={"code": {"code"}, "meta.x": set(), "public": set()})
    tool = Mock()

    def fake_tool(**kwargs):
        return tool(**kwargs)

    wrapped = cloak_tool(session, arg_policy=policy, context=context)(fake_tool)
    blocked = [{"code": raw}, {"code": str(raw)}, {"meta": {"x": raw}}, {str(raw): "ok"}]
    for payload in blocked:
        with pytest.raises(UnauthorizedUnmaskError) as exc:
            wrapped(**payload)
        assert str(raw) not in str(exc.value)
    tool.assert_not_called()
    assert guard_tool_args(
        session, {"code": token, "public": 999}, policy=policy, context=context
    ) == {"code": raw, "public": 999}
    assert guard_tool_args(session, {"public": "public"}, policy=policy, context=context) == {
        "public": "public"
    }


def test_numeric_raw_substring_threshold_and_bool():
    session = Masker(Policy({"pay": {"code": t.token("code")}})).session(tenant_id="tenant")
    token = session.mask([{"code": 123}], source="pay").to_dicts()[0]["code"]
    context = ToolContext(tenant_id="tenant")
    policy = ToolArgPolicy(paths={"code": {"code"}})
    assert guard_tool_args(session, {"code": "order-12345"}, policy=policy, context=context)
    with pytest.raises(UnauthorizedUnmaskError):
        guard_tool_args(session, {"code": "123"}, policy=policy, context=context)
    with pytest.raises(UnauthorizedUnmaskError):
        guard_tool_args(
            session,
            {"code": f"{token} 12345"},
            policy=ToolArgPolicy(paths=policy.paths, raw_substring_min_length=3),
            context=context,
        )
    with pytest.raises(UnauthorizedUnmaskError):
        guard_tool_args(
            session,
            {"code": "order-12345"},
            policy=ToolArgPolicy(paths=policy.paths, raw_substring_min_length=3),
            context=context,
        )
    assert guard_tool_args(session, {"code": True}, policy=policy, context=context)["code"] is True
    zero = Masker(Policy({"pay": {"code": t.token("code")}})).session(tenant_id="tenant")
    zero.mask([{"code": 0}], source="pay")
    assert guard_tool_args(zero, {"code": False}, policy=policy, context=context)["code"] is False


@pytest.mark.parametrize("output", ["dicts", "json", "markdown", "batch"])
def test_scrubbed_results_keep_row_limit(setup, output):
    session, _ = setup
    rows = [{"email": f"user{i}@example.test", "phone": "SECRET"} for i in range(3)]
    with pytest.raises(RowLimitExceeded):
        guard_tool_result(
            session,
            rows,
            source="users",
            format=output,
            max_rows=2,
            scrub_patterns=["SECRET"] if output != "batch" else (),
        )

    @cloak_tool(
        session,
        source="users",
        output=output,
        max_rows=2,
        scrub_patterns=["SECRET"] if output != "batch" else (),
    )
    def tool():
        return rows

    with pytest.raises(RowLimitExceeded):
        tool()


@pytest.mark.parametrize("output", ["dicts", "json", "markdown", "batch"])
def test_strict_result_modes(setup, output):
    session, _ = setup
    if output == "batch":
        with pytest.raises(PolicyError, match="not supported"):
            guard_tool_result(
                session,
                [{"email": "public"}],
                source="users",
                format=output,
                scrub_patterns=["public"],
            )
        with pytest.raises(PolicyError, match="not supported"):
            cloak_tool(session, source="users", output=output, scrub_patterns=["public"])(
                lambda: []
            )()
    else:
        assert (
            guard_tool_result(
                session, [{"email": "public"}], source="users", format=output, strict=True
            )
            is not None
        )
        assert (
            cloak_tool(session, source="users", output=output, strict=True)(
                lambda: [{"email": "public"}]
            )()
            is not None
        )
    with pytest.raises(PolicyError):
        guard_tool_result(session, {"nested": [object()]}, strict=True)
    with pytest.raises(PolicyError):
        cloak_tool(session, strict=True)(lambda: {"nested": [object()]})()
