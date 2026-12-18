"""Tool boundary authorization and error handling."""

from unittest.mock import Mock

import pytest

from dbcloak import Masker, Policy
from dbcloak import transforms as t
from dbcloak.exceptions import PolicyError, TokenResolutionError, UnauthorizedUnmaskError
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
