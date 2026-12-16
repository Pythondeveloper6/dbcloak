"""Tests for the cloak_tool decorator: detokenize arguments in, mask results out."""

import inspect
import json
from typing import Any
from unittest.mock import AsyncMock, Mock

import pytest

from dbcloak import (
    MaskedBatch,
    Masker,
    MaskSession,
    Policy,
    SQLGuardError,
    TokenResolutionError,
    UnauthorizedUnmaskError,
)
from dbcloak import transforms as t

USER = {"id": 42, "email": "ada@example.test"}
ALLOW = {"user_id": "user"}


@pytest.fixture
def session() -> MaskSession:
    policy = Policy(
        {
            "users": {"id": t.token("user"), "email": t.token("email")},
            "orders": {"id": t.token("order"), "user_id": t.token("user")},
        }
    )
    return Masker(policy).session()


@pytest.fixture
def user_token(session: MaskSession) -> str:
    token: str = session.mask([USER], source="users").to_dicts()[0]["id"]
    return token


def _sync_tool(session: MaskSession, db: Mock, **options: Any) -> Any:
    @session.cloak_tool(source="users", allow=ALLOW, **options)
    def get_user(user_id: int, note: str = "") -> list[dict[str, Any]]:
        result: list[dict[str, Any]] = db(user_id, note)
        return result

    return get_user


@pytest.mark.parametrize("output", ["dicts", "json", "markdown", "batch"])
def test_sync_round_trip(session: MaskSession, user_token: str, output: str) -> None:
    db = Mock(return_value=[USER])
    result = _sync_tool(session, db, output=output)(user_id=user_token)

    db.assert_called_once_with(42, "")
    assert type(db.call_args.args[0]) is int
    batch = session.mask([USER], source="users")
    if output == "batch":
        assert isinstance(result, MaskedBatch)
        assert result.to_dicts() == batch.to_dicts()
    else:
        assert result == getattr(batch, f"to_{output}")()
    if output == "dicts":
        json.dumps(result)
        assert result[0]["id"] == user_token
    if output != "batch":
        assert USER["email"] not in str(result)


@pytest.mark.parametrize("output", ["dicts", "json", "markdown", "batch"])
async def test_async_round_trip(session: MaskSession, user_token: str, output: str) -> None:
    db = AsyncMock(return_value=[USER])

    @session.cloak_tool(source="users", allow=ALLOW, output=output)  # type: ignore[arg-type]
    async def get_user(user_id: int) -> Any:
        return await db(user_id)

    assert inspect.iscoroutinefunction(get_user)
    result = await get_user(user_token)
    db.assert_awaited_once_with(42)
    batch = session.mask([USER], source="users")
    if output == "batch":
        assert result.to_dicts() == batch.to_dicts()
    else:
        assert result == getattr(batch, f"to_{output}")()


def test_wrong_namespace_never_calls_db(session: MaskSession) -> None:
    rows = session.mask([{"id": 7, "user_id": 42}], source="orders").to_dicts()
    db = Mock()
    with pytest.raises(TokenResolutionError):
        _sync_tool(session, db)(rows[0]["id"])
    db.assert_not_called()


def test_non_allowlisted_argument_never_calls_db(session: MaskSession, user_token: str) -> None:
    db = Mock()
    with pytest.raises(TokenResolutionError):
        _sync_tool(session, db)(user_token, note=f"copy {user_token}")
    db.assert_not_called()


def test_no_allowlist_rejects_tokens(session: MaskSession, user_token: str) -> None:
    db = Mock()
    tool = session.cloak_tool(source="users")(lambda user_id: db(user_id))
    with pytest.raises(TokenResolutionError):
        tool(user_token)
    db.assert_not_called()


def test_can_unmask_denial_never_calls_db(session: MaskSession, user_token: str) -> None:
    db = Mock()
    with pytest.raises(UnauthorizedUnmaskError):
        _sync_tool(session, db, can_unmask=lambda ns, meta: False)(user_token)
    db.assert_not_called()


async def test_async_rejection_never_calls_db(session: MaskSession, user_token: str) -> None:
    db = AsyncMock()

    @session.cloak_tool(source="users")
    async def get_user(user_id: int) -> Any:
        return await db(user_id)

    with pytest.raises(TokenResolutionError):
        await get_user(user_token)
    db.assert_not_called()


@pytest.mark.parametrize("output", ["dicts", "json", "markdown", "batch"])
def test_none_passes_through(session: MaskSession, user_token: str, output: str) -> None:
    db = Mock(return_value=None)
    assert _sync_tool(session, db, output=output)(user_token) is None


def test_positional_and_keyword_arguments(session: MaskSession, user_token: str) -> None:
    db = Mock(return_value=[USER])
    tool = _sync_tool(session, db)
    tool(user_token, "a")
    tool(note="b", user_id=user_token)
    assert [call.args for call in db.call_args_list] == [(42, "a"), (42, "b")]


def test_every_parameter_kind(session: MaskSession, user_token: str) -> None:
    seen: list[Any] = []

    @session.cloak_tool(source="users", allow={"user_id": "user", "extra_id": "user"})
    def tool(user_id: int, /, *rest: str, flag: bool = True, **kwargs: Any) -> None:
        seen.append((user_id, rest, flag, kwargs))

    tool(user_token, "x", "y", flag=False, extra_id=user_token)
    assert seen == [(42, ("x", "y"), False, {"extra_id": 42})]


@pytest.mark.parametrize("allow", [{}, {"kwargs": "user"}])
def test_var_keywords_are_checked_by_their_own_name(
    session: MaskSession, user_token: str, allow: dict[str, str]
) -> None:
    db = Mock()

    @session.cloak_tool(source="users", allow=allow)
    def tool(**kwargs: Any) -> Any:
        return db(**kwargs)

    with pytest.raises(TokenResolutionError):
        tool(anything=user_token)
    db.assert_not_called()


def test_multi_step_agent_loop(session: MaskSession) -> None:
    @session.cloak_tool(source="users")
    def list_users() -> list[dict[str, Any]]:
        return [USER]

    orders_db = Mock(return_value=[{"id": 7, "user_id": 42}])

    @session.cloak_tool(source="orders", allow=ALLOW)
    def list_orders(user_id: int) -> Any:
        return orders_db(user_id)

    token = list_users()[0]["id"]
    orders = list_orders(user_id=token)
    orders_db.assert_called_once_with(42)
    assert orders[0]["user_id"] == token
    assert orders[0]["id"].startswith("[[order-")


def test_wraps_metadata_and_rejects_bad_output(session: MaskSession) -> None:
    def lookup(user_id: int) -> None:
        """Look up a user."""

    tool = session.cloak_tool()(lookup)
    assert (tool.__name__, tool.__doc__, tool.__wrapped__) == ("lookup", "Look up a user.", lookup)
    with pytest.raises(ValueError, match="output"):
        session.cloak_tool(output="xml")  # type: ignore[arg-type]


def test_sql_guard_error_is_exported() -> None:
    assert SQLGuardError.__name__ == "SQLGuardError"
