from __future__ import annotations

import inspect
from typing import Any

import pytest

from dbcloak import Masker, MaskSession, Policy, SanitizedToolError, cloak_tool
from dbcloak import transforms as t

POLICY = Policy({"u": {"email": t.token("email")}})


def test_session_is_looked_up_on_every_call() -> None:
    masker = Masker(POLICY)
    sessions = [masker.session(), masker.session()]
    current = iter(sessions)

    @cloak_tool(lambda: next(current), source="u")
    def users() -> list[dict[str, str]]:
        return [{"email": "a@example.com"}]

    first, second = users(), users()
    assert sessions[0].unmask(first[0]["email"]) == "a@example.com"
    assert sessions[1].unmask(second[0]["email"]) == "a@example.com"
    assert first != second


def test_advertises_the_masked_return_type() -> None:
    session = Masker(POLICY).session()

    @cloak_tool(session, source="u", output="json")
    def users(limit: int = 1) -> list[dict[str, str]]:
        return []

    signature = inspect.signature(users)
    assert list(signature.parameters) == ["limit"]
    assert signature.return_annotation == str | None
    assert users.__annotations__["return"] == str | None

    @cloak_tool(session, source="u")
    def raw() -> list[int]:
        return []

    assert inspect.signature(raw).return_annotation is Any


def test_provider_errors_are_sanitized_when_asked() -> None:
    def broken() -> MaskSession:
        raise RuntimeError("secret@example.com")

    @cloak_tool(broken, sanitize_errors=True)
    def users() -> None:
        return None

    with pytest.raises(SanitizedToolError) as exc:
        users()
    assert "secret" not in str(exc.value)
