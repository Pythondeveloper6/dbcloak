"""Tests for token fidelity, public tool errors, and named tool policies."""

import json
import sqlite3
import traceback

import pytest

from dbcloak import Masker, MaskSession, Policy, PolicyError, TokenResolutionError
from dbcloak import transforms as t
from dbcloak.parser import find_tokens
from dbcloak.testing import fidelity_check
from dbcloak.tools import SanitizedToolError, ToolRegistry, cloak_tool

ROWS = [{"id": 42, "email": "ada@example.test"}]


@pytest.fixture
def session() -> MaskSession:
    return Masker(Policy({"users": {"id": t.token("user"), "email": t.token("email")}})).session()


@pytest.mark.parametrize(
    ("reply_type", "intact", "altered", "dropped", "invented"),
    [
        ("perfect", 2, 0, 0, 0),
        ("drop", 1, 0, 1, 0),
        ("alter", 1, 1, 0, 0),
        ("invent", 2, 0, 0, 1),
    ],
)
def test_fidelity(
    session: MaskSession, reply_type: str, intact: int, altered: int, dropped: int, invented: int
) -> None:
    other = session.mask([{"id": 7}], source="users").to_dicts()[0]["id"]

    def model(system: str, message: str) -> str:
        assert system == session.prompt_hint()
        assert message.startswith("Copy the tokens.\n\n")
        user, email = find_tokens(message)
        return {
            "perfect": message,
            "drop": user,
            "alter": f"{user} [[ {email[2:-2]} ]]",
            "invent": f"{message} {other} [[user-zzzz-99]]",
        }[reply_type]

    report = fidelity_check(
        session, ROWS, source="users", call_model=model, prompts=["Copy the tokens."]
    )
    assert report.total_tokens == 2
    assert (report.intact, report.altered, report.dropped, report.invented) == (
        intact,
        altered,
        dropped,
        invented,
    )
    assert report.fidelity_rate == intact / report.total_tokens


def test_fidelity_json_altered_details(session: MaskSession) -> None:
    expected: list[tuple[str, str]] = []

    def model(system: str, message: str) -> str:
        payload = json.loads(message.split("\n\n", 1)[1])
        user, email = payload[0]["id"], payload[0]["email"]
        damaged = f"[[ {email[2:-2]} ]]"
        expected.append((email, damaged))
        return json.dumps({"id": user, "email": damaged})

    report = fidelity_check(
        session, ROWS, source="users", call_model=model, prompts=["Copy"], input_format="json"
    )
    assert (report.intact, report.altered, report.dropped) == (1, 1, 0)
    assert report.altered_details == tuple(expected)


def test_fidelity_multiple_prompts_and_runs(session: MaskSession) -> None:
    calls: list[str] = []

    def model(system: str, message: str) -> str:
        prompt = message.split("\n\n", 1)[0]
        calls.append(prompt)
        return message if prompt == "Copy" else ""

    report = fidelity_check(
        session, ROWS, source="users", call_model=model, prompts=["Copy", "Omit"], runs=2
    )
    assert calls == ["Copy", "Copy", "Omit", "Omit"]
    assert report.runs == 2
    assert (report.total_tokens, report.intact, report.dropped) == (8, 4, 4)
    assert report.per_prompt == {
        "Copy": {"total_tokens": 4, "intact": 4, "altered": 0, "dropped": 0, "invented": 0},
        "Omit": {"total_tokens": 4, "intact": 0, "altered": 0, "dropped": 4, "invented": 0},
    }


@pytest.mark.parametrize("is_async", [False, True])
@pytest.mark.parametrize(
    "failure",
    [
        sqlite3.OperationalError("no such column: ssn"),
        ValueError("email ada@example.test not found"),
        TokenResolutionError("token resolution failed"),
    ],
)
async def test_tool_error_sanitization(
    session: MaskSession, is_async: bool, failure: Exception
) -> None:
    def execute() -> None:
        raise failure

    async def execute_async() -> None:
        execute()

    tool = cloak_tool(session, sanitize_errors=True)(execute_async if is_async else execute)
    if isinstance(failure, TokenResolutionError):
        with pytest.raises(TokenResolutionError) as exc_info:
            if is_async:
                await tool()
            else:
                tool()
        assert exc_info.value is failure
    else:
        with pytest.raises(SanitizedToolError) as exc_info:
            if is_async:
                await tool()
            else:
                tool()
        error = exc_info.value
        assert error.code == "TOOL_ERROR"
        assert str(error) == error.public_message == "Tool execution failed (TOOL_ERROR)"
        assert str(failure) not in "".join(traceback.format_exception(error))


def test_tool_registry(session: MaskSession) -> None:
    registry = ToolRegistry()
    spec = registry.register("users", source="users", allow={"id": "user"}, output="markdown")
    assert registry.get("users") is spec

    markdown = registry.mask_tool_result(session, "users", ROWS)
    assert markdown == session.mask(ROWS, source="users").to_markdown()
    user, email = find_tokens(markdown)
    assert registry.unmask_tool_call(session, "users", {"id": user}) == {"id": 42}
    with pytest.raises(TokenResolutionError):
        registry.unmask_tool_call(session, "users", {"id": email})
    with pytest.raises(PolicyError, match="missing"):
        registry.unmask_tool_call(session, "missing", {})
    with pytest.raises(PolicyError, match="missing"):
        registry.mask_tool_result(session, "missing", ROWS)
