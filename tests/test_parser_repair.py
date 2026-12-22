from __future__ import annotations

import pytest

from dbcloak import Masker, Policy
from dbcloak import transforms as t
from dbcloak.parser import repair_near_miss_tokens

TOKEN = "[[user-abcd-1]]"


def known(token: str, namespace: str) -> str | None:
    known_tokens = {TOKEN: "user", "[[person-abcd-1]]": "person"}
    return token if known_tokens.get(token) == namespace else None


DAMAGED = [
    "[[ user-abcd-1 ]]",
    "[[\tuser-abcd-1]]",
    "[[USER-ABCD-1]]",
    "[[user-abcd-1]",
    "[user-abcd-1]]",
    "[user-abcd-1]",
    r"\[\[user-abcd-1\]\]",
    r"\[[user-abcd-1\]]",
    "&#91;&#91;user-abcd-1&#93;&#93;",
    "&#91;&#91;user-abcd-1]]",
    "&lbrack;&lbrack;user-abcd-1&rbrack;&rbrack;",
    "user-abcd-1",
    "`user-abcd-1`",
]


@pytest.mark.parametrize("damaged", DAMAGED)
def test_repairs_confirmed_tokens(damaged: str) -> None:
    expected = damaged.replace("user-abcd-1", TOKEN) if damaged.startswith("`") else TOKEN
    assert repair_near_miss_tokens(f"to {damaged}.", known) == (f"to {expected}.", 1)


def test_mixed_case() -> None:
    assert repair_near_miss_tokens("[[Person-Abcd-1]]", known) == ("[[person-abcd-1]]", 1)


@pytest.mark.parametrize("damaged", DAMAGED)
def test_unconfirmed_is_untouched(damaged: str) -> None:
    assert repair_near_miss_tokens(damaged, lambda *_: None) == (damaged, 0)


@pytest.mark.parametrize(
    "text",
    [
        "[user-abcd-999]",
        "[[USER-ABCD-999]]",
        "see [1]",
        "[NOTE]",
        "[link](url)",
        "[user-abcd-1](https://example.test)",
        "[ [user-abcd-1] ]",
        "[ [user-abcd-1]]",
        "xuser-abcd-1",
        "user-abcd-1x",
        "user-abcd-1(",
        TOKEN,
    ],
)
def test_leaves_other_text_alone(text: str) -> None:
    assert repair_near_miss_tokens(text, known) == (text, 0)


@pytest.mark.parametrize("planted", [*DAMAGED, TOKEN])
def test_planted_in_database_never_resolves(planted: str, monkeypatch) -> None:
    monkeypatch.setattr(Masker, "_new_nonce", staticmethod(lambda: "abcd"))
    policy = Policy({"r": {"v": t.token("user"), "note": t.keep()}})
    session = Masker(policy).session()
    [row] = session.mask([{"v": "secret-value"}], source="r").to_dicts()
    assert row["v"] == TOKEN
    [kept] = session.mask([{"note": f"see {planted} here"}], source="r").to_dicts()
    assert "secret-value" not in session.unmask(kept["note"], repair_near_miss=True)


def test_ordinary_hyphenated_data_is_not_rewritten() -> None:
    session = Masker(Policy({"r": {"note": t.keep()}})).session()
    text = "model gpt-2024-1 and user-list-1"
    assert session.mask([{"note": text}], source="r").to_dicts() == [{"note": text}]
