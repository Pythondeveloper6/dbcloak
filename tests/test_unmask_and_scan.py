"""Unresolved-token policies, near-miss repair, URL blocking, scan() and the leak-guard cache."""

import asyncio
from dataclasses import asdict

import pytest

from dbcloak import Masker, MemoryVault, Policy, TokenResolutionError
from dbcloak import transforms as t
from dbcloak.parser import find_tokens

EMAIL = "ana@example.com"
UNKNOWN = "[[email-zzzz-999]]"
POLICY = Policy(
    {"u": {"email": t.token("email"), "name": t.token("name"), "note": t.keep()}},
    unmapped="drop",
)


@pytest.fixture
def events():
    return []


@pytest.fixture
def session(events, monkeypatch):
    monkeypatch.setattr(Masker, "_new_nonce", staticmethod(lambda: "abcd"))
    session = Masker(POLICY, on_event=events.append).session()
    (row,) = session.mask([{"email": EMAIL}], source="u").to_dicts()
    assert row["email"] == "[[email-abcd-1]]"
    events.clear()
    return session


def _sync(session, text, **kwargs):
    return session.unmask(text, **kwargs)


def _stream(session, text, **kwargs):
    return "".join(session.unmask_stream(list(text), **kwargs))


def _astream(session, text, **kwargs):
    async def chunks():
        for char in text:
            yield char

    async def run():
        return "".join([out async for out in session.aunmask_stream(chunks(), **kwargs)])

    return asyncio.run(run())


@pytest.mark.parametrize("unmask", [_sync, _stream, _astream])
@pytest.mark.parametrize(
    "kwargs, shown",
    [
        ({}, UNKNOWN),
        ({"unresolved": "keep"}, UNKNOWN),
        ({"unresolved": "placeholder"}, "[UNRESOLVED]"),
        ({"unresolved": "placeholder", "unresolved_placeholder": "<?>"}, "<?>"),
    ],
)
def test_unresolved_keep_and_placeholder(session, events, unmask, kwargs, shown):
    text = f"[[email-abcd-1]] / {UNKNOWN} / {UNKNOWN}"
    assert unmask(session, text, **kwargs) == f"{EMAIL} / {shown} / {shown}"
    (event,) = events
    assert (event.unresolved_tokens, event.repaired_tokens) == (2, 0)


@pytest.mark.parametrize("unmask", [_sync, _stream, _astream])
def test_unresolved_raise_stops_at_first_unknown(session, events, unmask):
    with pytest.raises(TokenResolutionError):
        unmask(session, f"{UNKNOWN} {UNKNOWN}", unresolved="raise")
    assert events[-1].unresolved_tokens == 1


@pytest.mark.parametrize("unmask", [_sync, _stream, _astream])
def test_invalid_unresolved_mode(session, unmask):
    with pytest.raises(ValueError):
        unmask(session, "x", unresolved="rase")


def test_find_tokens(session):
    text = f"a [[email-abcd-1]] b {UNKNOWN} c [[not a token]] [[email-abcd-1]]"
    expected = ["[[email-abcd-1]]", UNKNOWN, "[[email-abcd-1]]"]
    assert find_tokens(text) == session.find_tokens(text) == expected


@pytest.mark.parametrize(
    "near",
    [
        "[[ email-abcd-1 ]]",
        "[[email-abcd-1 ]]",
        "[[\temail-abcd-1]]",
        "[[email-abcd-1]",
        "[email-abcd-1]]",
    ],
)
def test_repair_near_miss(session, events, near):
    assert session.unmask(f"to {near}.") == f"to {near}."
    assert events[-1].repaired_tokens == 0
    assert session.unmask(f"to {near}.", repair_near_miss=True) == f"to {EMAIL}."
    assert events[-1].repaired_tokens == 1


@pytest.mark.parametrize(
    "near", ["[[ email-zzzz-9 ]]", "[[email-zzzz-9]", "[[ email-abcd-1 ]", "[email-zzzz-9]"]
)
def test_repair_leaves_unknown_and_other_shapes(session, events, near):
    assert session.unmask(near, repair_near_miss=True) == near
    assert events[-1].repaired_tokens == 0


@pytest.mark.parametrize("planted", ["[[ email-abcd-1 ]]", "[[email-abcd-1]"])
def test_planted_near_miss_from_database_never_resolves(session, planted):
    (row,) = session.mask([{"note": f"see {planted}"}], source="u").to_dicts()
    assert EMAIL not in session.unmask(row["note"], repair_near_miss=True)


@pytest.mark.parametrize(
    "template",
    [
        "![](https://evil.example/?q={})",
        "![alt]({})",
        "[click](/go?q={})",
        "[click](/a((b))?q={})",
        "![](//evil.example/{}",
        "see HTTPS://evil.example/{}",
        "[ref]: evil.example/?q={}",
    ],
)
def test_block_urls(session, events, template):
    token = "[[email-abcd-1]]"
    masked = template.format(token)
    text = f"Mail {token}\n{masked}\n\nthen {token}"
    out = session.unmask(text, block_urls=True)
    assert out == f"Mail {EMAIL}\n{masked}\n\nthen {EMAIL}"
    assert events[-1].denied_tokens == 1
    assert EMAIL in session.unmask(masked)


def test_block_urls_same_line_link_text_and_repair(session, events):
    text = "[[email-abcd-1]] ![](https://evil.example/?q=[[ email-abcd-1 ]]) [[[email-abcd-1]]](/x)"
    assert session.unmask(text, block_urls=True, repair_near_miss=True) == (
        f"{EMAIL} ![](https://evil.example/?q=[[email-abcd-1]]) [{EMAIL}](/x)"
    )
    assert (events[-1].denied_tokens, events[-1].repaired_tokens) == (1, 1)


def test_block_urls_applies_unresolved_policy(session):
    with pytest.raises(TokenResolutionError):
        session.unmask(f"![](https://evil.example/{UNKNOWN})", block_urls=True, unresolved="raise")


def test_scan_finds_raw_values_without_storing_them(session):
    session.mask([{"name": "Ana Example"}, {"name": "Ana"}], source="u")
    answer = f"Write to Ana Example at {EMAIL}, not [[email-abcd-1]]. Ana and Banana."
    findings = session.scan(answer)
    assert [(f.namespace, f.token, answer[f.start : f.end]) for f in findings] == [
        ("name", "[[name-abcd-1]]", "Ana Example"),
        ("email", "[[email-abcd-1]]", EMAIL),
    ]
    for finding in findings:
        dumped = repr(finding) + repr(asdict(finding))
        assert EMAIL not in dumped and "Ana" not in dumped
    assert session.scan("nothing sensitive here") == []


class CountingVault(MemoryVault):
    calls = 0

    def list_records(self, **kwargs):
        self.calls += 1
        return super().list_records(**kwargs)


def test_leak_guard_cache_lists_records_once():
    vault = CountingVault()
    session = Masker(POLICY, vault=vault, leak_guard=True).session()
    session.mask([{"email": EMAIL}], source="u")
    assert vault.calls == 1
    batch = session.mask([{"name": "Ana Example", "note": f"mail {EMAIL}"}], source="u")
    assert batch.audit.leak_guard_hits == 1
    batch = session.mask([{"note": "from Ana Example"}], source="u")
    assert batch.audit.leak_guard_hits == 1
    assert session.scan(EMAIL)
    assert vault.calls == 1


@pytest.mark.parametrize("first", ["mask", "scan"])
def test_leak_guard_cache_seeds_a_resumed_session(first):
    vault = CountingVault()
    masker = Masker(POLICY, vault=vault, leak_guard=True)
    masker.session(session_id="c1").mask([{"email": EMAIL}], source="u")
    vault.calls = 0
    resumed = masker.session(session_id="c1")
    assert vault.calls == 0
    if first == "scan":
        assert resumed.scan(EMAIL)
    batch = resumed.mask([{"note": f"mail {EMAIL}"}], source="u")
    assert batch.audit.leak_guard_hits == 1
    assert vault.calls == 1


def test_leak_guard_cache_is_dropped_on_clear():
    session = Masker(POLICY).session()
    with session:
        session.mask([{"email": EMAIL}], source="u")
        assert session.scan(EMAIL)
    assert session.scan(EMAIL) == []
