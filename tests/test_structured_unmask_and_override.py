"""unmask_data(), unmask_many() and Policy.override()."""

from collections import Counter

import pytest

from dbcloak import Masker, MemoryVault, Policy, PolicyError, TokenResolutionError
from dbcloak import transforms as t

EMAIL = "ana@example.com"
UNKNOWN = "[[email-zzzz-999]]"
POLICY = Policy({"u": {"id": t.token("id"), "email": t.token("email")}})


class SpyVault(MemoryVault):
    def __init__(self):
        super().__init__()
        self.calls = Counter()
        self.batch_calls = 0

    def resolve_token(self, *, session_id, tenant_id, token):
        self.calls[token] += 1
        return super().resolve_token(session_id=session_id, tenant_id=tenant_id, token=token)

    def resolve_tokens(self, *, session_id, tenant_id, tokens):
        self.batch_calls += 1
        out = {}
        for token in tokens:
            record = self.resolve_token(session_id=session_id, tenant_id=tenant_id, token=token)
            if record is not None:
                out[token] = record
        return out


@pytest.fixture
def events():
    return []


@pytest.fixture
def vault():
    return SpyVault()


@pytest.fixture
def masked(events, vault):
    session = Masker(POLICY, vault=vault, on_event=events.append).session()
    (row,) = session.mask([{"id": 42, "email": EMAIL}], source="u").to_dicts()
    events.clear()
    return session, row["id"], row["email"]


def test_unmask_data_nested(masked, events):
    session, id_token, email_token = masked
    data = {
        "id": id_token,
        "items": [{"note": f"write to {email_token} about {id_token}"}, (email_token, 1.5)],
        "other": [7, True, None, "plain"],
    }
    assert session.unmask_data(data) == {
        "id": 42,
        "items": [{"note": f"write to {EMAIL} about 42"}, (EMAIL, 1.5)],
        "other": [7, True, None, "plain"],
    }
    assert data["id"] == id_token
    (event,) = events
    assert event.event_type == "unmask"
    assert set(event.subject_tokens) == {id_token, email_token}


@pytest.mark.parametrize("placeholder", [None, "***"])
def test_unmask_data_denied(masked, events, placeholder):
    session, id_token, email_token = masked
    out = session.unmask_data(
        {"id": id_token, "email": email_token, "text": f"to {email_token}"},
        can_unmask=lambda namespace, _: namespace == "id",
        denied_placeholder=placeholder,
    )
    shown = placeholder or email_token
    assert out == {"id": 42, "email": shown, "text": f"to {shown}"}
    (event,) = events
    assert event.denied_tokens == 2
    assert event.subject_tokens == (id_token,)


@pytest.mark.parametrize("unresolved, shown", [("keep", UNKNOWN), ("placeholder", "[UNRESOLVED]")])
def test_unmask_data_unresolved(masked, events, unresolved, shown):
    session = masked[0]
    out = session.unmask_data([UNKNOWN, f"see {UNKNOWN}"], unresolved=unresolved)
    assert out == [shown, f"see {shown}"]
    assert events[-1].unresolved_tokens == 2


@pytest.mark.parametrize("value", [UNKNOWN, f"see {UNKNOWN}"])
def test_unmask_data_unresolved_raise(masked, events, value):
    with pytest.raises(TokenResolutionError):
        masked[0].unmask_data({"a": [value]}, unresolved="raise")
    (event,) = events
    assert event.unresolved_tokens == 1


def test_unmask_data_depth_limit(masked):
    value = "x"
    for _ in range(40):
        value = [value]
    with pytest.raises(TokenResolutionError):
        masked[0].unmask_data(value)


def test_unmask_many_one_lookup_per_unique_token(masked, events, vault):
    session, id_token, email_token = masked
    vault.calls.clear()
    vault.batch_calls = 0
    texts = [f"{i}: {email_token} is {id_token}, again {email_token}" for i in range(20)]
    assert session.unmask_many(texts) == [f"{i}: {EMAIL} is 42, again {EMAIL}" for i in range(20)]
    assert vault.batch_calls == 1
    assert vault.calls == {id_token: 1, email_token: 1}
    (event,) = events
    assert event.event_type == "unmask"
    assert set(event.subject_tokens) == {id_token, email_token}


def test_unmask_many_caches_misses(masked, events, vault):
    session = masked[0]
    vault.calls.clear()
    vault.batch_calls = 0
    assert session.unmask_many([UNKNOWN] * 5) == [UNKNOWN] * 5
    assert vault.batch_calls == 1
    assert vault.calls == {UNKNOWN: 1}
    assert events[-1].unresolved_tokens == 5


def test_unmask_many_block_urls(masked, events):
    session, _, email_token = masked
    link = f"https://example.net/?q={email_token}"
    out = session.unmask_many(
        [f"{email_token} {link}", link], block_urls=True, denied_placeholder="[blocked]"
    )
    blocked = "https://example.net/?q=[blocked]"
    assert out == [f"{EMAIL} {blocked}", blocked]
    (event,) = events
    assert event.denied_tokens == 2


def test_unmask_many_rejects_a_bare_string(masked):
    with pytest.raises(TypeError):
        masked[0].unmask_many("not a list")


def test_override_does_not_mutate_base():
    base = Policy({"u": {"email": t.token("email"), "name": t.token("name")}})
    before = base.to_dict()
    analyst = base.override({"u": {"email": t.keep()}})
    assert analyst is not base
    assert base.to_dict() == before
    assert analyst.to_dict()["sources"]["u"] == {
        "email": {"type": "keep"},
        "name": {"type": "token", "namespace": "name"},
    }
    masker = Masker(analyst)
    (row,) = masker.session().mask([{"email": EMAIL, "name": "Ana"}], source="u").to_dicts()
    assert row["email"] == EMAIL
    assert row["name"] != "Ana"


def test_override_merges_nested_json_rules():
    base = Policy({"u": {"meta": {"phone": t.token("phone"), "geo": {"city": t.keep()}}}})
    merged = base.override({"u": {"meta": {"geo": {"zip": t.drop()}}}})
    rules = merged.rules_for("u")["meta"]
    assert set(rules) == {"phone", "geo"}
    assert set(rules["geo"]) == {"city", "zip"}
    assert set(base.rules_for("u")["meta"]["geo"]) == {"city"}
    assert rules["geo"] is not base.rules_for("u")["meta"]["geo"]


def test_override_replaces_across_dict_and_transform():
    base = Policy({"u": {"a": {"x": t.keep()}, "b": t.drop()}})
    merged = base.override({"u": {"a": t.drop(), "b": {"y": t.keep()}}})
    assert merged.to_dict()["sources"]["u"] == {
        "a": {"type": "drop"},
        "b": {"type": "json", "fields": {"y": {"type": "keep"}}},
    }


def test_override_new_source_and_unmapped():
    base = Policy({"u": {"email": t.token("email")}}, unmapped="drop")
    assert base.override({}).unmapped == "drop"
    extended = base.override({"orders": {"total": t.keep()}}, unmapped="error")
    assert extended.unmapped == "error"
    assert set(extended.to_dict()["sources"]) == {"u", "orders"}
    with pytest.raises(PolicyError):
        base.rules_for("orders")


def test_override_matches_model_class_to_table_name():
    class Model:
        __tablename__ = "u"

    base = Policy({"u": {"email": t.token("email"), "name": t.drop()}})
    merged = base.override({Model: {"email": t.keep()}})
    assert merged.to_dict()["sources"] == {
        "u": {"email": {"type": "keep"}, "name": {"type": "drop"}}
    }
