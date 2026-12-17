from __future__ import annotations

import pytest
import sqlalchemy as sa

from dbcloak import Masker, Policy
from dbcloak import transforms as t
from dbcloak.vault_sql import SQLAlchemyVault


@pytest.fixture
def counted_masker():
    engine = sa.create_engine("sqlite://")
    vault = SQLAlchemyVault(engine, allow_plaintext=True)
    statements = []

    @sa.event.listens_for(engine, "before_cursor_execute")
    def count(_conn, _cursor, statement, _parameters, _context, _executemany):
        statements.append(statement)

    policy = Policy(
        {
            "people": {"name": t.token("person"), "contacts": t.nested("contacts")},
            "contacts": {"name": t.token("person")},
        }
    )
    try:
        yield Masker(policy, vault=vault), statements
    finally:
        engine.dispose()


def test_mask_batch_cache_and_resumed_sequences(counted_masker):
    masker, statements = counted_masker
    session = masker.session(session_id="batch")
    people = [
        {
            "name": f"Person {i}",
            "contacts": [{"name": f"Contact {i}.{j}"} for j in range(5 if i < 11 else 4)],
        }
        for i in range(30)
    ]
    batch = session.mask(people, source="people")
    assert len(batch.audit.subject_tokens) == 161
    assert len(statements) <= 10

    statements.clear()
    repeated = session.mask(people, source="people")
    assert repeated.to_dicts() == batch.to_dicts()
    assert repeated.audit.subject_tokens == batch.audit.subject_tokens
    assert statements == []

    resumed = masker.session(session_id="batch")
    new = resumed.mask([{"name": "Another person"}], source="people")
    assert new.audit.subject_tokens == (
        batch.audit.subject_tokens[-1].removesuffix("161]]") + "162]]",
    )
    # Constant O(1): nonce read, max_sequences, tx.touch lock, session read, lookup, check, insert.
    assert len(statements) <= 7


def test_unmask_batches_resolve_in_one_statement(counted_masker):
    masker, statements = counted_masker
    session = masker.session()
    people = [{"name": f"Person {i}"} for i in range(100)]
    rows = session.mask(people, source="people").to_dicts()
    text = ", ".join(row["name"] for row in rows)
    expected = ", ".join(row["name"] for row in people)

    statements.clear()
    assert session.unmask(text) == expected
    assert len(statements) == 1

    statements.clear()
    assert session.unmask_many([text] * 10) == [expected] * 10
    assert len(statements) == 1

    statements.clear()
    assert session.unmask_data({"people": [rows[:50]]}) == {"people": [people[:50]]}
    assert len(statements) == 1


def test_unmask_many_batches_exact_tokens_and_repairs(counted_masker):
    masker, statements = counted_masker
    events = []
    masker.on_event = events.append
    session = masker.session()
    tokens = session.mask(
        [{"name": "Alex Smith"}, {"name": "Grace Hopper"}], source="people"
    ).audit.subject_tokens
    exact, repairable = tokens
    spaced = f"[[ {repairable[2:-2].upper()} ]]"
    escaped = repairable.replace("[", "&#91;").replace("]", "&#93;")
    unknown = "[[ person-xxxx-999 ]]"

    statements.clear()
    assert session.unmask_many([exact, spaced, escaped, unknown], repair_near_miss=True) == [
        "Alex Smith",
        "Grace Hopper",
        "Grace Hopper",
        unknown,
    ]
    assert len(statements) == 1
    assert events[-1].repaired_tokens == 2

    statements.clear()
    assert session.unmask(f"{exact} {spaced}", repair_near_miss=True) == "Alex Smith Grace Hopper"
    assert len(statements) == 1


def test_mask_text_recognizes_one_canonical_value():
    session = Masker(Policy({"people": {"name": t.token("person")}})).session()
    recognizer = t.known_values(["Alex Smith"], aliases={"Lex": "Alex Smith"})
    text = session.mask_text("alex smith and Alex Smith and ALEX SMITH", recognizers=[recognizer])
    tokens = session.find_tokens(text)
    assert len(tokens) == 3
    assert len(set(tokens)) == 1
    assert session.unmask(text) == "Alex Smith and Alex Smith and Alex Smith"
    assert session.mask_text("Lex", recognizers=[recognizer]) == tokens[0]


def test_staged_tokens_survive_later_scrub_rules():
    scrub = t.scrub_text(
        {"email": r"alex@example\.test", "letters": r"[a-z]+"},
        recognizers=[t.RegexRecognizer({"digits": r"[0-9]+"})],
    )
    session = Masker(Policy({"notes": {"text": scrub}})).session()
    raw = "alex@example.test 123"
    batch = session.mask([{"text": raw}], source="notes")
    text = batch.to_dicts()[0]["text"]
    assert session.find_tokens(text) == list(batch.audit.subject_tokens)
    assert len(batch.audit.subject_tokens) == 2
    assert session.unmask(text) == raw


def test_scan_short_values_requires_explicit_opt_in():
    policy = Policy(
        {
            "people": {
                "name": t.token("person"),
                "age": t.token("age", leak_guard=True),
                "alias": t.token("alias", leak_guard=True),
            }
        }
    )
    session = Masker(policy, leak_guard=True).session()
    assert session.scan("Jo is 42 and goes by J") == []
    batch = session.mask([{"name": "Jo", "age": 42, "alias": "J"}], source="people")
    findings = session.scan("Jo is 42 and goes by J")
    assert [finding.token for finding in findings] == list(batch.audit.subject_tokens[1:])
