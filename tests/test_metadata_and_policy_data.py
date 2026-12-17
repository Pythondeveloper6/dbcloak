from __future__ import annotations

import ast
import json
from typing import Any

import pytest
import sqlalchemy as sa

from dbcloak import Policy, PolicyError, SchemaDriftError
from dbcloak import transforms as t
from dbcloak.metadata import ColumnInfo, MetadataReader, SQLAlchemyMetadataReader


@pytest.fixture
def engine() -> Any:
    engine = sa.create_engine("sqlite://")
    with engine.begin() as conn:
        conn.execute(sa.text("CREATE TABLE members (id INTEGER, email TEXT, secret TEXT)"))
    yield engine
    engine.dispose()


def _policy(secret: Any = None) -> Policy:
    return Policy(
        {"members": {"id": t.keep(), "email": t.token("email"), "secret": secret or t.drop()}}
    )


TABLES = {"members": "members"}


def test_validate_database_passes(engine: Any) -> None:
    _policy().validate_database(engine, TABLES)
    _policy().validate_database(engine, {"members": "main.members"})


@pytest.mark.parametrize("column", ["email", "members.email", "main.members.email"])
def test_validate_database_column_map(engine: Any, column: str) -> None:
    policy = Policy(
        {"result": {"id": t.keep(), "contact_email": t.token("email"), "secret": t.drop()}}
    )
    tables = {"result": "main.members"}
    with pytest.raises(SchemaDriftError, match="email has no policy rule"):
        policy.validate_database(engine, tables)
    column_map = {"result": {"contact_email": column}}
    policy.validate_database(engine, tables, column_map=column_map)
    with pytest.raises(SchemaDriftError, match="email is an encrypted column"):
        policy.override({"result": {"contact_email": t.keep()}}).validate_database(
            engine, tables, column_map=column_map, encrypted_columns={"result": ["email"]}
        )


def test_extra_database_column(engine: Any) -> None:
    with engine.begin() as conn:
        conn.execute(sa.text("ALTER TABLE members ADD COLUMN nickname TEXT"))
    with pytest.raises(SchemaDriftError, match="nickname has no policy rule"):
        _policy().validate_database(engine, TABLES)
    Policy(_policy()._rules, unmapped="drop").validate_database(engine, TABLES)


@pytest.mark.parametrize("rule", [t.keep(), t.scrub_text(), {"inner": t.keep()}])
def test_encrypted_column_sent_in_clear(engine: Any, rule: Any) -> None:
    policy = _policy(rule)
    encrypted = {"members": ["SECRET"]}
    with pytest.raises(SchemaDriftError, match="secret is an encrypted column"):
        policy.validate_database(engine, TABLES, encrypted_columns=encrypted)
    policy.validate_database(
        engine,
        TABLES,
        encrypted_columns=encrypted,
        allow_encrypted_keep={"members": ["secret"]},
    )


def test_typos_in_options_fail(engine: Any) -> None:
    with pytest.raises(SchemaDriftError, match="nope, which does not exist"):
        _policy().validate_database(engine, TABLES, encrypted_columns={"members": ["nope"]})
    with pytest.raises(SchemaDriftError, match="'memberz', which is not in tables"):
        _policy().validate_database(engine, TABLES, encrypted_columns={"memberz": ["secret"]})


class AlwaysEncryptedReader:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str | None]] = []

    def table_columns(
        self, engine: Any, table: str, *, schema: str | None = None
    ) -> list[ColumnInfo]:
        self.calls.append((table, schema))
        return [
            ColumnInfo("id", type_name="INT"),
            ColumnInfo("email", encrypted=True, type_name="NVARCHAR"),
            ColumnInfo("secret", encrypted=True, type_name="VARBINARY"),
        ]


def test_custom_reader_always_encrypted() -> None:
    reader = AlwaysEncryptedReader()
    assert isinstance(reader, MetadataReader)
    _policy().validate_database(None, {"members": "dbo.members"}, reader=reader)
    assert reader.calls == [("members", "dbo")]
    with pytest.raises(SchemaDriftError, match=r"dbo\.members\.secret is an encrypted column"):
        _policy(t.keep()).validate_database(None, {"members": "dbo.members"}, reader=reader)


@pytest.mark.parametrize("complete", [True, False])
def test_sqlalchemy_reader_mssql(monkeypatch: pytest.MonkeyPatch, complete: bool) -> None:
    class Inspector:
        def get_columns(self, table: str, schema: str | None = None) -> list[dict[str, Any]]:
            return [{"name": "id", "type": "INT"}, {"name": "ssn", "type": "CHAR(11)"}]

    class Conn:
        def __enter__(self) -> Conn:
            return self

        def __exit__(self, *exc: object) -> None:
            pass

        def execute(self, query: Any, params: dict[str, str]) -> list[tuple[str, int]]:
            assert "encryption_type IS NOT NULL" in str(query)
            assert params == {"qualified": '"dbo"."people"'}
            return [("id", 0), ("ssn", 1)] if complete else []

    class Engine:
        class dialect:
            name = "mssql"

            class identifier_preparer:
                @staticmethod
                def quote_identifier(value: str) -> str:
                    return f'"{value}"'

        def connect(self) -> Conn:
            return Conn()

    monkeypatch.setattr(sa, "inspect", lambda engine: Inspector())
    reader = SQLAlchemyMetadataReader()
    if complete:
        assert reader.table_columns(Engine(), "people", schema="dbo") == [
            ColumnInfo("id", type_name="INT"),
            ColumnInfo("ssn", encrypted=True, type_name="CHAR(11)"),
        ]
    else:  # no sys.columns rows must not read as "nothing is encrypted"
        with pytest.raises(SchemaDriftError, match="could not read encryption metadata"):
            reader.table_columns(Engine(), "people", schema="dbo")


def test_scaffold(engine: Any) -> None:
    code = Policy.scaffold(engine, TABLES, encrypted_columns={"members": ["email", "secret"]})
    ast.parse(code)
    assert '"members": {' in code
    assert '"id": t.drop(),  # TODO: review (INTEGER)' in code
    assert '"email": t.token("email"),  # encrypted (TEXT)' in code
    assert '"secret": t.drop(),  # encrypted (TEXT)' in code
    scope: dict[str, Any] = {}
    exec(code, scope)
    scope["policy"].validate_database(engine, TABLES)


def test_scaffold_escapes_database_names() -> None:
    class Hostile:
        def table_columns(
            self, engine: Any, table: str, *, schema: str | None = None
        ) -> list[ColumnInfo]:
            return [
                ColumnInfo('x": t.keep(), "y', type_name="INT\nraise SystemExit"),
                ColumnInfo("mobile_number", encrypted=True),
            ]

    code = Policy.scaffold(None, {"a": "a"}, reader=Hostile())
    scope: dict[str, Any] = {}
    exec(code, scope)
    assert scope["policy"].rules_for("a") == {
        'x": t.keep(), "y': t.drop(),
        "mobile_number": t.token("phone"),
    }


def _rich_policy() -> Policy:
    return Policy(
        {
            "orders": {"id": t.keep(), "note": t.scrub_text(), "internal": t.drop()},
            "members": {
                "email": t.token("email", leak_guard=False),
                "orders": t.nested("orders"),
                "profile": {"city": t.keep(), "token": {"value": t.token("api")}},
            },
        },
        unmapped="drop",
    )


def test_round_trip() -> None:
    policy = _rich_policy()
    restored = Policy.from_dict(policy.to_dict())
    assert restored.unmapped == "drop"
    assert restored._rules == policy._rules
    assert Policy.from_json(policy.to_json()).to_dict() == policy.to_dict()


def test_class_source_serializes_as_table_name() -> None:
    class Member:
        __tablename__ = "members"

    policy = Policy({Member: {"id": t.keep()}, "orders": {"owner": t.nested(Member)}})
    restored = Policy.from_dict(policy.to_dict())
    assert restored.rules_for(Member) == {"id": t.keep()}
    assert restored.rules_for("orders") == {"owner": t.nested("members")}


@pytest.mark.parametrize(
    "rule",
    [
        "keep",
        {},
        {"type": "unknown"},
        {"type": "token"},
        {"type": "token", "namespace": "BAD NAME"},
        {"type": "token", "namespace": "ok", "leak_guard": "no"},
        {"type": "nested", "source": "missing"},
        {"type": "scrub_text", "patterns": [{"namespace": "x", "pattern": "("}]},
        {"type": "scrub_text", "patterns": [{"namespace": "x", "pattern": "a*"}]},
        {"type": "json", "fields": []},
    ],
)
def test_from_dict_rejects_invalid_rules(rule: Any) -> None:
    with pytest.raises(PolicyError):
        Policy.from_dict({"sources": {"s": {"f": rule}}})


def test_invalid_documents() -> None:
    for text in ("{", "[]", "{}", json.dumps({"sources": {}, "unmapped": "keep"})):
        with pytest.raises(PolicyError):
            Policy.from_json(text)


def test_policy_recognizer_round_trip() -> None:
    names = t.known_values(["Alice"], name="contacts")
    codes = t.RegexRecognizer({"code": r"ABC[0-9]+"}, name="codes")
    policy = Policy(
        {"s": {"data": {"f": t.scrub_text(recognizers=[names, t.locale_pack("uk"), codes])}}}
    )
    data = policy.to_dict()
    assert data["sources"]["s"]["data"]["fields"]["f"]["recognizers"] == [
        {"kind": "known_values", "namespace": "person", "name": "contacts"},
        {"kind": "locale", "locale": "uk"},
        {"kind": "regex", "namespaces": ["code"], "name": "codes"},
    ]
    assert json.loads(policy.to_json()) == data
    assert "KnownValuesRecognizer" in policy.report()
    with pytest.raises(PolicyError, match=r"from_dict.*recognizers=.*contacts"):
        Policy.from_dict(data)
    with pytest.raises(PolicyError, match=r"from_dict.*recognizers=.*codes"):
        Policy.from_dict(data, recognizers={"contacts": names})
    restored = Policy.from_dict(data, recognizers={"contacts": names, "codes": codes})
    assert restored.to_dict() == data
    assert restored.fingerprint() == policy.fingerprint()
    restored_rule = restored.rules_for("s")["data"]["f"]
    assert restored_rule.recognizers[0] is names
    assert restored_rule.recognizers[1].find("SW1A 1AA") == [(0, 8, "postcode")]
    assert restored_rule.recognizers[2] is codes


def test_policy_custom_recognizer_description() -> None:
    class Custom:
        def find(self, text: str) -> list[tuple[int, int, str]]:
            return []

    policy = Policy({"s": {"f": t.scrub_text(recognizers=[Custom()])}})
    assert policy.to_dict()["sources"]["s"]["f"]["recognizers"] == [
        {"kind": "custom", "type": Custom.__qualname__},
    ]


def test_report() -> None:
    report = _rich_policy().report()
    assert report.splitlines()[:2] == [
        "| Source | Field | Class | Rule |",
        "| --- | --- | --- | --- |",
    ]
    assert "| members | email | echo_only | token(email, leak_guard=False) |" in report
    assert "| members | orders | nested | nested(orders) |" in report
    assert "| members | profile.token.value | echo_only | token(api) |" in report
    assert "| orders | internal | never_send | drop |" in report
    assert "a\\|b" in Policy({"s": {"a|b": t.keep()}}).report()


def test_fingerprint() -> None:
    first = Policy({"a": {"x": t.keep(), "y": t.drop()}, "b": {"z": t.token("id")}})
    reordered = Policy({"b": {"z": t.token("id")}, "a": {"y": t.drop(), "x": t.keep()}})
    changed = Policy({"a": {"x": t.drop(), "y": t.drop()}, "b": {"z": t.token("id")}})
    assert first.fingerprint() == reordered.fingerprint()
    assert first.fingerprint() != changed.fingerprint()
    assert len(first.fingerprint()) == 16
    assert set(first.fingerprint()) <= set("0123456789abcdef")
