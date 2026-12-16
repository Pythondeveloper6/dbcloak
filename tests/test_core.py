"""Tests for the core engine: parser, policy, transforms, vaults, sessions."""

import asyncio
import datetime as dt
import random
import sqlite3
from dataclasses import dataclass
from decimal import Decimal
from uuid import UUID

import pytest

import dbcloak
from dbcloak import (
    FernetCipher,
    Masker,
    MemoryVault,
    Policy,
    RowLimitExceeded,
    SchemaDriftError,
    SQLiteVault,
    TokenResolutionError,
    UnauthorizedUnmaskError,
    UnmappedFieldError,
    VaultError,
)
from dbcloak import transforms as t
from dbcloak.parser import TokenStreamParser, aparse_stream, parse_stream, parse_text


def _resolve(token: str, namespace: str) -> str:
    return f"<{namespace}>[[user-abcd-1]]"  # token-shaped output: must not be re-scanned


@pytest.mark.parametrize(
    "text, expected",
    [
        ("[[foo [[user-abcd-1]]", "[[foo <user>[[user-abcd-1]]"),
        ("[[[user-abcd-1]]", "[<user>[[user-abcd-1]]"),
        ("[[user-abcd-1]][[email-zz99-20]]", "<user>[[user-abcd-1]]<email>[[user-abcd-1]]"),
        ("tail [[user-abcd-1", "tail [[user-abcd-1"),
        ("tail [[user-abcd-1]", "tail [[user-abcd-1]"),
        (
            "[[user-abcd-0]] [[user-1]] [[User-abcd-1]]",
            "[[user-abcd-0]] [[user-1]] [[User-abcd-1]]",
        ),
    ],
)
def test_parser_cases_at_every_split(text: str, expected: str) -> None:
    assert parse_text(text, _resolve) == expected
    assert "".join(parse_stream(list(text), _resolve)) == expected
    for i in range(len(text) + 1):
        assert "".join(parse_stream([text[:i], text[i:]], _resolve)) == expected


def test_parser_random_chunking_matches_whole_text() -> None:
    rng = random.Random(7)
    pieces = ["[", "]", "[[", "]]", "-", "ab", "abcd", "1", "0", " ", "[[u-abcd-12]]", "x_"]
    for _ in range(1500):
        text = "".join(rng.choice(pieces) for _ in range(rng.randint(0, 30)))
        chunks, pos = [], 0
        while pos < len(text):
            step = rng.randint(1, 7)
            chunks.append(text[pos : pos + step])
            pos += step
        assert "".join(parse_stream(chunks, _resolve)) == parse_text(text, _resolve)


def test_parser_holdback_is_bounded() -> None:
    parser = TokenStreamParser(_resolve)
    for char in "[[" + "a" * 10_000:
        parser.feed(char)
        assert len(parser._pending) < 64


def test_async_stream() -> None:
    async def run() -> str:
        async def chunks():
            for char in "hi [[user-abcd-1]]!":
                yield char

        return "".join([c async for c in aparse_stream(chunks(), _resolve)])

    assert asyncio.run(run()) == "hi <user>[[user-abcd-1]]!"


def _policy() -> Policy:
    return Policy(
        {
            "customers": {
                "id": t.token("customer"),
                "email": t.token("email"),
                "national_id": t.drop(),
                "status": t.keep(),
                "notes": t.scrub_text(),
                "profile": {"city": t.keep(), "name": t.token("name"), "pin": t.drop()},
            },
        }
    )


ROW = {
    "id": 7,
    "email": "ana@example.com",
    "national_id": "X-SECRET",
    "status": "active",
    "notes": "write to bob@example.org about it",
    "profile": {"city": "Springfield", "name": "Ana Doe", "pin": "9999"},
}


def test_mask_roundtrip_and_audit() -> None:
    events = []
    with Masker(_policy(), on_event=events.append).session(actor_id="a1") as s:
        batch = s.mask([ROW], source="customers")
        row = batch.to_dicts()[0]
        assert "national_id" not in row and "pin" not in row["profile"]
        assert row["status"] == "active" and row["profile"]["city"] == "Springfield"
        assert "bob@example.org" not in row["notes"] and "[[pii_email-" in row["notes"]
        assert s.unmask(row["email"]) == "ana@example.com"
        assert s.unmask(row["notes"]) == ROW["notes"]
        assert s.unmask(row["email"], can_unmask=lambda ns, meta: False) == row["email"]
        assert (
            s.unmask(row["email"], can_unmask=lambda ns, meta: False, denied_placeholder="***")
            == "***"
        )
    assert events[0].event_type == "mask" and "national_id" in events[0].dropped_fields
    assert events[-1].denied_tokens == 1
    assert "ana@example.com" not in repr(events)


def test_unmapped_keys_fail_closed() -> None:
    s = Masker(_policy()).session()
    for data in ([{**ROW, "surprise": 1}], iter([{**ROW, "surprise": 1}])):
        with pytest.raises(UnmappedFieldError, match="surprise"):
            s.mask(data, source="customers")
    with pytest.raises(UnmappedFieldError, match=r"profile\.extra"):
        s.mask([{**ROW, "profile": {"extra": 1}}], source="customers")
    cursor = sqlite3.connect(":memory:").execute("select 1 as id, 2 as surprise")
    with pytest.raises(UnmappedFieldError, match="surprise"):
        s.mask(cursor, source="customers")
    lenient = Masker(Policy({"c": {"id": t.keep()}}, unmapped="drop")).session()
    assert lenient.mask([{"id": 1, "surprise": 2}], source="c").to_dicts() == [{"id": 1}]


def test_row_limit() -> None:
    with pytest.raises(RowLimitExceeded):
        Masker(_policy()).session().mask([ROW, ROW], source="customers", max_rows=1)


def test_token_shaped_database_text_does_not_resolve() -> None:
    s = Masker(_policy()).session()
    email = s.mask([ROW], source="customers").to_dicts()[0]["email"]
    planted = s.mask(
        [{"status": email, "notes": f"see {email}", "profile": {"city": [email]}}],
        source="customers",
    )
    assert "ana@example.com" not in s.unmask(repr(planted.to_dicts()))


def test_leak_guard() -> None:
    policy = Policy(
        {"u": {"note": t.keep(), "email": t.token("email"), "id": t.token("id"), "s": t.token("s")}}
    )
    rows = [
        {"note": "ping ana@example.com re 123456 and abc", "email": None, "id": None, "s": None},
        {"note": "ok", "email": "ana@example.com", "id": 123456, "s": "abc"},
    ]
    batch = Masker(policy, leak_guard=True).session().mask(rows, source="u")
    note = batch.to_dicts()[0]["note"]
    assert "ana@example.com" not in note and "123456" in note and "abc" in note
    assert batch.audit.leak_guard_hits == 1


@dataclass
class Owner:
    email: str
    password: str


@dataclass
class Order:
    total: int
    owner: Owner


def test_nested_dataclass() -> None:
    policy = Policy(
        {
            Order: {"total": t.keep(), "owner": t.nested(Owner)},
            Owner: {"email": t.token("email"), "password": t.drop()},
        }
    )
    row = Masker(policy).session().mask(Order(5, Owner("a@b.io", "pw"))).to_dicts()[0]
    assert row["total"] == 5 and set(row["owner"]) == {"email"}
    assert row["owner"]["email"].startswith("[[email-")


def test_fields_for() -> None:
    policy = Policy(
        {
            "orders": {"id": t.keep(), "secret": t.drop(), "user": t.nested("users")},
            "users": {"email": t.keep(), "org": t.nested("orgs"), "pw": t.drop()},
            "orgs": {"name": t.keep(), "owner": t.nested("users")},
        }
    )
    assert policy.fields_for("orders") == (["id", "user"], {"user": ["email", "org__name"]})


def test_unmask_args() -> None:
    s = Masker(_policy()).session()
    row = s.mask([ROW], source="customers").to_dicts()[0]
    cid, email = row["id"], row["email"]
    out = s.unmask_args(
        {"cid": cid, "to": [f"mail {email}"], "n": 3}, allow={"cid": "customer", "to": "email"}
    )
    assert out == {"cid": 7, "to": ["mail ana@example.com"], "n": 3}
    bad: list[dict[str, object]] = [
        {"cid": email},
        {"other": cid},
        {"cid": "[[customer-zzzz-999]]"},
        {"cid": {cid: 1}},
        {"other": {"deep": [cid]}},
    ]
    for args in bad:
        with pytest.raises(TokenResolutionError):
            s.unmask_args(args, allow={"cid": "customer"})
    with pytest.raises(UnauthorizedUnmaskError):
        s.unmask_args({"cid": cid}, allow={"cid": "customer"}, can_unmask=lambda ns, m: False)


def test_session_isolation_and_clear() -> None:
    vault = MemoryVault()
    masker = Masker(_policy(), vault=vault)
    with masker.session(session_id="c1", tenant_id="t1") as s:
        token = s.mask([ROW], source="customers").to_dicts()[0]["email"]
    assert masker.session(session_id="c1", tenant_id="t1").unmask(token) == "ana@example.com"
    assert masker.session(session_id="c1", tenant_id="t2").unmask(token) == token
    assert masker.session(session_id="c2", tenant_id="t1").unmask(token) == token
    with masker.session() as ephemeral:
        ephemeral.mask([ROW], source="customers")
    assert not vault.list_records(session_id=ephemeral.session_id, tenant_id=None)


def test_sqlite_vault_resumes_encrypted(tmp_path) -> None:
    from cryptography.fernet import Fernet

    key = Fernet.generate_key()
    path = tmp_path / "vault.db"
    first = SQLiteVault(path, cipher=FernetCipher(key))
    s = Masker(_policy(), vault=first).session(session_id="c1", tenant_id="t1")
    token = s.mask([ROW], source="customers").to_dicts()[0]["email"]
    first.close()
    for file in tmp_path.iterdir():
        assert b"ana@example.com" not in file.read_bytes()

    second = SQLiteVault(path, cipher=FernetCipher(key))
    resumed = Masker(_policy(), vault=second).session(session_id="c1", tenant_id="t1")
    assert resumed.unmask(token) == "ana@example.com"
    again = resumed.mask([ROW, {"email": "new@example.com"}], source="customers").to_dicts()
    assert again[0]["email"] == token and again[1]["email"] not in (token, "new@example.com")

    # a ciphertext moved onto another token must fail authentication
    with sqlite3.connect(path) as raw:
        raw.execute(
            "update dbcloak_tokens set token = '[[email-evil-1]]' where token = ?", (token,)
        )
    with pytest.raises(VaultError):
        resumed.unmask("[[email-evil-1]]")
    second.clear_session(session_id="c1", tenant_id="t1")
    assert second.list_records(session_id="c1", tenant_id="t1") == []
    second.close()


@pytest.mark.parametrize(
    "value",
    [
        7,
        1.5,
        True,
        "x",
        Decimal("1.20"),
        dt.date(2026, 1, 2),
        dt.datetime(2026, 1, 2, 3, 4),
        dt.time(5, 6),
        UUID(int=5),
        b"\x00\xff",
        {"a": 1},
        [1, "b"],
    ],
)
def test_typed_values_survive_sqlite(value: object) -> None:
    vault = SQLiteVault(":memory:", allow_plaintext=True)
    masker = Masker(Policy({"r": {"v": t.token("v")}}), vault=vault)
    s = masker.session(session_id="s")
    token = s.mask([{"v": value}], source="r").to_dicts()[0]["v"]
    restored = s.unmask_args({"k": token}, allow={"k": "v"})["k"]
    assert restored == value and type(restored) is type(value)


def test_sqlite_requires_cipher() -> None:
    with pytest.raises(VaultError):
        SQLiteVault(":memory:")


class EncryptedCharField:
    pass


@dataclass
class Account:
    id: int
    iban: EncryptedCharField


def test_validate() -> None:
    Policy({Account: {"id": t.keep(), "iban": t.drop()}}).validate(Account)
    with pytest.raises(SchemaDriftError, match="iban has no policy rule"):
        Policy({Account: {"id": t.keep()}}).validate(Account)
    with pytest.raises(SchemaDriftError, match="ghost"):
        Policy({Account: {"id": t.keep(), "iban": t.drop(), "ghost": t.keep()}}).validate(Account)
    leaky = Policy({Account: {"id": t.keep(), "iban": t.keep()}})
    with pytest.raises(SchemaDriftError, match="encrypted"):
        leaky.validate(Account)
    leaky.validate(Account, allow_encrypted_keep={"iban"})
    with pytest.raises(SchemaDriftError):
        _policy().validate_rows("customers", [{"profile": {"new": 1}}])
    with pytest.raises(SchemaDriftError):
        _policy().validate_keys("customers", ["id", "new"])


def test_scrub_leaves_iso_dates() -> None:
    s = Masker(Policy({"r": {"v": t.scrub_text()}})).session()
    out = s.mask([{"v": "due 2026-12-16, call +1 415 555 0100"}], source="r").to_dicts()[0]["v"]
    assert out.startswith("due 2026-12-16, call [[pii_phone-") and "0100" not in out


def test_bad_namespace() -> None:
    with pytest.raises(dbcloak.PolicyError):
        t.token("Bad-NS")


def test_output_helpers() -> None:
    s = Masker(_policy()).session()
    batch = s.mask([ROW], source="customers")
    assert "[[email-" in batch.to_json(compact=True) and "active" in batch.to_markdown()
    preview = s.preview([ROW], source="customers")
    assert "ana@example.com" in preview and "X-SECRET" not in preview
    assert "email" in s.prompt_hint() and "-1]]" not in s.prompt_hint()
