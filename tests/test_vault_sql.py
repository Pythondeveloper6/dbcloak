from __future__ import annotations

import sqlite3
import threading
from contextlib import closing
from functools import partial

import pytest
import sqlalchemy as sa

from dbcloak import Masker, Policy, VaultError
from dbcloak import transforms as t
from dbcloak.vault import AESGCMCipher, vault_ddl
from dbcloak.vault_sql import DBAPIVault, SQLAlchemyVault

KEY = AESGCMCipher.generate_key()
ROW = {"v": "alice@example.com"}


@pytest.mark.parametrize("size", [16, 24, 32])
def test_aesgcm_roundtrip(size: int) -> None:
    cipher = AESGCMCipher(b"k" * size)
    sealed = cipher.encrypt(b"secret", associated_data=b"a")
    assert b"secret" not in sealed
    assert sealed != cipher.encrypt(b"secret", associated_data=b"a")
    assert cipher.decrypt(sealed, associated_data=b"a") == b"secret"


def test_aesgcm_rejects_aad_mismatch_tampering_and_truncation() -> None:
    cipher = AESGCMCipher(KEY)
    sealed = cipher.encrypt(b"secret", associated_data=b"a")
    with pytest.raises(VaultError):
        cipher.decrypt(sealed, associated_data=b"b")
    for i in (0, 12, len(sealed) - 1):
        tampered = bytearray(sealed)
        tampered[i] ^= 1
        with pytest.raises(VaultError):
            cipher.decrypt(bytes(tampered), associated_data=b"a")
    with pytest.raises(VaultError):
        cipher.decrypt(sealed[:5], associated_data=b"a")


@pytest.mark.parametrize("size", [0, 15, 31, 33])
def test_aesgcm_invalid_key_length(size: int) -> None:
    with pytest.raises(ValueError):
        AESGCMCipher(b"k" * size)


def test_generate_key_is_aes256() -> None:
    assert len(KEY) == 32


def test_vault_ddl_is_executable() -> None:
    with closing(sqlite3.connect(":memory:")) as conn:
        conn.executescript(vault_ddl(table_prefix="app_"))
        names = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    assert names == {"app_sessions", "app_tokens"}


def test_vault_ddl_schema_qualification() -> None:
    ddl = vault_ddl(schema="privacy")
    assert "CREATE TABLE privacy.dbcloak_sessions (" in ddl
    assert "CREATE TABLE privacy.dbcloak_tokens (" in ddl


@pytest.mark.parametrize("bad", ["", "1abc", "a-b", "a b", "a;drop", "a.b", 'a"', "abc\n", "é"])
def test_invalid_identifiers_rejected(bad: str, tmp_path) -> None:
    with pytest.raises(ValueError):
        vault_ddl(table_prefix=bad)
    with pytest.raises(ValueError):
        vault_ddl(schema=bad)
    with pytest.raises(ValueError):
        DBAPIVault(lambda: pytest.fail("connected"), allow_plaintext=True, table_prefix=bad)
    with pytest.raises(ValueError):
        SQLAlchemyVault(None, allow_plaintext=True, schema=bad)


@pytest.fixture(params=["sqlalchemy", "dbapi"])
def make_vault(request, tmp_path):
    path = tmp_path / "vault.db"
    engines = []

    def make(**kwargs):
        kwargs.setdefault("cipher", AESGCMCipher(KEY))
        if request.param == "dbapi":
            return DBAPIVault(partial(sqlite3.connect, path), **kwargs)
        engine = sa.create_engine(f"sqlite:///{path}")
        engines.append(engine)
        return SQLAlchemyVault(engine, **kwargs)

    make.path = path
    yield make
    for engine in engines:
        engine.dispose()


def _session(vault, tenant="t1", session="c1"):
    masker = Masker(Policy({"r": {"v": t.token("email")}}), vault=vault)
    return masker.session(session_id=session, tenant_id=tenant)


def _mask(session, row=ROW) -> str:
    return session.mask(row, source="r").to_dicts()[0]["v"]


def test_masker_roundtrip_persists(make_vault) -> None:
    token = _mask(_session(make_vault()))
    resumed = _session(make_vault())
    assert resumed.unmask(token) == ROW["v"]
    assert _mask(resumed) == token
    assert _mask(resumed, {"v": "bob@example.com"}) != token
    assert b"alice@example.com" not in make_vault.path.read_bytes()


def test_list_records(make_vault) -> None:
    vault = make_vault()
    s = _session(vault)
    tokens = {_mask(s), _mask(s, {"v": "bob@example.com"})}
    records = vault.list_records(session_id="c1", tenant_id="t1")
    assert {r.token for r in records} == tokens
    assert {r.raw_value for r in records} == {"alice@example.com", "bob@example.com"}


@pytest.mark.parametrize(
    ("tenant", "session"), [("t2", "c1"), ("T1", "c1"), (None, "c1"), ("t1", "C1")]
)
def test_cross_tenant_and_session_isolation(make_vault, tenant, session) -> None:
    vault = make_vault()
    token = _mask(_session(vault))
    assert vault.resolve_token(session_id=session, tenant_id=tenant, token=token) is None
    assert vault.list_records(session_id=session, tenant_id=tenant) == []


@pytest.mark.parametrize("schema", [None, "main"])
def test_create_tables_false_with_ddl(make_vault, schema) -> None:
    broken = make_vault(create_tables=False, table_prefix="app_", schema=schema)
    with pytest.raises(VaultError):
        _mask(_session(broken))
    with closing(sqlite3.connect(make_vault.path)) as conn:
        conn.executescript(vault_ddl(table_prefix="app_", schema=schema))
    vault = make_vault(create_tables=False, table_prefix="app_", schema=schema)
    token = _mask(_session(vault))
    assert _session(vault).unmask(token) == ROW["v"]


@pytest.mark.parametrize("payload", ["AAAA" * 20, "not base64!"])
def test_tampered_ciphertext(make_vault, payload: str) -> None:
    vault = make_vault()
    token = _mask(_session(vault))
    with closing(sqlite3.connect(make_vault.path)) as conn, conn:
        conn.execute("UPDATE dbcloak_tokens SET payload = ?", (payload,))
    with pytest.raises(VaultError):
        vault.resolve_token(session_id="c1", tenant_id="t1", token=token)


def test_payload_cannot_be_moved_between_tokens(make_vault) -> None:
    vault = make_vault()
    s = _session(vault)
    first, _ = _mask(s), _mask(s, {"v": "bob@example.com"})
    with closing(sqlite3.connect(make_vault.path)) as conn, conn:
        conn.execute(
            "UPDATE dbcloak_tokens SET payload ="
            " (SELECT payload FROM dbcloak_tokens WHERE token <> ?) WHERE token = ?",
            (first, first),
        )
    with pytest.raises(VaultError):
        vault.resolve_token(session_id="c1", tenant_id="t1", token=first)


def test_clear_session(make_vault) -> None:
    vault = make_vault()
    token = _mask(_session(vault))
    other = _mask(_session(vault, session="c2"))
    vault.clear_session(session_id="c1", tenant_id="t1")
    assert vault.resolve_token(session_id="c1", tenant_id="t1", token=token) is None
    assert vault.resolve_token(session_id="c2", tenant_id="t1", token=other) is not None
    with closing(sqlite3.connect(make_vault.path)) as conn:
        assert conn.execute("SELECT count(*) FROM dbcloak_sessions").fetchone() == (1,)


def test_cipher_required(make_vault) -> None:
    with pytest.raises(VaultError, match="needs a cipher"):
        make_vault(cipher=None)


def test_concurrent_duplicate_insert_rereads_winner(make_vault, monkeypatch) -> None:
    vault = make_vault()
    args = {
        "session_id": "c1",
        "tenant_id": "t1",
        "namespace": "email",
        "canonical_key": "k",
        "raw_value": "x",
        "value_type": "str",
    }
    winner = vault.get_or_create_token(**args, token_factory=lambda: "winner")

    # Hide the winner's row from the first lookup, as if it had committed just after the read.
    from dbcloak import vault_sql

    calls = []
    for cls in (vault_sql._SQLAlchemyTx, vault_sql._DBAPITx):
        original = cls.select_in

        def select_in(self, table, columns, where, column, values, _original=original):
            if column == "lookup":
                calls.append(1)
                if len(calls) == 1:
                    return []
            return _original(self, table, columns, where, column, values)

        monkeypatch.setattr(cls, "select_in", select_in)

    assert vault.get_or_create_token(**args, token_factory=lambda: "loser") == winner
    assert len(calls) == 2


def test_threads_agree_on_nonce(make_vault) -> None:
    vault = make_vault()
    vault.get_or_create_token(
        session_id="c1",
        tenant_id=None,
        namespace="n",
        canonical_key="k",
        raw_value="x",
        value_type="str",
        token_factory=lambda: "tok",
    )
    first = vault.get_or_create_nonce(session_id="c1", tenant_id=None, nonce_factory=lambda: "a")
    seen: list[str] = []
    thread = threading.Thread(
        target=lambda: seen.append(
            vault.get_or_create_nonce(session_id="c1", tenant_id=None, nonce_factory=lambda: "b")
        )
    )
    thread.start()
    thread.join()
    assert first == "a"
    assert seen == ["a"]


def test_dbapi_pyformat_and_format_placeholders() -> None:
    from dbcloak.vault_sql import _DBAPITx

    class Cursor:
        def execute(self, sql, params):
            self.call = (sql, params)

        def fetchall(self):
            return []

    cursor = Cursor()
    for style, expected in [
        ("format", ("SELECT x FROM tt WHERE a = %s AND b = %s", (1, 2))),
        ("pyformat", ("SELECT x FROM tt WHERE a = %(p0)s AND b = %(p1)s", {"p0": 1, "p1": 2})),
    ]:
        _DBAPITx(cursor, {"tokens": "tt"}, style).select("tokens", ("x",), {"a": 1, "b": 2})
        assert cursor.call == expected


def _items(count, start=0):
    return [("email", f"k{i}", f"v{i}", "str", None) for i in range(start, start + count)]


def _factory():
    counter = iter(range(1, 100_000))
    return lambda namespace: f"[[{namespace}-abcd-{next(counter)}]]"


SCOPE = {"session_id": "c1", "tenant_id": "t1"}


@pytest.fixture
def counted(tmp_path):
    engine = sa.create_engine(f"sqlite:///{tmp_path / 'counted.db'}")
    vault = SQLAlchemyVault(engine, cipher=AESGCMCipher(KEY))
    statements: list[str] = []
    sa.event.listen(
        engine, "before_cursor_execute", lambda conn, cursor, sql, *_: statements.append(sql)
    )
    yield vault, statements
    engine.dispose()


def test_batch_statement_counts(counted) -> None:
    vault, statements = counted
    created = vault.get_or_create_tokens(**SCOPE, items=_items(100), token_factory=_factory())
    assert len(set(created.values())) == 100
    assert len(statements) <= 8, statements

    statements.clear()
    records = vault.resolve_tokens(**SCOPE, tokens=list(created.values()))
    assert len(statements) == 1, statements
    assert {r.raw_value for r in records.values()} == {f"v{i}" for i in range(100)}

    statements.clear()
    assert vault.max_sequences(**SCOPE) == {"email": 100}
    assert len(statements) == 1


def test_161_tokens_in_six_statements(counted) -> None:
    vault, statements = counted
    factory = _factory()
    vault.get_or_create_tokens(**SCOPE, items=_items(161), token_factory=factory)
    assert len(statements) <= 6, statements
    statements.clear()
    vault.get_or_create_tokens(**SCOPE, items=_items(161, start=161), token_factory=factory)
    assert len(statements) <= 6, statements


def test_unseeded_resume_does_not_probe_one_by_one(counted) -> None:
    vault, statements = counted
    first = vault.get_or_create_tokens(**SCOPE, items=_items(100), token_factory=_factory())
    statements.clear()
    second = vault.get_or_create_tokens(
        **SCOPE, items=_items(2, start=100), token_factory=_factory()
    )
    assert not set(first.values()) & set(second.values())
    assert len(statements) <= 7, statements


def test_batch_and_single_agree(make_vault) -> None:
    vault = make_vault()
    created = vault.get_or_create_tokens(**SCOPE, items=_items(3), token_factory=_factory())
    again = vault.get_or_create_tokens(**SCOPE, items=_items(4), token_factory=_factory())
    assert {key: again[key] for key in created} == created
    assert len(set(again.values())) == 4
    single = vault.get_or_create_token(
        **SCOPE,
        namespace="email",
        canonical_key="k0",
        raw_value="v0",
        value_type="str",
        token_factory=lambda: pytest.fail("issued"),
    )
    assert single == created["email", "k0"]
    records = vault.resolve_tokens(**SCOPE, tokens=[*again.values(), "[[email-abcd-999]]"])
    assert set(records) == set(again.values())
    assert vault.resolve_tokens(session_id="c2", tenant_id="t1", tokens=list(again.values())) == {}


def test_batch_conflict_retries(make_vault, monkeypatch) -> None:
    vault = make_vault()
    created = vault.get_or_create_tokens(**SCOPE, items=_items(3), token_factory=_factory())

    from dbcloak import vault_sql

    calls = []
    for cls in (vault_sql._SQLAlchemyTx, vault_sql._DBAPITx):
        original = cls.select_in

        def select_in(self, table, columns, where, column, values, _original=original):
            if column == "lookup":
                calls.append(1)
                if len(calls) == 1:
                    return []
            return _original(self, table, columns, where, column, values)

        monkeypatch.setattr(cls, "select_in", select_in)

    again = vault.get_or_create_tokens(**SCOPE, items=_items(3), token_factory=_factory())
    assert again == created
    assert len(calls) == 2


def test_threads_share_one_sqlalchemy_vault_without_a_lock(tmp_path) -> None:
    engine = sa.create_engine(f"sqlite:///{tmp_path / 'threads.db'}")
    vault = SQLAlchemyVault(engine, cipher=AESGCMCipher(KEY))
    inside = threading.Barrier(2, timeout=5)
    run = vault._run

    def both_inside(operation):
        def wrapped(tx):
            inside.wait()  # deadlocks (and times out) if a process-wide lock serializes _run
            return operation(tx)

        return run(wrapped)

    vault._run = both_inside
    results: list[dict] = []
    threads = [
        threading.Thread(
            target=lambda: results.append(vault.resolve_tokens(**SCOPE, tokens=["missing"]))
        )
        for _ in range(2)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    engine.dispose()
    assert results == [{}, {}]


@pytest.mark.parametrize(
    ("dialect", "expected"),
    [
        ("mssql", ["NVARCHAR(255)", "payload VARCHAR(MAX)", "FLOAT(53)"]),
        ("mysql", ["VARCHAR(255)", "payload LONGTEXT", "last_used_at DOUBLE,"]),
        ("postgresql", ["payload TEXT", "last_used_at DOUBLE PRECISION"]),
        ("sqlite", ["tenant TEXT", "last_used_at REAL"]),
    ],
)
def test_vault_ddl_dialects(dialect, expected) -> None:
    ddl = vault_ddl(dialect=dialect)
    for fragment in expected:
        assert fragment in ddl


def test_vault_ddl_sqlite_is_executable_and_unknown_dialect_rejected() -> None:
    with closing(sqlite3.connect(":memory:")) as conn:
        conn.executescript(vault_ddl(dialect="sqlite"))
    with pytest.raises(ValueError, match="dialect"):
        vault_ddl(dialect="oracle")  # type: ignore[arg-type]
