"""Tests for v0.4.0 STEP 1A: redacted reprs, vault TTL/purge, forget_value, strict mode."""

from __future__ import annotations

import pytest

from dbcloak import AESGCMCipher, Masker, MemoryVault, Policy, SQLiteVault, VaultError
from dbcloak import transforms as t
from dbcloak.exceptions import TokenResolutionError, UnauthorizedUnmaskError
from dbcloak.types import AuditEvent, TokenRecord
from dbcloak.vault_redis import RedisVault
from dbcloak.vault_sql import DBAPIVault, SQLAlchemyVault

EMAIL = "alice@example.com"


# -- redacted repr / str ----------------------------------------------------------------------


def test_token_record_repr_and_str_never_leak_raw_value() -> None:
    record = TokenRecord(
        token="[[email-abcd-1]]",
        namespace="email",
        raw_value=EMAIL,
        value_type="str",
        metadata={"secret_field": "super-secret-metadata-value"},
    )
    for rendered in (repr(record), str(record)):
        assert EMAIL not in rendered
        assert "super-secret-metadata-value" not in rendered
        assert "email-abcd-1" in rendered
        assert "email" in rendered


def test_memory_session_repr_never_leaks_raw_value() -> None:
    vault = MemoryVault()
    vault.get_or_create_token(
        session_id="s1",
        tenant_id="t1",
        namespace="email",
        canonical_key="str:" + EMAIL,
        raw_value=EMAIL,
        value_type="str",
        token_factory=lambda: "[[email-abcd-1]]",
    )
    session = vault._sessions[("t1", "s1")]
    rendered = f"{session!r} {session}"
    assert EMAIL not in rendered
    assert "tokens=1" in rendered


def test_memory_vault_and_sqlite_vault_repr_never_leak_internals(tmp_path) -> None:
    mem = MemoryVault(ttl=60)
    assert EMAIL not in repr(mem)
    assert "ttl=60" in repr(mem)

    sv = SQLiteVault(tmp_path / "v.db", allow_plaintext=True, ttl=60)
    try:
        assert EMAIL not in repr(sv)
        assert "ttl=60" in repr(sv)
    finally:
        sv.close()


# -- MemoryVault TTL / purge / fail-closed -----------------------------------------------------


def test_memory_vault_rejects_invalid_ttl() -> None:
    with pytest.raises(ValueError):
        MemoryVault(ttl=0)
    with pytest.raises(ValueError):
        MemoryVault(ttl=-1)
    with pytest.raises(ValueError):
        MemoryVault(ttl=True)


def test_memory_vault_ttl_expires_and_fails_closed() -> None:
    clock = [1000.0]
    vault = MemoryVault(ttl=30, clock=lambda: clock[0])
    token = vault.get_or_create_token(
        session_id="s1",
        tenant_id="t1",
        namespace="email",
        canonical_key="str:" + EMAIL,
        raw_value=EMAIL,
        value_type="str",
        token_factory=lambda: "[[email-abcd-1]]",
    )
    assert vault.resolve_token(session_id="s1", tenant_id="t1", token=token) is not None

    clock[0] += 31  # idle past ttl
    assert vault.resolve_token(session_id="s1", tenant_id="t1", token=token) is None
    assert vault.resolve_tokens(session_id="s1", tenant_id="t1", tokens=[token]) == {}
    assert vault.list_records(session_id="s1", tenant_id="t1") == []
    # Evicted: a fresh nonce is issued rather than resurrecting old state.
    assert (
        vault.get_or_create_nonce(session_id="s1", tenant_id="t1", nonce_factory=lambda: "zzzz")
        == "zzzz"
    )


def test_memory_vault_ttl_refreshed_on_access() -> None:
    clock = [1000.0]
    vault = MemoryVault(ttl=30, clock=lambda: clock[0])
    token = vault.get_or_create_token(
        session_id="s1",
        tenant_id="t1",
        namespace="email",
        canonical_key="str:" + EMAIL,
        raw_value=EMAIL,
        value_type="str",
        token_factory=lambda: "[[email-abcd-1]]",
    )
    clock[0] += 20
    assert vault.resolve_token(session_id="s1", tenant_id="t1", token=token) is not None
    clock[0] += 20  # would have expired from t=1000, but access at t=1020 refreshed it
    assert vault.resolve_token(session_id="s1", tenant_id="t1", token=token) is not None


def test_memory_vault_purge() -> None:
    clock = [0.0]
    vault = MemoryVault(clock=lambda: clock[0])
    vault.get_or_create_token(
        session_id="old",
        tenant_id="t1",
        namespace="email",
        canonical_key="str:a",
        raw_value="a",
        value_type="str",
        token_factory=lambda: "[[email-aaaa-1]]",
    )
    clock[0] = 100.0
    vault.get_or_create_token(
        session_id="fresh",
        tenant_id="t1",
        namespace="email",
        canonical_key="str:b",
        raw_value="b",
        value_type="str",
        token_factory=lambda: "[[email-bbbb-1]]",
    )
    clock[0] = 200.0
    assert vault.purge(older_than=150) == 1
    assert vault.resolve_token(session_id="old", tenant_id="t1", token="[[email-aaaa-1]]") is None
    assert (
        vault.resolve_token(session_id="fresh", tenant_id="t1", token="[[email-bbbb-1]]")
        is not None
    )
    with pytest.raises(ValueError):
        vault.purge(older_than=-1)


# -- SQLiteVault TTL / purge ---------------------------------------------------------------


def test_sqlite_vault_rejects_invalid_ttl(tmp_path) -> None:
    with pytest.raises(ValueError):
        SQLiteVault(tmp_path / "v.db", allow_plaintext=True, ttl=0)


def test_sqlite_vault_ttl_expires_and_fails_closed(tmp_path) -> None:
    clock = [1000.0]
    vault = SQLiteVault(tmp_path / "v.db", allow_plaintext=True, ttl=30, clock=lambda: clock[0])
    try:
        token = vault.get_or_create_token(
            session_id="s1",
            tenant_id="t1",
            namespace="email",
            canonical_key="str:" + EMAIL,
            raw_value=EMAIL,
            value_type="str",
            token_factory=lambda: "[[email-abcd-1]]",
        )
        assert vault.resolve_token(session_id="s1", tenant_id="t1", token=token) is not None
        clock[0] += 31
        assert vault.resolve_token(session_id="s1", tenant_id="t1", token=token) is None
        assert vault.resolve_tokens(session_id="s1", tenant_id="t1", tokens=[token]) == {}
        assert vault.list_records(session_id="s1", tenant_id="t1") == []
    finally:
        vault.close()


def test_sqlite_vault_migrates_last_used_at_column(tmp_path) -> None:
    import sqlite3

    path = tmp_path / "legacy.db"
    with sqlite3.connect(path) as conn:
        conn.execute(
            """CREATE TABLE dbcloak_sessions (
                tenant TEXT NOT NULL, session TEXT NOT NULL, nonce TEXT,
                lookup_key BLOB NOT NULL, PRIMARY KEY (tenant, session)
            )"""
        )
        conn.execute(
            """CREATE TABLE dbcloak_tokens (
                tenant TEXT NOT NULL, session TEXT NOT NULL, lookup BLOB NOT NULL,
                token TEXT NOT NULL, payload BLOB NOT NULL,
                PRIMARY KEY (tenant, session, lookup), UNIQUE (tenant, session, token)
            )"""
        )
    vault = SQLiteVault(path, allow_plaintext=True)
    try:
        token = vault.get_or_create_token(
            session_id="s1",
            tenant_id="t1",
            namespace="email",
            canonical_key="str:" + EMAIL,
            raw_value=EMAIL,
            value_type="str",
            token_factory=lambda: "[[email-abcd-1]]",
        )
        assert vault.resolve_token(session_id="s1", tenant_id="t1", token=token) is not None
    finally:
        vault.close()
    with sqlite3.connect(path) as conn:
        columns = {row[1] for row in conn.execute("PRAGMA table_info(dbcloak_sessions)")}
    assert "last_used_at" in columns


def test_sqlite_vault_purge(tmp_path) -> None:
    clock = [0.0]
    vault = SQLiteVault(tmp_path / "v.db", allow_plaintext=True, clock=lambda: clock[0])
    try:
        vault.get_or_create_token(
            session_id="old",
            tenant_id="t1",
            namespace="email",
            canonical_key="str:a",
            raw_value="a",
            value_type="str",
            token_factory=lambda: "[[email-aaaa-1]]",
        )
        clock[0] = 100.0
        vault.get_or_create_token(
            session_id="fresh",
            tenant_id="t1",
            namespace="email",
            canonical_key="str:b",
            raw_value="b",
            value_type="str",
            token_factory=lambda: "[[email-bbbb-1]]",
        )
        clock[0] = 200.0
        assert vault.purge(older_than=150) == 1
        assert (
            vault.resolve_token(session_id="old", tenant_id="t1", token="[[email-aaaa-1]]") is None
        )
        assert (
            vault.resolve_token(session_id="fresh", tenant_id="t1", token="[[email-bbbb-1]]")
            is not None
        )
        with pytest.raises(ValueError):
            vault.purge(older_than=float("nan"))
    finally:
        vault.close()


# -- forget_value / session.forget -------------------------------------------------------------


def _policy() -> Policy:
    return Policy({"r": {"v": t.token("email")}})


def test_memory_vault_forget_value_across_sessions_not_other_tenants() -> None:
    masker = Masker(_policy())
    s1a = masker.session(session_id="s1a", tenant_id="t1")
    s1b = masker.session(session_id="s1b", tenant_id="t1")
    s2 = masker.session(session_id="s2", tenant_id="t2")
    tok_a = s1a.mask({"v": EMAIL}, source="r").to_dicts()[0]["v"]
    tok_b = s1b.mask({"v": EMAIL}, source="r").to_dicts()[0]["v"]
    tok_other_tenant = s2.mask({"v": EMAIL}, source="r").to_dicts()[0]["v"]

    removed = s1a.forget("email", EMAIL)
    assert removed == 2
    assert s1a.unmask(tok_a) == tok_a  # unresolved -> kept as-is by default
    assert s1b.unmask(tok_b) == tok_b
    # other tenant untouched
    assert s2.unmask(tok_other_tenant) == EMAIL


def test_memory_vault_forget_value_updates_local_caches() -> None:
    from dbcloak.vault import encode_value

    masker = Masker(_policy(), leak_guard=True)
    session = masker.session(session_id="s1", tenant_id="t1")
    tok1 = session.mask({"v": EMAIL}, source="r").to_dicts()[0]["v"]
    value_type, encoded = encode_value(EMAIL)
    key = ("email", f"{value_type}:{encoded}")
    # Seed leak-guard cache and key-token cache.
    session.scan(EMAIL)
    assert key in session._key_tokens
    assert session._eligible is not None and EMAIL in session._eligible

    removed = session.forget("email", EMAIL)
    assert removed == 1
    assert key not in session._key_tokens
    assert EMAIL not in session._eligible

    # Masking the same value again creates a brand-new token, proving the cache was purged.
    tok2 = session.mask({"v": EMAIL}, source="r").to_dicts()[0]["v"]
    assert tok2 != tok1


def test_forget_on_vault_without_forget_value_raises_vault_error() -> None:
    class NoForgetVault(MemoryVault):
        forget_value = None  # type: ignore[assignment]

    masker = Masker(_policy(), vault=NoForgetVault())
    session = masker.session(session_id="s1", tenant_id="t1")
    with pytest.raises(VaultError):
        session.forget("email", EMAIL)


def test_redis_vault_forget_value_raises_not_implemented() -> None:
    class FakeClient:
        pass

    vault = RedisVault(FakeClient(), allow_plaintext=True)
    with pytest.raises(NotImplementedError):
        vault.forget_value(tenant_id="t1", namespace="email", raw_value=EMAIL)

    masker = Masker(_policy(), vault=vault)
    session = masker.session(session_id="s1", tenant_id="t1")
    with pytest.raises(NotImplementedError):
        session.forget("email", EMAIL)


def _sql_vault(kind: str, tmp_path, *, cipher):
    import sqlite3
    from functools import partial

    import sqlalchemy as sa

    path = tmp_path / f"{kind}.db"
    if kind == "dbapi":
        return DBAPIVault(partial(sqlite3.connect, path), cipher=cipher), None
    engine = sa.create_engine(f"sqlite:///{path}")
    return SQLAlchemyVault(engine, cipher=cipher), engine


@pytest.mark.parametrize("kind", ["sqlalchemy", "dbapi"])
def test_sql_vault_forget_value_across_sessions_not_other_tenants(tmp_path, kind) -> None:
    cipher = AESGCMCipher(AESGCMCipher.generate_key())
    vault, engine = _sql_vault(kind, tmp_path, cipher=cipher)
    try:
        masker = Masker(_policy(), vault=vault)
        s1a = masker.session(session_id="s1a", tenant_id="t1")
        s1b = masker.session(session_id="s1b", tenant_id="t1")
        s2 = masker.session(session_id="s2", tenant_id="t2")
        tok_a = s1a.mask({"v": EMAIL}, source="r").to_dicts()[0]["v"]
        tok_b = s1b.mask({"v": EMAIL}, source="r").to_dicts()[0]["v"]
        tok_other_tenant = s2.mask({"v": EMAIL}, source="r").to_dicts()[0]["v"]

        removed = s1a.forget("email", EMAIL)
        assert removed == 2
        assert vault.resolve_token(session_id="s1a", tenant_id="t1", token=tok_a) is None
        assert vault.resolve_token(session_id="s1b", tenant_id="t1", token=tok_b) is None
        assert (
            vault.resolve_token(session_id="s2", tenant_id="t2", token=tok_other_tenant) is not None
        )
    finally:
        if engine is not None:
            engine.dispose()


def test_sqlite_vault_forget_value(tmp_path) -> None:
    vault = SQLiteVault(tmp_path / "v.db", allow_plaintext=True)
    try:
        masker = Masker(_policy(), vault=vault)
        s1 = masker.session(session_id="s1", tenant_id="t1")
        s2 = masker.session(session_id="s2", tenant_id="t1")
        other = masker.session(session_id="s3", tenant_id="t2")
        tok1 = s1.mask({"v": EMAIL}, source="r").to_dicts()[0]["v"]
        tok2 = s2.mask({"v": EMAIL}, source="r").to_dicts()[0]["v"]
        tok_other = other.mask({"v": EMAIL}, source="r").to_dicts()[0]["v"]

        assert vault.forget_value(tenant_id="t1", namespace="email", raw_value=EMAIL) == 2
        assert vault.resolve_token(session_id="s1", tenant_id="t1", token=tok1) is None
        assert vault.resolve_token(session_id="s2", tenant_id="t1", token=tok2) is None
        assert vault.resolve_token(session_id="s3", tenant_id="t2", token=tok_other) is not None
    finally:
        vault.close()


# -- Masker(strict=True) defaults ---------------------------------------------------------------


def test_strict_defaults_leak_guard_unresolved_raise_block_urls() -> None:
    masker = Masker(_policy(), strict=True)
    assert masker.leak_guard is True
    session = masker.session(session_id="s1")
    with pytest.raises(TokenResolutionError):  # unresolved="raise" by default
        session.unmask("[[email-zzzz-9]]")


def test_strict_leak_guard_explicit_false_is_respected() -> None:
    masker = Masker(_policy(), strict=True, leak_guard=False)
    assert masker.leak_guard is False


def test_non_strict_preserves_v030_defaults() -> None:
    masker = Masker(_policy())
    assert masker.leak_guard is False
    session = masker.session(session_id="s1")
    # unresolved="keep" by default: unknown token text is returned unchanged, not raised.
    assert session.unmask("[[email-zzzz-9]]") == "[[email-zzzz-9]]"


def test_strict_unmask_call_can_override_defaults() -> None:
    masker = Masker(_policy(), strict=True)
    session = masker.session(session_id="s1")
    # Explicit unresolved="keep" overrides the strict default of "raise".
    assert session.unmask("[[email-zzzz-9]]", unresolved="keep") == "[[email-zzzz-9]]"


# -- tag_metadata hook ----------------------------------------------------------------------


def test_tag_metadata_flows_into_can_unmask() -> None:
    seen: list[tuple[str, str]] = []

    def tag(source: str, field_path: str) -> dict[str, str]:
        return {"purpose": "support"}

    masker = Masker(_policy(), tag_metadata=tag)
    session = masker.session(session_id="s1")
    token = session.mask({"v": EMAIL}, source="r").to_dicts()[0]["v"]

    def can_unmask(namespace: str, metadata: dict) -> bool:
        seen.append((namespace, metadata.get("purpose", "")))
        return metadata.get("purpose") == "support"

    assert session.unmask(token, can_unmask=can_unmask) == EMAIL
    assert seen == [("email", "support")]


# -- can_unmask fail-closed on exceptions ----------------------------------------------------


def test_can_unmask_exception_fails_closed_on_unmask() -> None:
    masker = Masker(_policy())
    session = masker.session(session_id="s1")
    token = session.mask({"v": EMAIL}, source="r").to_dicts()[0]["v"]

    def boom(namespace: str, metadata: dict) -> bool:
        raise RuntimeError("policy service unavailable")

    with pytest.raises(UnauthorizedUnmaskError) as exc_info:
        session.unmask(token, can_unmask=boom)
    assert EMAIL not in str(exc_info.value)


def test_can_unmask_exception_fails_closed_on_unmask_args() -> None:
    masker = Masker(_policy())
    session = masker.session(session_id="s1")
    token = session.mask({"v": EMAIL}, source="r").to_dicts()[0]["v"]

    def boom(namespace: str, metadata: dict) -> bool:
        raise RuntimeError("boom")

    with pytest.raises(UnauthorizedUnmaskError) as exc_info:
        session.unmask_args({"v": token}, allow={"v": "email"}, can_unmask=boom)
    assert EMAIL not in str(exc_info.value)


def test_can_unmask_exception_fails_closed_on_unmask_data() -> None:
    masker = Masker(_policy())
    session = masker.session(session_id="s1")
    token = session.mask({"v": EMAIL}, source="r").to_dicts()[0]["v"]

    def boom(namespace: str, metadata: dict) -> bool:
        raise RuntimeError("boom")

    with pytest.raises(UnauthorizedUnmaskError):
        session.unmask_data({"v": token}, can_unmask=boom)


# -- AuditEvent.request_id / latency_ms -------------------------------------------------------


def test_audit_event_request_id_and_latency_populated_without_raw_values() -> None:
    events: list[AuditEvent] = []
    masker = Masker(_policy(), on_event=events.append)
    session = masker.session(session_id="s1", request_id="req-123")
    token = session.mask({"v": EMAIL}, source="r").to_dicts()[0]["v"]
    session.unmask(token)

    assert len(events) == 2
    for event in events:
        assert event.request_id == "req-123"
        assert event.latency_ms is not None
        assert event.latency_ms >= 0
        assert EMAIL not in repr(event)
        assert EMAIL not in str(event)


def test_audit_event_defaults_are_backwards_compatible() -> None:
    event = AuditEvent(event_type="mask", session_id="s", tenant_id=None, actor_id=None, source="r")
    assert event.request_id is None
    assert event.latency_ms is None


# -- R06: Masker.session(actor_id=...) / MaskSession.actor_id ---------------------------------


def test_session_actor_id_defaults_to_none_and_is_backwards_compatible() -> None:
    masker = Masker(_policy())
    session = masker.session(session_id="s1", tenant_id="t1")
    assert session.actor_id is None


def test_session_actor_id_is_stored_from_caller() -> None:
    masker = Masker(_policy())
    session = masker.session(session_id="s1", tenant_id="t1", actor_id="alice")
    assert session.actor_id == "alice"


def test_cross_actor_same_tenant_retrieval_denied() -> None:
    from dbcloak.retrieval import RetrievalContext, RetrievalGuard, RetrievedItem

    masker = Masker(Policy({"docs": {"body": t.keep()}}))
    session = masker.session(session_id="s1", tenant_id="tenant-a", actor_id="alice")
    ctx = RetrievalContext(tenant_id="tenant-a", actor_id="bob")
    guard = RetrievalGuard()
    item = RetrievedItem(item_id="d1", content="hello", tenant_id="tenant-a")

    with pytest.raises(UnauthorizedUnmaskError):
        guard.protect_documents(session, ctx, [item])
