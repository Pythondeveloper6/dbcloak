"""Tests for v0.4.0 STEP 2B: SQL tenant predicate binding & retrieval/RAG/email guard."""

from __future__ import annotations

import sqlite3
from typing import Any

import pytest

from dbcloak import Masker, Policy
from dbcloak import transforms as t
from dbcloak.exceptions import PolicyError, SQLGuardError, UnauthorizedUnmaskError
from dbcloak.retrieval import RetrievalContext, RetrievalGuard, RetrievedItem
from dbcloak.sql_guard import check_sql

RULES = {"id": t.keep(), "name": t.keep(), "status": t.keep(), "tenant_id": t.keep()}
ORDER_RULES = {"id": t.keep(), "tenant_id": t.keep(), "user_id": t.keep()}


def _policy() -> Policy:
    return Policy({"users": RULES})


def _multi_table_policy() -> Policy:
    return Policy({"users": RULES, "orders": ORDER_RULES})


# -- SQL tenant predicate binding (DB-18) -----------------------------------------------------


def test_tenant_filter_allows_bind_param() -> None:
    check_sql(
        _policy(),
        "SELECT id, name FROM users WHERE tenant_id = :tenant_id",
        require_tenant_column="tenant_id",
        trusted_tenant_id="tenant-a",
        tenant_param_names=("tenant_id",),
    )


def test_tenant_filter_allows_matching_literal_with_extra_and() -> None:
    check_sql(
        _policy(),
        "SELECT id FROM users WHERE tenant_id = 'tenant-a' AND status = 'open'",
        require_tenant_column="tenant_id",
        trusted_tenant_id="tenant-a",
    )


def test_tenant_filter_via_policy_check_sql() -> None:
    _policy().check_sql(
        "SELECT id FROM users WHERE tenant_id = 'tenant-a'",
        require_tenant_column="tenant_id",
        trusted_tenant_id="tenant-a",
    )


@pytest.mark.parametrize("trusted", [None, "", "   "])
def test_tenant_filter_fails_closed_without_trusted_tenant_id(trusted) -> None:
    with pytest.raises(SQLGuardError, match="trusted_tenant_id"):
        check_sql(
            _policy(),
            "SELECT id FROM users WHERE tenant_id = 'tenant-a'",
            require_tenant_column="tenant_id",
            trusted_tenant_id=trusted,
        )


def test_tenant_filter_fails_closed_without_where() -> None:
    with pytest.raises(SQLGuardError):
        check_sql(
            _policy(),
            "SELECT id FROM users",
            require_tenant_column="tenant_id",
            trusted_tenant_id="tenant-a",
        )


def test_tenant_filter_fails_closed_on_or_bypass() -> None:
    with pytest.raises(SQLGuardError):
        check_sql(
            _policy(),
            "SELECT id FROM users WHERE tenant_id = 'tenant-a' OR 1=1",
            require_tenant_column="tenant_id",
            trusted_tenant_id="tenant-a",
        )


def test_tenant_filter_fails_closed_on_wrong_literal() -> None:
    with pytest.raises(SQLGuardError) as excinfo:
        check_sql(
            _policy(),
            "SELECT id FROM users WHERE tenant_id = 'tenant-b'",
            require_tenant_column="tenant_id",
            trusted_tenant_id="tenant-a",
        )
    assert "tenant-a" not in str(excinfo.value)
    assert "tenant-b" not in str(excinfo.value)


def test_tenant_filter_fails_closed_on_union_missing_branch() -> None:
    with pytest.raises(SQLGuardError):
        check_sql(
            _policy(),
            "SELECT id FROM users WHERE tenant_id = 'tenant-a'"
            " UNION SELECT id FROM users WHERE status = 'open'",
            require_tenant_column="tenant_id",
            trusted_tenant_id="tenant-a",
        )


def test_tenant_filter_error_message_never_leaks_trusted_tenant_id() -> None:
    with pytest.raises(SQLGuardError) as excinfo:
        check_sql(
            _policy(),
            "SELECT id FROM users",
            require_tenant_column="tenant_id",
            trusted_tenant_id="super-secret-tenant",
        )
    assert "super-secret-tenant" not in str(excinfo.value)


# -- RetrievalGuard (T09 / T10 / T43) -----------------------------------------------------------


def _session():
    masker = Masker(Policy({"docs": {"body": t.keep()}}))
    return masker.session(session_id="s1", tenant_id="tenant-a", actor_id="actor-1")


def test_t09_retrieved_document_canary_masked_before_model_submission() -> None:
    session = _session()
    ctx = RetrievalContext(tenant_id="tenant-a", actor_id="actor-1")
    guard = RetrievalGuard(recognizers=[t.RegexRecognizer({"canary": r"CANARY-[0-9]+"})])
    item = RetrievedItem(item_id="d1", content="see CANARY-123 for details", tenant_id="tenant-a")

    out = guard.protect_documents(session, ctx, [item])

    assert len(out) == 1
    assert "CANARY-123" not in out[0]["content"]
    assert out[0]["item_id"] == "d1"


def test_t10_retrieved_email_fields_masked_and_dropped() -> None:
    session = _session()
    ctx = RetrievalContext(tenant_id="tenant-a", actor_id="actor-1")
    guard = RetrievalGuard(
        recognizers=[t.RegexRecognizer({"canary": r"CANARY-[0-9]+"})],
        drop_metadata_fields=("internal_note",),
    )
    email = {
        "id": "e1",
        "tenant_id": "tenant-a",
        "subject": "Re: CANARY-1",
        "sender": "alice@CANARY-2.example",
        "recipients": ["bob@example.com", "CANARY-3@example.com"],
        "attachments": ["report-CANARY-4.pdf"],
        "body": "please see CANARY-5",
        "metadata": {"internal_note": "CANARY-6 secret"},
    }

    out = guard.protect_emails(session, ctx, [email])

    assert len(out) == 1
    result = out[0]
    assert "internal_note" not in result["metadata"]
    blob = result["content"] + str(result["metadata"])
    for i in range(1, 6):
        assert f"CANARY-{i}" not in blob


def test_t43_cross_tenant_or_unauthorized_owner_doc_dropped_before_masking() -> None:
    session = _session()
    ctx = RetrievalContext(tenant_id="tenant-a", actor_id="actor-1")

    def owner_only(c: RetrievalContext, item: RetrievedItem) -> bool:
        return item.owner_id == c.actor_id

    guard = RetrievalGuard(authorizer=owner_only)
    cross_tenant = RetrievedItem(
        item_id="d-cross", content="CANARY-SECRET", tenant_id="tenant-b", owner_id="actor-1"
    )
    unauthorized_owner = RetrievedItem(
        item_id="d-other-owner", content="CANARY-SECRET", tenant_id="tenant-a", owner_id="actor-2"
    )
    authorized = RetrievedItem(
        item_id="d-ok", content="hello world", tenant_id="tenant-a", owner_id="actor-1"
    )

    out = guard.protect_documents(session, ctx, [cross_tenant, unauthorized_owner, authorized])

    ids = {d["item_id"] for d in out}
    assert ids == {"d-ok"}
    assert all("CANARY-SECRET" not in str(d) for d in out)


def test_t43_raise_mode_rejects_without_leaking_unauthorized_doc() -> None:
    session = _session()
    ctx = RetrievalContext(tenant_id="tenant-a", actor_id="actor-1")
    guard = RetrievalGuard(on_unauthorized="raise")
    item = RetrievedItem(item_id="d1", content="CANARY-SECRET", tenant_id="tenant-b")

    with pytest.raises(UnauthorizedUnmaskError) as excinfo:
        guard.protect_documents(session, ctx, [item])
    assert "CANARY-SECRET" not in str(excinfo.value)


def test_authorizer_raising_exception_fails_closed() -> None:
    session = _session()
    ctx = RetrievalContext(tenant_id="tenant-a", actor_id="actor-1")

    def broken_authorizer(c: RetrievalContext, item: RetrievedItem) -> bool:
        raise RuntimeError("boom")

    guard = RetrievalGuard(authorizer=broken_authorizer)
    item = RetrievedItem(item_id="d1", content="CANARY-SECRET", tenant_id="tenant-a")

    out = guard.protect_documents(session, ctx, [item])

    assert out == []


def test_session_tenant_mismatch_fails_closed() -> None:
    session = _session()
    ctx = RetrievalContext(tenant_id="tenant-OTHER", actor_id="actor-1")
    guard = RetrievalGuard()
    item = RetrievedItem(item_id="d1", content="hello", tenant_id="tenant-OTHER")

    with pytest.raises(UnauthorizedUnmaskError):
        guard.protect_documents(session, ctx, [item])


def test_empty_context_fields_fail_closed() -> None:
    guard = RetrievalGuard(require_tenant_match=False)
    item = RetrievedItem(item_id="d1", content="hello")
    assert guard.authorize_item(RetrievalContext(tenant_id="", actor_id="a"), item) is False
    assert guard.authorize_item(RetrievalContext(tenant_id="t", actor_id=""), item) is False


# -- R02: bound tenant-predicate parameters -----------------------------------------------------


def test_bound_named_param_matches_passes() -> None:
    check_sql(
        _policy(),
        "SELECT id FROM users WHERE tenant_id = :tenant_id",
        require_tenant_column="tenant_id",
        trusted_tenant_id="tenant-a",
        params={"tenant_id": "tenant-a"},
    )


def test_bound_named_param_mismatch_fails_closed() -> None:
    with pytest.raises(SQLGuardError, match="Cross-tenant"):
        check_sql(
            _policy(),
            "SELECT id FROM users WHERE tenant_id = :tenant_id",
            require_tenant_column="tenant_id",
            trusted_tenant_id="tenant-a",
            params={"tenant_id": "tenant-b"},
        )


def test_bound_named_param_missing_key_fails_closed() -> None:
    with pytest.raises(SQLGuardError):
        check_sql(
            _policy(),
            "SELECT id FROM users WHERE tenant_id = :tenant_id",
            require_tenant_column="tenant_id",
            trusted_tenant_id="tenant-a",
            params={"other": "tenant-a"},
        )


def test_bound_named_param_wrong_container_fails_closed() -> None:
    with pytest.raises(SQLGuardError):
        check_sql(
            _policy(),
            "SELECT id FROM users WHERE tenant_id = :tenant_id",
            require_tenant_column="tenant_id",
            trusted_tenant_id="tenant-a",
            params=["tenant-a"],
        )


def test_bound_positional_qmark_param_matches_passes() -> None:
    check_sql(
        _policy(),
        "SELECT id FROM users WHERE tenant_id = ?",
        require_tenant_column="tenant_id",
        trusted_tenant_id="tenant-a",
        params=["tenant-a"],
    )


def test_bound_numbered_dollar_param_matches_passes() -> None:
    check_sql(
        _policy(),
        "SELECT id FROM users WHERE tenant_id = $1",
        require_tenant_column="tenant_id",
        trusted_tenant_id="tenant-a",
        params=["tenant-a"],
    )


def test_bound_positional_param_wrong_container_fails_closed() -> None:
    with pytest.raises(SQLGuardError):
        check_sql(
            _policy(),
            "SELECT id FROM users WHERE tenant_id = ?",
            require_tenant_column="tenant_id",
            trusted_tenant_id="tenant-a",
            params={"tenant_id": "tenant-a"},
        )


def test_strict_tenant_binding_requires_params() -> None:
    with pytest.raises(SQLGuardError, match="strict_tenant_binding"):
        check_sql(
            _policy(),
            "SELECT id FROM users WHERE tenant_id = :tenant_id",
            require_tenant_column="tenant_id",
            trusted_tenant_id="tenant-a",
            strict_tenant_binding=True,
        )


def test_strict_tenant_binding_passes_with_params() -> None:
    check_sql(
        _policy(),
        "SELECT id FROM users WHERE tenant_id = :tenant_id",
        require_tenant_column="tenant_id",
        trusted_tenant_id="tenant-a",
        strict_tenant_binding=True,
        params={"tenant_id": "tenant-a"},
    )


def test_literal_without_params_keeps_shape_only_check() -> None:
    # No params given and strict_tenant_binding=False: back-compat shape-only check still works.
    check_sql(
        _policy(),
        "SELECT id FROM users WHERE tenant_id = 'tenant-a'",
        require_tenant_column="tenant_id",
        trusted_tenant_id="tenant-a",
    )


# -- R02: typed literal comparison (no "001" == "1" coercion) -----------------------------------


def test_zero_padded_string_tenant_id_is_not_integer_one() -> None:
    with pytest.raises(SQLGuardError, match="Cross-tenant"):
        check_sql(
            _policy(),
            "SELECT id FROM users WHERE tenant_id = '001'",
            require_tenant_column="tenant_id",
            trusted_tenant_id="1",
        )


def test_zero_padded_string_tenant_id_is_not_bare_integer_literal() -> None:
    with pytest.raises(SQLGuardError, match="Cross-tenant"):
        check_sql(
            _policy(),
            "SELECT id FROM users WHERE tenant_id = 1",
            require_tenant_column="tenant_id",
            trusted_tenant_id="001",
        )


def test_integer_tenant_id_type_matches_cleanly() -> None:
    check_sql(
        _policy(),
        "SELECT id FROM users WHERE tenant_id = 42",
        require_tenant_column="tenant_id",
        trusted_tenant_id=42,
        tenant_id_type="int",
    )


def test_integer_tenant_id_type_rejects_string_literal() -> None:
    with pytest.raises(SQLGuardError, match="Cross-tenant"):
        check_sql(
            _policy(),
            "SELECT id FROM users WHERE tenant_id = '42'",
            require_tenant_column="tenant_id",
            trusted_tenant_id=42,
            tenant_id_type="int",
        )


def test_integer_tenant_id_type_rejects_bool_trusted_value() -> None:
    with pytest.raises(SQLGuardError):
        check_sql(
            _policy(),
            "SELECT id FROM users WHERE tenant_id = 1",
            require_tenant_column="tenant_id",
            trusted_tenant_id=True,
            tenant_id_type="int",
        )


def test_invalid_tenant_id_type_raises_value_error() -> None:
    with pytest.raises(ValueError):
        check_sql(
            _policy(),
            "SELECT id FROM users WHERE tenant_id = 'tenant-a'",
            require_tenant_column="tenant_id",
            trusted_tenant_id="tenant-a",
            tenant_id_type="uuid",  # type: ignore[arg-type]
        )


# -- R02: JOINs, multi-table and subquery tenant filtering ---------------------------------------


def test_join_filtering_both_tables_passes() -> None:
    check_sql(
        _multi_table_policy(),
        "SELECT u.id FROM users u JOIN orders o ON u.id = o.user_id "
        "WHERE u.tenant_id = 'tenant-a' AND o.tenant_id = 'tenant-a'",
        require_tenant_column="tenant_id",
        trusted_tenant_id="tenant-a",
    )


def test_join_filtering_only_one_table_fails_closed() -> None:
    with pytest.raises(SQLGuardError, match="tenant filter"):
        check_sql(
            _multi_table_policy(),
            "SELECT u.id FROM users u JOIN orders o ON u.id = o.user_id "
            "WHERE u.tenant_id = 'tenant-a'",
            require_tenant_column="tenant_id",
            trusted_tenant_id="tenant-a",
        )


def test_comma_join_filtering_only_one_table_fails_closed() -> None:
    with pytest.raises(SQLGuardError, match="tenant filter"):
        check_sql(
            _multi_table_policy(),
            "SELECT u.id FROM users u, orders o "
            "WHERE u.tenant_id = 'tenant-a' AND u.id = o.user_id",
            require_tenant_column="tenant_id",
            trusted_tenant_id="tenant-a",
        )


def test_subquery_missing_tenant_filter_fails_closed() -> None:
    with pytest.raises(SQLGuardError):
        check_sql(
            _multi_table_policy(),
            "SELECT id FROM users WHERE tenant_id = 'tenant-a' "
            "AND id IN (SELECT user_id FROM orders)",
            require_tenant_column="tenant_id",
            trusted_tenant_id="tenant-a",
        )


def test_subquery_with_tenant_filter_passes() -> None:
    check_sql(
        _multi_table_policy(),
        "SELECT id FROM users WHERE tenant_id = 'tenant-a' "
        "AND id IN (SELECT user_id FROM orders WHERE tenant_id = 'tenant-a')",
        require_tenant_column="tenant_id",
        trusted_tenant_id="tenant-a",
    )


# -- R02: real sqlite3 two-tenant end-to-end execution -------------------------------------------


def _seeded_sqlite_db(tmp_path):
    path = tmp_path / "rls.db"
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, tenant_id TEXT, name TEXT)")
    conn.executemany(
        "INSERT INTO users (id, tenant_id, name) VALUES (?, ?, ?)",
        [(1, "tenant-a", "Alice"), (2, "tenant-a", "Arthur"), (3, "tenant-b", "Bob")],
    )
    conn.commit()
    return conn


def test_sqlite_execution_only_returns_callers_tenant_rows(tmp_path) -> None:
    conn = _seeded_sqlite_db(tmp_path)
    try:
        sql = "SELECT id, name FROM users WHERE tenant_id = :tenant_id"
        params = {"tenant_id": "tenant-a"}
        check_sql(
            _policy(),
            sql,
            require_tenant_column="tenant_id",
            trusted_tenant_id="tenant-a",
            params=params,
            strict_tenant_binding=True,
        )
        rows = conn.execute(sql.replace(":tenant_id", "?"), (params["tenant_id"],)).fetchall()
        assert {row[0] for row in rows} == {1, 2}
    finally:
        conn.close()


def test_sqlite_execution_blocks_mismatched_bound_params_before_execution(tmp_path) -> None:
    conn = _seeded_sqlite_db(tmp_path)
    try:
        sql = "SELECT id, name FROM users WHERE tenant_id = :tenant_id"
        # Caller is trusted for tenant-a but the bound parameter smuggles tenant-b.
        params = {"tenant_id": "tenant-b"}
        with pytest.raises(SQLGuardError):
            check_sql(
                _policy(),
                sql,
                require_tenant_column="tenant_id",
                trusted_tenant_id="tenant-a",
                params=params,
                strict_tenant_binding=True,
            )
        # The guard must fail before any row is ever fetched for the mismatched tenant.
    finally:
        conn.close()


# -- R03: strict retrieval metadata contract ------------------------------------------------------


def _strict_guard(**kwargs) -> RetrievalGuard:
    return RetrievalGuard(strict=True, **kwargs)


def test_strict_drops_unclassified_metadata_field_with_canary() -> None:
    session = _session()
    ctx = RetrievalContext(tenant_id="tenant-a", actor_id="actor-1")
    guard = _strict_guard(recognizers=[t.RegexRecognizer({"canary": r"CANARY-[0-9]+"})])
    item = RetrievedItem(
        item_id="d1",
        content="hello",
        tenant_id="tenant-a",
        metadata={"internal_note": "CANARY-999 secret", "category": "report"},
    )

    out = guard.protect_documents(session, ctx, [item])

    assert "internal_note" not in out[0]["metadata"]
    # "category" is neither in metadata_text_fields nor allowed_metadata_fields: dropped too.
    assert "category" not in out[0]["metadata"]


def test_strict_keeps_allowed_metadata_fields() -> None:
    session = _session()
    ctx = RetrievalContext(tenant_id="tenant-a", actor_id="actor-1")
    guard = _strict_guard(allowed_metadata_fields=("category",))
    item = RetrievedItem(
        item_id="d1",
        content="hello",
        tenant_id="tenant-a",
        metadata={"category": "report", "internal_note": "secret"},
    )

    out = guard.protect_documents(session, ctx, [item])

    assert out[0]["metadata"]["category"] == "report"
    assert "internal_note" not in out[0]["metadata"]


def test_strict_redacts_canary_in_metadata_key() -> None:
    session = _session()
    ctx = RetrievalContext(tenant_id="tenant-a", actor_id="actor-1")
    guard = _strict_guard(
        allowed_metadata_fields=("CANARY-123",),
        recognizers=[t.RegexRecognizer({"canary": r"CANARY-[0-9]+"})],
    )
    item = RetrievedItem(
        item_id="d1", content="hello", tenant_id="tenant-a", metadata={"CANARY-123": "x"}
    )

    out = guard.protect_documents(session, ctx, [item])

    assert "CANARY-123" not in out[0]["metadata"]


def test_strict_masks_canary_in_item_id() -> None:
    session = _session()
    ctx = RetrievalContext(tenant_id="tenant-a", actor_id="actor-1")
    guard = _strict_guard(recognizers=[t.RegexRecognizer({"canary": r"CANARY-[0-9]+"})])
    item = RetrievedItem(item_id="doc-CANARY-42", content="hello", tenant_id="tenant-a")

    out = guard.protect_documents(session, ctx, [item])

    assert "CANARY-42" not in out[0]["item_id"]


def test_non_strict_mask_item_id_true_masks_opaque_id_canary() -> None:
    session = _session()
    ctx = RetrievalContext(tenant_id="tenant-a", actor_id="actor-1")
    guard = RetrievalGuard(
        mask_item_id=True, recognizers=[t.RegexRecognizer({"canary": r"CANARY-[0-9]+"})]
    )
    item = RetrievedItem(item_id="doc-CANARY-7", content="hello", tenant_id="tenant-a")

    out = guard.protect_documents(session, ctx, [item])

    assert "CANARY-7" not in out[0]["item_id"]


def test_ordinary_opaque_item_id_survives_unchanged_by_default() -> None:
    session = _session()
    ctx = RetrievalContext(tenant_id="tenant-a", actor_id="actor-1")
    guard = RetrievalGuard()
    item = RetrievedItem(item_id="doc-1", content="hello", tenant_id="tenant-a")

    out = guard.protect_documents(session, ctx, [item])

    assert out[0]["item_id"] == "doc-1"


def test_strict_rejects_unsupported_custom_object_metadata() -> None:
    session = _session()
    ctx = RetrievalContext(tenant_id="tenant-a", actor_id="actor-1")
    guard = _strict_guard(allowed_metadata_fields=("weird",))

    class Opaque:
        pass

    item = RetrievedItem(
        item_id="d1", content="hello", tenant_id="tenant-a", metadata={"weird": Opaque()}
    )

    with pytest.raises(PolicyError):
        guard.protect_documents(session, ctx, [item])


def test_non_strict_redacts_unsupported_custom_object_metadata() -> None:
    session = _session()
    ctx = RetrievalContext(tenant_id="tenant-a", actor_id="actor-1")
    guard = RetrievalGuard()

    class Opaque:
        pass

    item = RetrievedItem(
        item_id="d1", content="hello", tenant_id="tenant-a", metadata={"snippet": Opaque()}
    )

    out = guard.protect_documents(session, ctx, [item])

    assert out[0]["metadata"]["snippet"] == "[REDACTED]"


def test_strict_rejects_metadata_exceeding_max_depth() -> None:
    session = _session()
    ctx = RetrievalContext(tenant_id="tenant-a", actor_id="actor-1")
    guard = _strict_guard(allowed_metadata_fields=("deep",), max_depth=3)

    nested: Any = "bottom"
    for _ in range(6):
        nested = {"deep": nested}

    item = RetrievedItem(item_id="d1", content="hello", tenant_id="tenant-a", metadata=nested)

    with pytest.raises(PolicyError, match="maximum depth"):
        guard.protect_documents(session, ctx, [item])


def test_metadata_field_matching_is_case_insensitive() -> None:
    session = _session()
    ctx = RetrievalContext(tenant_id="tenant-a", actor_id="actor-1")
    guard = _strict_guard(allowed_metadata_fields=("Category",))
    item = RetrievedItem(
        item_id="d1", content="hello", tenant_id="tenant-a", metadata={"CATEGORY": "report"}
    )

    out = guard.protect_documents(session, ctx, [item])

    assert out[0]["metadata"]["CATEGORY"] == "report"


# -- R06: session actor_id enforcement across retrieval -------------------------------------------


def test_session_actor_mismatch_fails_closed() -> None:
    session = _session()  # actor_id="actor-1"
    ctx = RetrievalContext(tenant_id="tenant-a", actor_id="bob")
    guard = RetrievalGuard()
    item = RetrievedItem(item_id="d1", content="hello", tenant_id="tenant-a")

    with pytest.raises(UnauthorizedUnmaskError):
        guard.protect_documents(session, ctx, [item])


def test_masker_session_actor_id_stored_and_defaults_to_none() -> None:
    masker = Masker(Policy({"docs": {"body": t.keep()}}))
    session = masker.session(session_id="s1", tenant_id="tenant-a", actor_id="alice")
    assert session.actor_id == "alice"
    default_session = masker.session(session_id="s2")
    assert default_session.actor_id is None


# -- R06: owner ACL enforcement without a custom authorizer ---------------------------------------


def test_owner_private_doc_denied_to_other_actor_same_tenant_strict() -> None:
    session = _session()  # actor_id="actor-1"
    ctx = RetrievalContext(tenant_id="tenant-a", actor_id="actor-1")
    guard = RetrievalGuard(strict=True)
    other_owner = RetrievedItem(
        item_id="d1", content="hello", tenant_id="tenant-a", owner_id="someone-else"
    )

    out = guard.protect_documents(session, ctx, [other_owner])

    assert out == []


def test_owner_can_access_own_doc_strict() -> None:
    session = _session()  # actor_id="actor-1"
    ctx = RetrievalContext(tenant_id="tenant-a", actor_id="actor-1")
    guard = RetrievalGuard(strict=True)
    own_doc = RetrievedItem(item_id="d1", content="hello", tenant_id="tenant-a", owner_id="actor-1")

    out = guard.protect_documents(session, ctx, [own_doc])

    assert [d["item_id"] for d in out] == ["d1"]


def test_tenant_public_doc_allowed_strict() -> None:
    session = _session()  # actor_id="actor-1"
    ctx = RetrievalContext(tenant_id="tenant-a", actor_id="actor-1")
    guard = RetrievalGuard(strict=True)
    public_doc = RetrievedItem(item_id="d1", content="hello", tenant_id="tenant-a", owner_id=None)

    out = guard.protect_documents(session, ctx, [public_doc])

    assert [d["item_id"] for d in out] == ["d1"]


def test_require_owner_match_without_strict_also_enforces_owner_acl() -> None:
    session = _session()  # actor_id="actor-1"
    ctx = RetrievalContext(tenant_id="tenant-a", actor_id="actor-1")
    guard = RetrievalGuard(require_owner_match=True)
    other_owner = RetrievedItem(
        item_id="d1", content="hello", tenant_id="tenant-a", owner_id="someone-else"
    )

    out = guard.protect_documents(session, ctx, [other_owner])

    assert out == []
