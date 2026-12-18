"""Tests for v0.4.0 STEP 2B: SQL tenant predicate binding & retrieval/RAG/email guard."""

from __future__ import annotations

import pytest

from dbcloak import Masker, Policy
from dbcloak import transforms as t
from dbcloak.exceptions import SQLGuardError, UnauthorizedUnmaskError
from dbcloak.retrieval import RetrievalContext, RetrievalGuard, RetrievedItem
from dbcloak.sql_guard import check_sql

RULES = {"id": t.keep(), "name": t.keep(), "status": t.keep(), "tenant_id": t.keep()}


def _policy() -> Policy:
    return Policy({"users": RULES})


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
