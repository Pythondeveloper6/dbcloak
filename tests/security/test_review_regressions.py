"""Captured-sink regressions for the release review boundaries."""

import json
import logging
import sqlite3

import pytest

from dbcloak import Masker, Policy, RedactingFilter
from dbcloak import transforms as t
from dbcloak.exceptions import PolicyError, SQLGuardError, UnauthorizedUnmaskError
from dbcloak.logging_guard import HashChainedAuditSink
from dbcloak.retrieval import RetrievalContext, RetrievalGuard, RetrievedItem
from dbcloak.tools import ToolArgPolicy, ToolContext, cloak_tool, guard_tool_args, guard_tool_result
from dbcloak.types import AuditEvent

from .conftest import ALPHA, SECRET, masked_user


def _context(**changes):
    values = {"tenant_id": "tenant-a", "actor_id": "actor-a", "destination": "internal"}
    values.update(changes)
    return ToolContext(**values)


def _dispatch(scope, tool, args, policy, context=None):
    tool(**guard_tool_args(scope, args, policy=policy, context=context or _context()))


def test_raw_tool_values_and_key_paths_never_dispatch(masker, fake_tool):
    scope, row = masked_user(masker)
    numeric_masker = Masker(Policy({"users": {"salary": t.token("number")}}), strict=True)
    numeric_scope = numeric_masker.session(
        session_id="numbers", tenant_id="tenant-a", actor_id="actor-a"
    )
    numeric_scope.mask({"salary": 2500}, source="users")
    policy = ToolArgPolicy(paths={"email": {"email"}, "salary": {"number"}, "note": {"email"}})
    for args in ({"email": ALPHA}, {"note": f"{row['email']} {ALPHA}"}):
        with pytest.raises(UnauthorizedUnmaskError):
            _dispatch(scope, fake_tool, args, policy)
    for args in ({"salary": 2500}, {"salary": "2500"}, {"2500": "safe"}):
        with pytest.raises(UnauthorizedUnmaskError):
            _dispatch(numeric_scope, fake_tool, args, policy)
    for key in ("a.b", "items[]"):
        with pytest.raises(PolicyError) as exc:
            _dispatch(scope, fake_tool, {key: "safe"}, policy)
        assert key not in str(exc.value)
    with pytest.raises(UnauthorizedUnmaskError) as exc:
        _dispatch(scope, fake_tool, {ALPHA: "safe"}, policy)
    assert ALPHA not in str(exc.value)
    assert fake_tool.recorded_calls == []
    _dispatch(scope, fake_tool, {"email": row["email"]}, policy)
    assert fake_tool.recorded_calls == [{"email": ALPHA}]


def test_sql_runtime_binding_and_nested_scope_isolation(fake_llm):
    conn = sqlite3.connect(":memory:")
    conn.executescript(
        "CREATE TABLE users(id INT, tenant_id TEXT, email TEXT);"
        "CREATE TABLE orders(user_id INT, tenant_id TEXT);"
        "INSERT INTO users VALUES (1,'tenant-a','safe'),(1,'tenant-b','CANARY_B');"
        "INSERT INTO orders VALUES (1,'tenant-a'),(1,'tenant-b');"
    )
    policy = Policy(
        {
            "users": {"id": t.keep(), "tenant_id": t.keep(), "email": t.keep()},
            "orders": {"user_id": t.keep(), "tenant_id": t.keep()},
        }
    )

    def check(sql, tenant="tenant-a", params=None):
        policy.check_sql(
            sql,
            require_tenant_column="tenant_id",
            trusted_tenant_id=tenant,
            tenant_id_type="str",
            params=params,
            strict_tenant_binding=True,
        )

    for sql, params in (
        ("SELECT u.email FROM users u WHERE u.tenant_id = 1", None),
        ("SELECT u.email FROM users u WHERE u.tenant_id = :tid", {"tid": "1"}),
        ("SELECT u.email FROM users u WHERE u.tenant_id = :tid", {"tid": 1}),
    ):
        with pytest.raises(SQLGuardError):
            check(sql, "001", params)
    with pytest.raises(SQLGuardError):
        check("SELECT u.email FROM users u WHERE u.tenant_id = :tid", params={"tid": "tenant-b"})
    join = "SELECT u.email FROM users u JOIN orders o ON o.user_id = u.id WHERE u.tenant_id = :tid"
    with pytest.raises(SQLGuardError):
        check(join, params={"tid": "tenant-a"})
    good = join + " AND o.tenant_id = :tid"
    check(good, params={"tid": "tenant-a"})
    rows = conn.execute(good, {"tid": "tenant-a"}).fetchall()
    fake_llm(rows)
    assert rows == [("safe",)] and "CANARY_B" not in repr(fake_llm.recorded_payloads)
    nested = (
        "SELECT u.email FROM users u WHERE u.tenant_id = :tid "
        "AND u.id IN (SELECT o.user_id FROM orders o"
    )
    with pytest.raises(SQLGuardError):
        check(nested + ")", params={"tid": "tenant-a"})
    check(nested + " WHERE o.tenant_id = :tid)", params={"tid": "tenant-a"})
    with pytest.raises(SQLGuardError):
        check("SELECT u.email FROM users u WHERE u.tenant_id = :tid")


def test_strict_retrieval_metadata_and_owner_boundary(masker, fake_llm):
    scope, _ = masked_user(masker)
    guard = RetrievalGuard(
        strict=True,
        allowed_metadata_fields=("category",),
        scrub_patterns=(ALPHA, SECRET),
        max_depth=2,
    )
    ctx = RetrievalContext("tenant-a", "actor-a")
    items = [
        RetrievedItem(
            ALPHA,
            "safe",
            "tenant-a",
            None,
            {"category": "public", "notes": SECRET, "raw_author_email": ALPHA, ALPHA: SECRET},
        ),
        RetrievedItem("own", "safe", "tenant-a", "actor-a"),
        RetrievedItem("private", SECRET, "tenant-a", "actor-b"),
    ]
    result = guard.protect_documents(scope, ctx, items)
    fake_llm(result)
    assert len(result) == 2 and result[0]["metadata"] == {"category": "public"}
    assert ALPHA not in repr(fake_llm.recorded_payloads) and SECRET not in repr(
        fake_llm.recorded_payloads
    )
    for bad in (b"bytes", object(), {"category": {"category": {"category": "deep"}}}):
        with pytest.raises(PolicyError):
            guard.protect_documents(
                scope, ctx, [RetrievedItem("id", "safe", "tenant-a", None, {"category": bad})]
            )


def test_logging_extras_stack_opaque_and_forget(masker, log_capture):
    scope, _ = masked_user(masker)
    filt = RedactingFilter(sessions=[scope], values=[SECRET])
    log_capture.handler.filters.clear()
    log_capture.handler.addFilter(filt)

    class Opaque:
        def __repr__(self):
            return ALPHA

    log_capture.logger.info(
        "safe",
        extra={
            "authorization": "Bearer " + ALPHA,
            "ssn": SECRET,
            "blob": ALPHA.encode(),
            "items": {ALPHA},
            "opaque": Opaque(),
        },
        stack_info=True,
    )
    assert ALPHA not in log_capture.output and SECRET not in log_capture.output
    record_with_stack = logging.makeLogRecord({"msg": "safe", "stack_info": ALPHA})
    filt.filter(record_with_stack)
    assert ALPHA not in record_with_stack.stack_info
    assert scope.forget("email", ALPHA) >= 1
    record = logging.makeLogRecord({"msg": ALPHA})
    filt.filter(record)
    assert ALPHA in record.msg
    filt.remove_session(scope)
    assert scope not in filt._sessions


def test_audit_resume_and_corrupt_existing_file(tmp_path):
    path = tmp_path / "audit.jsonl"
    event = AuditEvent("mask", "s1", "tenant-a", "actor-a")
    HashChainedAuditSink(path)(event)
    HashChainedAuditSink(path, on_existing="resume")(event)
    lines = path.read_text().splitlines()
    assert [json.loads(line)["seq"] for line in lines] == [1, 2]
    assert HashChainedAuditSink.verify_chain(lines)
    with pytest.raises(ValueError):
        HashChainedAuditSink(path, on_existing="error")
    path.write_text(path.read_text().replace('"tenant-a"', '"tenant-b"', 1))
    with pytest.raises(ValueError):
        HashChainedAuditSink(path, on_existing="resume")
    path.write_text(lines[0][:-1])
    with pytest.raises(ValueError):
        HashChainedAuditSink(path, on_existing="resume")


def test_actor_session_callback_and_metadata_fail_closed(masker, fake_tool):
    scope, row = masked_user(masker)
    token = row["email"]
    policy = ToolArgPolicy(paths={"email": {"email"}}, require_session_id=True)
    for ctx in (
        _context(actor_id="actor-b", session_id=scope.session_id),
        _context(actor_id=None, session_id=scope.session_id),
        _context(),
    ):
        with pytest.raises(UnauthorizedUnmaskError):
            _dispatch(scope, fake_tool, {"email": token}, policy, ctx)
    failing = ToolArgPolicy(paths={"email": {"email"}}, can_send=lambda *_: 1 / 0)
    with pytest.raises(UnauthorizedUnmaskError):
        _dispatch(scope, fake_tool, {"email": token}, failing)
    metadata = ToolArgPolicy(
        paths={"email": {"email"}},
        can_send=lambda ctx, namespace, path, meta: meta.get("source") == "allowed",
    )
    with pytest.raises(UnauthorizedUnmaskError):
        _dispatch(scope, fake_tool, {"email": token}, metadata)
    assert fake_tool.recorded_calls == []
    permitted = ToolArgPolicy(
        paths={"email": {"email"}},
        can_send=lambda ctx, namespace, path, meta: (
            meta.get("source") == "users" and meta.get("field") == "email"
        ),
    )
    _dispatch(scope, fake_tool, {"email": token}, permitted)
    assert fake_tool.recorded_calls == [{"email": ALPHA}]


def test_tool_result_scrubbing_and_error_lifecycle(masker, fake_llm, log_capture):
    scope, row = masked_user(masker)
    for fmt in ("dicts", "json", "markdown"):
        result = guard_tool_result(
            scope,
            [{"email": ALPHA, "label": SECRET}],
            source="users",
            scrub_patterns=(SECRET,),
            format=fmt,
        )
        fake_llm(result)
        assert SECRET not in repr(result) and ALPHA not in repr(result)
    result = guard_tool_result(scope, {ALPHA: b"safe", "opaque": object()}, scrub_patterns=(ALPHA,))
    assert ALPHA not in repr(result) and result["opaque"] == "[REDACTED]"
    with pytest.raises(PolicyError):
        guard_tool_result(scope, {"bad": object()}, strict=True)
    for fn, call in (
        (lambda email: ALPHA, lambda wrapped: wrapped()),
        (
            lambda email: (_ for _ in ()).throw(RuntimeError(ALPHA)),
            lambda wrapped: wrapped(row["email"]),
        ),
        (lambda email: {"unknown": ALPHA}, lambda wrapped: wrapped(row["email"])),
    ):
        wrapped = cloak_tool(scope, source="users", allow={"email": "email"}, sanitize_errors=True)(
            fn
        )
        with pytest.raises(Exception) as exc:
            call(wrapped)
        assert ALPHA not in str(exc.value) + repr(exc.value) + log_capture.output


def test_sql_comment_placeholder_shift_and_mixed_styles_fail_closed(fake_llm):
    """Final patch Item 1 (P0): comment-aware placeholder scan + strict mixed-style rejection."""
    conn = sqlite3.connect(":memory:")
    conn.executescript(
        "CREATE TABLE users(id INT, tenant_id TEXT, email TEXT);"
        "INSERT INTO users VALUES (1,'tenant-a','alpha@safe.invalid'),"
        "(1,'tenant-b','CANARY_TENANT_B_LEAK');"
    )
    policy = Policy({"users": {"id": t.keep(), "tenant_id": t.keep(), "email": t.keep()}})
    attack_sql = "SELECT email FROM users WHERE /* ? */ tenant_id = ? AND id = ?"
    with pytest.raises(SQLGuardError):
        policy.check_sql(
            attack_sql,
            require_tenant_column="tenant_id",
            trusted_tenant_id="tenant-a",
            params=("tenant-b", "tenant-a"),
            strict_tenant_binding=True,
        )
    with pytest.raises(SQLGuardError):
        policy.check_sql(
            "SELECT email FROM users WHERE tenant_id = ? AND id = :id",
            require_tenant_column="tenant_id",
            trusted_tenant_id="tenant-a",
            params=("tenant-a", 1),
            strict_tenant_binding=True,
        )
    assert fake_llm.recorded_payloads == []

    safe_params = ("tenant-a", 1)
    policy.check_sql(
        attack_sql,
        require_tenant_column="tenant_id",
        trusted_tenant_id="tenant-a",
        params=safe_params,
        strict_tenant_binding=True,
    )
    rows = conn.execute(attack_sql, safe_params).fetchall()
    fake_llm(rows)
    assert rows == [("alpha@safe.invalid",)]
    assert "CANARY_TENANT_B_LEAK" not in repr(fake_llm.recorded_payloads)


def test_short_numeric_tool_args_and_structured_logging_sink(fake_tool):
    """Final patch Items 2 (P0) & 3 (P1): short sensitive numbers blocked in tools and logs."""
    num_masker = Masker(Policy({"pins": {"code": t.token("pin")}}), strict=True)
    scope = num_masker.session(session_id="pins-1", tenant_id="tenant-a", actor_id="actor-a")
    row = scope.mask({"code": 123}, source="pins").to_dicts()[0]
    policy = ToolArgPolicy(paths={"code": {"pin"}, "note": set(), "flag": set()})
    ctx = _context(session_id="pins-1")

    for bad in ({"code": 123}, {"code": "123"}, {"note": 123}, {"note": "123"}, {"123": "ok"}):
        with pytest.raises(UnauthorizedUnmaskError) as exc:
            _dispatch(scope, fake_tool, bad, policy, ctx)
        assert "123" not in str(exc.value)
    assert fake_tool.recorded_calls == []

    # Public values, booleans, short substrings under default threshold, and authorized tokens work.
    _dispatch(
        scope, fake_tool, {"code": row["code"], "note": "order-12345", "flag": True}, policy, ctx
    )
    assert fake_tool.recorded_calls == [{"code": 123, "note": "order-12345", "flag": True}]

    # Structured logging redacts exact known sensitive numeric values while keeping public metrics.
    logger = logging.getLogger("dbcloak.security.final_patch.numeric_sink")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    records: list[dict[str, object]] = []

    class _Capture(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            records.append(dict(record.__dict__))

    handler = _Capture()
    handler.addFilter(RedactingFilter(sessions=[scope]))
    logger.addHandler(handler)
    try:
        logger.info(
            "metric event", extra={"payload": {"secret_pin": 123, "metric": 999, "ok": True}}
        )
    finally:
        logger.removeHandler(handler)
    assert records[0]["payload"] == {"secret_pin": "[REDACTED]", "metric": 999, "ok": True}


def test_tool_result_max_rows_and_strict_mode_enforcement(masker, fake_llm):
    """Final patch Items 4 & 5 (P1): max_rows preserved and strict/batch enforced."""
    scope, _ = masked_user(masker)
    rows = [
        {"id": 1, "email": ALPHA, "secret": SECRET, "label": f"row-{i} {SECRET}"} for i in range(4)
    ]

    @cloak_tool(
        scope, source="users", max_rows=2, scrub_patterns=(SECRET,), output="dicts", strict=True
    )
    def fetch_rows(limit: int):
        return rows[:limit]

    with pytest.raises(Exception) as exc:
        fetch_rows(4)
    assert SECRET not in str(exc.value) and ALPHA not in str(exc.value)
    assert fake_llm.recorded_payloads == []

    rendered = fetch_rows(2)
    fake_llm(rendered)
    assert len(rendered) == 2
    assert SECRET not in repr(fake_llm.recorded_payloads)
    assert ALPHA not in repr(fake_llm.recorded_payloads)

    with pytest.raises(PolicyError):
        guard_tool_result(scope, rows[:2], source="users", scrub_patterns=(SECRET,), format="batch")


def test_sql_tenant_cast_rejected_before_sqlite_execution(fake_llm):
    """SQL guard follow-up (P0-A): CAST on tenant predicate fails closed before SQLite runs."""
    conn = sqlite3.connect(":memory:")
    conn.executescript(
        "CREATE TABLE users (tenant_id TEXT, email TEXT);"
        "INSERT INTO users VALUES ('001', 'SAFE_A'), ('1', 'CANARY_TENANT_1_LEAK');"
    )
    policy = Policy({"users": {"tenant_id": t.keep(), "email": t.keep()}})

    for cast_sql, cast_params in (
        ("SELECT email FROM users WHERE tenant_id = CAST(? AS INTEGER)", ("001",)),
        ("SELECT email FROM users WHERE tenant_id = CAST('001' AS INTEGER)", None),
    ):
        with pytest.raises(SQLGuardError):
            policy.check_sql(
                cast_sql,
                dialect="sqlite",
                require_tenant_column="tenant_id",
                trusted_tenant_id="001",
                tenant_id_type="str",
                params=cast_params,
                strict_tenant_binding=True,
            )
    assert fake_llm.recorded_payloads == []

    direct_sql = "SELECT email FROM users WHERE tenant_id = ?"
    policy.check_sql(
        direct_sql,
        dialect="sqlite",
        require_tenant_column="tenant_id",
        trusted_tenant_id="001",
        tenant_id_type="str",
        params=("001",),
        strict_tenant_binding=True,
    )
    rows = conn.execute(direct_sql, ("001",)).fetchall()
    fake_llm(rows)
    assert rows == [("SAFE_A",)]
    assert "CANARY_TENANT_1_LEAK" not in repr(fake_llm.recorded_payloads)


def test_sql_bracket_alias_and_dialect_styles_fail_closed(fake_llm):
    """SQL guard follow-up (P0-B): bracket aliases keep bind indices; MySQL @var fails closed."""
    conn = sqlite3.connect(":memory:")
    conn.executescript(
        "CREATE TABLE users (id INT, tenant_id TEXT, email TEXT);"
        "INSERT INTO users VALUES (1, 'tenant-a', 'SAFE_A'), (1, 'tenant-b', 'CANARY_BRACKET_B');"
    )
    policy = Policy({"users": {"id": t.keep(), "tenant_id": t.keep(), "email": t.keep()}})
    bracket_sql = "SELECT email AS [?] FROM users WHERE tenant_id = ? AND id = ?"

    with pytest.raises(SQLGuardError):
        policy.check_sql(
            bracket_sql,
            dialect="sqlite",
            require_tenant_column="tenant_id",
            trusted_tenant_id="tenant-a",
            params=("tenant-b", "tenant-a"),
            strict_tenant_binding=True,
        )
    with pytest.raises(SQLGuardError):
        policy.check_sql(
            "SELECT email FROM users WHERE tenant_id = @tid",
            dialect="mysql",
            require_tenant_column="tenant_id",
            trusted_tenant_id="tenant-a",
            params={"tid": "tenant-a"},
            strict_tenant_binding=True,
        )
    assert fake_llm.recorded_payloads == []

    policy.check_sql(
        bracket_sql,
        dialect="sqlite",
        require_tenant_column="tenant_id",
        trusted_tenant_id="tenant-a",
        params=("tenant-a", 1),
        strict_tenant_binding=True,
    )
    rows = conn.execute(bracket_sql, ("tenant-a", 1)).fetchall()
    fake_llm(rows)
    assert rows == [("SAFE_A",)]
    assert "CANARY_BRACKET_B" not in repr(fake_llm.recorded_payloads)
