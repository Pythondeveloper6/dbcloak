"""Behavioral tests for logging, telemetry, and chained audit guards."""

import copy
import json
import logging
import re

import pytest

from dbcloak import Masker, Policy, transforms
from dbcloak.logging_guard import (
    HashChainedAuditSink,
    RedactingFilter,
    safe_repr,
    sanitize_exception,
    sanitize_telemetry,
)
from dbcloak.types import TokenRecord
from dbcloak.vault import MemoryVault

RAW = "ana@example.com"


def _session():
    masker = Masker(Policy({"people": {"email": transforms.token("email")}}), vault=MemoryVault())
    session = masker.session(session_id="s1")
    session.mask([{"email": RAW}], source="people")
    return session


def test_redacting_filter(caplog):
    session = _session()
    logger = logging.getLogger("dbcloak.guard.test")
    guard = RedactingFilter(sessions=[session], patterns=[re.compile(r"pin=\d+")])
    caplog.handler.addFilter(guard)
    try:
        logger.warning("User %s failed pin=1234", RAW, extra={"details": {"email": RAW}})
        logger.warning(f"User {RAW} failed")
        try:
            raise ValueError(f"failed for {RAW}")
        except ValueError:
            logger.exception("operation failed")
        output = caplog.text
        assert RAW not in output
        assert "pin=1234" not in output
        assert "[REDACTED]" in output
        assert RAW not in repr(guard)
        assert RAW not in str(caplog.records[0].details)
        assert RAW not in caplog.records[2].getMessage()
        assert RAW not in (caplog.records[2].exc_text or "")
        guard.add_value("another-secret")
        guard.remove_session(session)
        assert "another-secret" not in repr(guard)
    finally:
        caplog.handler.removeFilter(guard)


def test_exception_and_repr():
    try:
        try:
            raise ValueError(RAW)
        except ValueError as cause:
            raise RuntimeError(f"failed {RAW}") from cause
    except RuntimeError as exc:
        summary = sanitize_exception(exc, values=[RAW])
        assert RAW not in summary
        assert "ValueError" in summary
        assert sanitize_exception(exc, code="DB_QUERY_FAILED") == "[DB_QUERY_FAILED] RuntimeError"
    record = TokenRecord("[[email:1]]", "email", RAW, "str")
    assert RAW not in safe_repr(record)
    assert RAW not in safe_repr({"nested": {"password": RAW}})
    assert len(safe_repr("x" * 1000, max_length=24)) <= 24


def test_telemetry():
    session = _session()
    payload = {
        "token_count": 4,
        "tokens_issued": ["[[email:1]]"],
        "password": "hello",
        "data": ({"message": RAW}, [f"visit {RAW}"]),
    }
    clean = sanitize_telemetry(payload, sessions=[session])
    assert clean["token_count"] == 4
    assert clean["tokens_issued"] == ["[[email:1]]"]
    assert clean["password"] == "[REDACTED]"
    assert RAW not in repr(clean)
    assert sanitize_telemetry({"a": {"b": RAW}}, max_depth=1) == {"a": {"b": "[REDACTED]"}}


def test_audit_chain():
    lines: list[str] = []
    sink = HashChainedAuditSink(lines)
    masker = Masker(Policy({"people": {"email": transforms.token("email")}}), on_event=sink)
    session = masker.session(session_id="audit")
    session.mask([{"email": RAW}], source="people")
    session.mask([{"email": RAW}], source="people")
    assert len(lines) >= 2
    assert HashChainedAuditSink.verify_chain(lines)
    assert RAW not in "".join(lines)
    tampered = copy.copy(lines)
    entry = json.loads(tampered[0])
    entry["row_count"] = 99
    tampered[0] = json.dumps(entry)
    assert not HashChainedAuditSink.verify_chain(tampered)
    assert not HashChainedAuditSink.verify_chain(lines[1:])
    assert not HashChainedAuditSink.verify_chain(list(reversed(lines)))


def test_filter_extra_stack_and_lifetime():
    session = _session()
    guard = RedactingFilter(sessions=[session])
    record = logging.makeLogRecord(
        {"msg": "hello", "password": "unknown-secret", "stack_info": RAW}
    )
    assert guard.filter(record)
    assert record.password == "[REDACTED]"
    assert RAW not in record.stack_info
    guard.remove_session(session)
    record = logging.makeLogRecord({"msg": RAW})
    guard.filter(record)
    assert record.msg == RAW
    with pytest.raises(re.error):
        RedactingFilter(patterns=["["])


def test_handler_fails_closed_on_vault_failure():
    from io import StringIO

    class BrokenVault:
        def list_records(self, **kwargs):
            raise RuntimeError("vault failed")

    class BrokenSession:
        _vault = BrokenVault()
        tenant_id = None
        session_id = "broken"

    stream = StringIO()
    handler = logging.StreamHandler(stream)
    handler.addFilter(RedactingFilter(sessions=[BrokenSession()]))
    logger = logging.getLogger("dbcloak.broken-vault")
    logger.addHandler(handler)
    try:
        logger.error("secret", extra={"password": "unknown-secret"})
        assert "secret" not in stream.getvalue()
        assert "[REDACTED]" in stream.getvalue()
    finally:
        logger.removeHandler(handler)


def test_telemetry_unsupported_and_bytes():
    clean = sanitize_telemetry(
        {"bytes": RAW.encode(), "obj": object(), "metrics": [3, True], "set": {RAW}}, values=[RAW]
    )
    assert RAW not in repr(clean)
    assert clean["metrics"] == [3, True]
    assert "[REDACTED]" in clean["obj"]
    assert RAW not in safe_repr(object())


def test_audit_resume_and_corruption(tmp_path):
    path = tmp_path / "audit.jsonl"
    sink = HashChainedAuditSink(path)
    masker = Masker(Policy({"people": {"email": transforms.token("email")}}), on_event=sink)
    masker.session(session_id="first").mask([{"email": RAW}], source="people")
    resumed = HashChainedAuditSink(path)
    masker = Masker(Policy({"people": {"email": transforms.token("email")}}), on_event=resumed)
    masker.session(session_id="second").mask([{"email": RAW}], source="people")
    assert HashChainedAuditSink.verify_chain(path.read_text().splitlines())
    with pytest.raises(ValueError, match="already exists"):
        HashChainedAuditSink(path, on_existing="error")
    path.write_text(path.read_text()[:-1])
    with pytest.raises(ValueError, match="failed chain verification"):
        HashChainedAuditSink(path)


@pytest.mark.parametrize("raw", [123, 2500, 1.5])
def test_numeric_values_in_structured_logs_and_telemetry(raw):
    session = Masker(
        Policy({"pay": {"code": transforms.token("code")}}), vault=MemoryVault()
    ).session()
    session.mask([{"code": raw}], source="pay")
    guard = RedactingFilter(sessions=[session])
    record = logging.makeLogRecord(
        {
            "msg": "public metrics",
            "payload": {"count": raw, "exact": str(raw), "metric": 999, "flag": True},
        }
    )
    guard.filter(record)
    assert record.payload == {
        "count": "[REDACTED]",
        "exact": "[REDACTED]",
        "metric": 999,
        "flag": True,
    }
    payload = {"payload": {"count": raw, "metric": 999, "flag": True}}
    assert sanitize_telemetry(payload, sessions=[session])["payload"] == {
        "count": "[REDACTED]",
        "metric": 999,
        "flag": True,
    }
    assert sanitize_telemetry(payload, numeric_values=[raw, True])["payload"] == {
        "count": "[REDACTED]",
        "metric": 999,
        "flag": True,
    }
    session.forget("code", raw)
    record = logging.makeLogRecord({"msg": "public", "payload": {"count": raw}})
    guard.filter(record)
    assert record.payload["count"] == raw
    assert sanitize_telemetry(payload, sessions=[session])["payload"]["count"] == raw


def test_audit_valid_prefix_passes_without_external_anchor():
    lines: list[str] = []
    sink = HashChainedAuditSink(lines)
    masker = Masker(Policy({"people": {"email": transforms.token("email")}}), on_event=sink)
    session = masker.session(session_id="prefix")
    session.mask([{"email": RAW}], source="people")
    session.mask([{"email": "other@example.com"}], source="people")
    assert len(lines) >= 2
    assert HashChainedAuditSink.verify_chain(lines)
    assert HashChainedAuditSink.verify_chain(lines[:1])
