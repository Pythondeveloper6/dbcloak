"""Zero-dependency guards for logs, diagnostics, telemetry, and audit events."""

from __future__ import annotations

import hashlib
import json
import logging
import re
import threading
from collections.abc import Collection, Iterable, Mapping
from dataclasses import asdict
from pathlib import Path
from typing import Any, TextIO

from dbcloak.types import AuditEvent

DEFAULT_SENSITIVE_KEYS: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "secret",
        "api_key",
        "apikey",
        "authorization",
        "cookie",
        "set-cookie",
        "raw_value",
        "private_key",
        "access_token",
        "refresh_token",
        "ssn",
        "credit_card",
    }
)
_GENESIS = "0" * 64
_STANDARD_FIELDS = frozenset(logging.makeLogRecord({}).__dict__)


def _session_values(sessions: Iterable[Any]) -> tuple[set[str], bool]:
    result: set[str] = set()
    failed = False
    for session in sessions:
        try:
            records = session._vault.list_records(
                tenant_id=session.tenant_id, session_id=session.session_id
            )
            result.update(r.raw_value for r in records if isinstance(r.raw_value, str))
        except Exception:
            failed = True
    return result, failed


def _redact(
    text: str,
    values: Iterable[str],
    patterns: Iterable[re.Pattern[str] | str],
    placeholder: str,
    min_length: int = 1,
) -> str:
    literals = sorted((v for v in values if len(v) >= min_length), key=len, reverse=True)
    if literals:
        text = re.sub("|".join(re.escape(v) for v in literals), lambda _: placeholder, text)
    for pattern in patterns:
        text = re.sub(pattern, lambda _: placeholder, text)
    return text


def _copy(
    value: Any,
    values: set[str],
    patterns: tuple[re.Pattern[str] | str, ...],
    placeholder: str,
    sensitive_keys: Collection[str],
    depth: int,
    seen: set[int],
) -> Any:
    if depth < 0:
        return placeholder
    if isinstance(value, str):
        return _redact(value, values, patterns, placeholder)
    if isinstance(value, Mapping):
        if id(value) in seen:
            return placeholder
        seen.add(id(value))
        result = {
            _redact(str(k), values, patterns, placeholder): placeholder
            if str(k).lower() in sensitive_keys
            else _copy(v, values, patterns, placeholder, sensitive_keys, depth - 1, seen)
            for k, v in value.items()
        }
        seen.remove(id(value))
        return result
    if isinstance(value, (list, tuple)):
        if id(value) in seen:
            return placeholder
        seen.add(id(value))
        parts = [
            _copy(v, values, patterns, placeholder, sensitive_keys, depth - 1, seen) for v in value
        ]
        seen.remove(id(value))
        return tuple(parts) if isinstance(value, tuple) else parts
    return value


class RedactingFilter(logging.Filter):
    """Redact known values before a handler formats a record."""

    def __init__(
        self,
        *,
        values: Iterable[str] = (),
        sessions: Iterable[Any] = (),
        patterns: Iterable[re.Pattern[str] | str] = (),
        placeholder: str = "[REDACTED]",
        min_length: int = 4,
    ) -> None:
        super().__init__()
        self._lock = threading.RLock()
        self._values = set(values)
        self._sessions = list(sessions)
        self._patterns = tuple(patterns)
        self.placeholder = placeholder
        self.min_length = min_length

    def add_value(self, value: str) -> None:
        with self._lock:
            self._values.add(value)

    def add_session(self, session: Any) -> None:
        with self._lock:
            if not any(s is session for s in self._sessions):
                self._sessions.append(session)

    def remove_session(self, session: Any) -> None:
        with self._lock:
            self._sessions = [s for s in self._sessions if s is not session]

    def __repr__(self) -> str:
        with self._lock:
            return (
                f"RedactingFilter(values={len(self._values)}, "
                f"sessions={len(self._sessions)}, patterns={len(self._patterns)})"
            )

    def filter(self, record: logging.LogRecord) -> bool:
        with self._lock:
            discovered, failed = _session_values(self._sessions)
            self._values.update(discovered)
            values = set(self._values)
            patterns = self._patterns
        if failed:
            record.msg = self.placeholder
            record.args = ()
            record.exc_info = None
            record.exc_text = self.placeholder
            for key in record.__dict__.keys() - _STANDARD_FIELDS:
                record.__dict__[key] = self.placeholder
            return True
        try:
            message = record.getMessage()
        except Exception:
            message = self.placeholder
        record.msg = _redact(message, values, patterns, self.placeholder, self.min_length)
        record.args = ()
        if record.exc_info is not None:
            record.exc_text = (
                sanitize_exception(
                    record.exc_info[1],
                    values=values,
                    patterns=patterns,
                    placeholder=self.placeholder,
                )
                if record.exc_info[1] is not None
                else self.placeholder
            )
            record.exc_info = None
        elif record.exc_text is not None:
            record.exc_text = _redact(
                record.exc_text, values, patterns, self.placeholder, self.min_length
            )
        for key in record.__dict__.keys() - _STANDARD_FIELDS:
            record.__dict__[key] = _copy(
                record.__dict__[key],
                values,
                patterns,
                self.placeholder,
                DEFAULT_SENSITIVE_KEYS,
                32,
                set(),
            )
        return True


def sanitize_exception(
    exc: BaseException,
    *,
    values: Iterable[str] = (),
    sessions: Iterable[Any] = (),
    patterns: Iterable[re.Pattern[str] | str] = (),
    code: str | None = None,
    placeholder: str = "[REDACTED]",
) -> str:
    """Return a compact redacted exception chain."""
    if code is not None:
        return f"[{code}] {type(exc).__name__}"
    discovered, failed = _session_values(sessions)
    if failed:
        return f"{type(exc).__name__}: {placeholder}"
    all_values = set(values) | discovered
    parts: list[str] = []
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen and len(parts) < 8:
        seen.add(id(current))
        parts.append(
            f"{type(current).__name__}: "
            + _redact(str(current).replace("\n", " "), all_values, patterns, placeholder)
        )
        current = current.__cause__ or (
            current.__context__ if not current.__suppress_context__ else None
        )
    return " <- ".join(parts)


def safe_repr(
    obj: Any,
    *,
    values: Iterable[str] = (),
    sessions: Iterable[Any] = (),
    patterns: Iterable[re.Pattern[str] | str] = (),
    max_length: int = 256,
    placeholder: str = "[REDACTED]",
) -> str:
    """Return a bounded representation, omitting known raw fields."""
    discovered, failed = _session_values(sessions)
    if failed:
        return placeholder[:max_length]
    if all(hasattr(obj, name) for name in ("token", "namespace", "raw_value")):
        obj = {"token": obj.token, "namespace": obj.namespace, "raw_value": placeholder}
    elif hasattr(obj, "list_records"):
        return f"<{type(obj).__name__} vault>"[:max_length]
    cleaned = _copy(
        obj,
        set(values) | discovered,
        tuple(patterns),
        placeholder,
        DEFAULT_SENSITIVE_KEYS,
        32,
        set(),
    )
    return _redact(repr(cleaned), set(values) | discovered, patterns, placeholder)[:max_length]


def sanitize_telemetry(
    payload: Any,
    *,
    values: Iterable[str] = (),
    sessions: Iterable[Any] = (),
    patterns: Iterable[re.Pattern[str] | str] = (),
    sensitive_keys: Collection[str] = DEFAULT_SENSITIVE_KEYS,
    placeholder: str = "[REDACTED]",
    max_depth: int = 32,
) -> Any:
    """Copy telemetry containers while masking sensitive keys and strings."""
    discovered, failed = _session_values(sessions)
    if failed:
        return placeholder
    return _copy(
        payload,
        set(values) | discovered,
        tuple(patterns),
        placeholder,
        {key.lower() for key in sensitive_keys},
        max_depth,
        set(),
    )


class HashChainedAuditSink:
    """Append structured events to a SHA-256 linked JSONL stream."""

    def __init__(self, target: str | Path | list[str] | TextIO) -> None:
        self._target = target
        self._lock = threading.Lock()
        self._seq = 0
        self._previous = _GENESIS

    def __call__(self, event: AuditEvent) -> None:
        with self._lock:
            entry: dict[str, Any] = asdict(event)
            entry.update(seq=self._seq + 1, prev_hash=self._previous)
            canonical = json.dumps(entry, sort_keys=True, separators=(",", ":"))
            digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            entry["entry_hash"] = digest
            line = json.dumps(entry, sort_keys=True, separators=(",", ":")) + "\n"
            if isinstance(self._target, (str, Path)):
                with Path(self._target).open("a", encoding="utf-8") as stream:
                    stream.write(line)
            elif isinstance(self._target, list):
                self._target.append(line)
            else:
                self._target.write(line)
            self._seq += 1
            self._previous = digest

    @staticmethod
    def verify_chain(entries: Iterable[Mapping[str, Any] | str]) -> bool:
        previous = _GENESIS
        for seq, item in enumerate(entries, 1):
            try:
                entry = json.loads(item) if isinstance(item, str) else dict(item)
                if not isinstance(entry, dict) or entry.get("seq") != seq:
                    return False
                if entry.get("prev_hash") != previous:
                    return False
                digest = entry.pop("entry_hash")
                canonical = json.dumps(entry, sort_keys=True, separators=(",", ":"))
                if digest != hashlib.sha256(canonical.encode("utf-8")).hexdigest():
                    return False
                previous = digest
            except (ValueError, TypeError, KeyError):
                return False
        return True
