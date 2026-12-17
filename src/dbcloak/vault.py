"""Token vaults (in-memory and SQLite) plus optional Fernet and AES-GCM ciphers."""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import threading
import uuid
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from decimal import Decimal
from functools import partial
from pathlib import Path
from typing import Any, Literal

from dbcloak.exceptions import VaultError
from dbcloak.parser import TOKEN_RE
from dbcloak.types import Cipher, TokenRecord

_MAX_TOKEN_ATTEMPTS = 100_000

# (namespace, canonical_key, raw_value, value_type, metadata)
_Item = tuple[str, str, Any, str, Mapping[str, Any] | None]

# Checked in order: bool before int, datetime before date.
_CODECS: tuple[tuple[str, type, Callable[[Any], Any], Callable[[Any], Any]], ...] = (
    ("str", str, lambda v: str.__str__(v), str),
    ("bool", bool, bool, bool),
    ("int", int, int, int),
    ("float", float, float, float),
    ("Decimal", Decimal, str, Decimal),
    ("datetime", dt.datetime, dt.datetime.isoformat, dt.datetime.fromisoformat),
    ("date", dt.date, dt.date.isoformat, dt.date.fromisoformat),
    ("time", dt.time, dt.time.isoformat, dt.time.fromisoformat),
    ("UUID", uuid.UUID, str, uuid.UUID),
    (
        "bytes",
        bytes,
        lambda v: base64.b64encode(v).decode("ascii"),
        base64.b64decode,
    ),
    ("dict", dict, lambda v: v, lambda v: v),
    ("list", list, lambda v: v, lambda v: v),
)


def encode_value(value: Any) -> tuple[str, str]:
    """Return ``(value_type, canonical JSON text)`` for a tokenizable value."""
    if isinstance(value, (memoryview, bytearray)):
        value = bytes(value)
    for name, cls, encode, _ in _CODECS:
        if isinstance(value, cls):
            try:
                return name, json.dumps(encode(value), sort_keys=True, ensure_ascii=False)
            except (TypeError, ValueError) as exc:
                raise VaultError(f"cannot serialize a {name} value for tokenization") from exc
    raise VaultError(f"cannot tokenize a value of type {type(value).__name__}")


def decode_value(value_type: str, text: str) -> Any:
    for name, _, _, decode in _CODECS:
        if name == value_type:
            return decode(json.loads(text))
    raise VaultError(f"unknown stored value type {value_type!r}")


def _new_token(token_factory: Callable[[], str], taken: Callable[[str], bool]) -> str:
    for _ in range(_MAX_TOKEN_ATTEMPTS):
        token = token_factory()
        if not taken(token):
            return token
    raise VaultError("token factory did not produce an unused token")


def _max_sequences(tokens: Iterable[str]) -> dict[str, int]:
    """Highest ``seq`` per namespace among ``tokens``; strings that are not tokens are ignored."""
    highest: dict[str, int] = {}
    for token in tokens:
        if match := TOKEN_RE.fullmatch(token):
            highest[match[1]] = max(highest.get(match[1], 0), int(match[3]))
    return highest


@dataclass
class _MemorySession:
    nonce: str | None = None
    by_key: dict[tuple[str, str], str] = field(default_factory=dict)
    by_token: dict[str, TokenRecord] = field(default_factory=dict)


class MemoryVault:
    """Thread-safe in-process vault, scoped by ``(tenant_id, session_id)``."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._sessions: dict[tuple[str | None, str], _MemorySession] = {}

    def get_or_create_nonce(
        self, *, session_id: str, tenant_id: str | None, nonce_factory: Callable[[], str]
    ) -> str:
        with self._lock:
            session = self._sessions.setdefault((tenant_id, session_id), _MemorySession())
            if session.nonce is None:
                session.nonce = nonce_factory()
            return session.nonce

    def get_or_create_token(
        self,
        *,
        session_id: str,
        tenant_id: str | None,
        namespace: str,
        canonical_key: str,
        raw_value: Any,
        value_type: str,
        token_factory: Callable[[], str],
        metadata: Mapping[str, Any] | None = None,
    ) -> str:
        item = (namespace, canonical_key, raw_value, value_type, metadata)
        return self.get_or_create_tokens(
            session_id=session_id,
            tenant_id=tenant_id,
            items=[item],
            token_factory=lambda _: token_factory(),
        )[namespace, canonical_key]

    def get_or_create_tokens(
        self,
        *,
        session_id: str,
        tenant_id: str | None,
        items: Sequence[_Item],
        token_factory: Callable[[str], str],
    ) -> dict[tuple[str, str], str]:
        result: dict[tuple[str, str], str] = {}
        with self._lock:
            session = self._sessions.setdefault((tenant_id, session_id), _MemorySession())
            for namespace, canonical_key, raw_value, value_type, metadata in items:
                key = (namespace, canonical_key)
                token = session.by_key.get(key)
                if token is None:
                    token = _new_token(
                        partial(token_factory, namespace), session.by_token.__contains__
                    )
                    session.by_token[token] = TokenRecord(
                        token, namespace, raw_value, value_type, dict(metadata or {})
                    )
                    session.by_key[key] = token
                result[key] = token
        return result

    def resolve_tokens(
        self, *, session_id: str, tenant_id: str | None, tokens: Sequence[str]
    ) -> dict[str, TokenRecord]:
        with self._lock:
            session = self._sessions.get((tenant_id, session_id))
            known = session.by_token if session else {}
            return {token: known[token] for token in tokens if token in known}

    def max_sequences(self, *, session_id: str, tenant_id: str | None) -> dict[str, int]:
        with self._lock:
            session = self._sessions.get((tenant_id, session_id))
            return _max_sequences(session.by_token if session else ())

    def resolve_token(
        self, *, session_id: str, tenant_id: str | None, token: str
    ) -> TokenRecord | None:
        with self._lock:
            session = self._sessions.get((tenant_id, session_id))
            return session.by_token.get(token) if session else None

    def list_records(self, *, session_id: str, tenant_id: str | None) -> list[TokenRecord]:
        with self._lock:
            session = self._sessions.get((tenant_id, session_id))
            return list(session.by_token.values()) if session else []

    def clear_session(self, *, session_id: str, tenant_id: str | None) -> None:
        with self._lock:
            self._sessions.pop((tenant_id, session_id), None)


class _PlaintextCipher:
    def encrypt(self, plaintext: bytes, *, associated_data: bytes = b"") -> bytes:
        return plaintext

    def decrypt(self, ciphertext: bytes, *, associated_data: bytes = b"") -> bytes:
        return ciphertext


def _aad(*parts: str | None) -> bytes:
    return json.dumps(parts, ensure_ascii=False).encode()


_SCHEMA = (
    """CREATE TABLE IF NOT EXISTS dbcloak_sessions (
        tenant TEXT NOT NULL,
        session TEXT NOT NULL,
        nonce TEXT,
        lookup_key BLOB NOT NULL,
        PRIMARY KEY (tenant, session)
    )""",
    """CREATE TABLE IF NOT EXISTS dbcloak_tokens (
        tenant TEXT NOT NULL,
        session TEXT NOT NULL,
        lookup BLOB NOT NULL,
        token TEXT NOT NULL,
        payload BLOB NOT NULL,
        PRIMARY KEY (tenant, session, lookup),
        UNIQUE (tenant, session, token)
    )""",
)


class SQLiteVault:
    """Durable vault. Values are encrypted with ``cipher``, bound to tenant, session and token.

    Deduplication uses an HMAC of the value under a random per-session key (itself encrypted),
    so the database holds no plaintext values and no unkeyed hashes of them.
    """

    def __init__(
        self,
        db_path: str | Path,
        *,
        cipher: Cipher | None = None,
        allow_plaintext: bool = False,
    ) -> None:
        if cipher is None and not allow_plaintext:
            raise VaultError(
                "SQLiteVault needs a cipher; pass allow_plaintext=True to store raw values "
                "unencrypted (local development only)"
            )
        self._cipher: Cipher = cipher if cipher is not None else _PlaintextCipher()
        self._lock = threading.Lock()
        try:
            self._conn = sqlite3.connect(
                str(db_path), timeout=10, isolation_level=None, check_same_thread=False
            )
            self._conn.execute("PRAGMA journal_mode=WAL")
            for statement in _SCHEMA:
                self._conn.execute(statement)
        except sqlite3.Error as exc:
            raise VaultError(f"cannot open SQLite vault: {exc}") from exc

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    @contextmanager
    def _transaction(self, mode: str = "IMMEDIATE") -> Iterator[sqlite3.Connection]:
        with self._lock:
            try:
                self._conn.execute(f"BEGIN {mode}")
                try:
                    yield self._conn
                    self._conn.execute("COMMIT")
                except BaseException:
                    if self._conn.in_transaction:
                        self._conn.execute("ROLLBACK")
                    raise
            except sqlite3.Error as exc:
                raise VaultError(f"SQLite vault operation failed: {exc}") from exc

    def _decrypt(self, ciphertext: bytes, associated_data: bytes) -> bytes:
        try:
            return self._cipher.decrypt(ciphertext, associated_data=associated_data)
        except Exception as exc:
            raise VaultError("vault record failed decryption or authentication") from exc

    def _session_row(
        self, conn: sqlite3.Connection, tenant: str, session: str
    ) -> tuple[str | None, bytes]:
        """Return (nonce, plaintext lookup key), creating the session row if needed."""
        aad = _aad(tenant, session, "lookup_key")
        row = conn.execute(
            "SELECT nonce, lookup_key FROM dbcloak_sessions WHERE tenant = ? AND session = ?",
            (tenant, session),
        ).fetchone()
        if row is not None:
            return row[0], self._decrypt(row[1], aad)
        key = secrets.token_bytes(32)
        conn.execute(
            "INSERT INTO dbcloak_sessions (tenant, session, lookup_key) VALUES (?, ?, ?)",
            (tenant, session, self._cipher.encrypt(key, associated_data=aad)),
        )
        return None, key

    def get_or_create_nonce(
        self, *, session_id: str, tenant_id: str | None, nonce_factory: Callable[[], str]
    ) -> str:
        tenant = json.dumps(tenant_id)
        with self._transaction() as conn:
            nonce, _ = self._session_row(conn, tenant, session_id)
            if nonce is None:
                nonce = nonce_factory()
                conn.execute(
                    "UPDATE dbcloak_sessions SET nonce = ? WHERE tenant = ? AND session = ?",
                    (nonce, tenant, session_id),
                )
            return nonce

    def get_or_create_token(
        self,
        *,
        session_id: str,
        tenant_id: str | None,
        namespace: str,
        canonical_key: str,
        raw_value: Any,
        value_type: str,
        token_factory: Callable[[], str],
        metadata: Mapping[str, Any] | None = None,
    ) -> str:
        item = (namespace, canonical_key, raw_value, value_type, metadata)
        return self.get_or_create_tokens(
            session_id=session_id,
            tenant_id=tenant_id,
            items=[item],
            token_factory=lambda _: token_factory(),
        )[namespace, canonical_key]

    def get_or_create_tokens(
        self,
        *,
        session_id: str,
        tenant_id: str | None,
        items: Sequence[_Item],
        token_factory: Callable[[str], str],
    ) -> dict[tuple[str, str], str]:
        tenant = json.dumps(tenant_id)
        with self._transaction() as conn:
            _, key = self._session_row(conn, tenant, session_id)
            return {
                (item[0], item[1]): self._get_or_create(
                    conn, tenant, session_id, key, item, partial(token_factory, item[0])
                )
                for item in items
            }

    def _get_or_create(
        self,
        conn: sqlite3.Connection,
        tenant: str,
        session_id: str,
        key: bytes,
        item: _Item,
        token_factory: Callable[[], str],
    ) -> str:
        namespace, canonical_key, raw_value, value_type, metadata = item
        encoded_type, encoded = encode_value(raw_value)
        lookup = hmac.digest(key, _aad(namespace, canonical_key), "sha256")
        row = conn.execute(
            "SELECT token FROM dbcloak_tokens WHERE tenant = ? AND session = ? AND lookup = ?",
            (tenant, session_id, lookup),
        ).fetchone()
        if row is not None:
            return str(row[0])

        def taken(candidate: str) -> bool:
            return (
                conn.execute(
                    "SELECT 1 FROM dbcloak_tokens WHERE tenant = ? AND session = ? AND token = ?",
                    (tenant, session_id, candidate),
                ).fetchone()
                is not None
            )

        token = _new_token(token_factory, taken)
        payload = json.dumps(
            {
                "namespace": namespace,
                "value_type": value_type,
                "codec": encoded_type,
                "value": encoded,
                "metadata": dict(metadata or {}),
            },
            ensure_ascii=False,
        ).encode()
        aad = _aad(tenant, session_id, token)
        ciphertext = self._cipher.encrypt(payload, associated_data=aad)
        conn.execute(
            "INSERT INTO dbcloak_tokens (tenant, session, lookup, token, payload)"
            " VALUES (?, ?, ?, ?, ?)",
            (tenant, session_id, lookup, token, ciphertext),
        )
        return token

    def _record(self, tenant: str, session: str, token: str, ciphertext: bytes) -> TokenRecord:
        data = json.loads(self._decrypt(ciphertext, _aad(tenant, session, token)))
        return TokenRecord(
            token=token,
            namespace=data["namespace"],
            raw_value=decode_value(data["codec"], data["value"]),
            value_type=data["value_type"],
            metadata=data["metadata"],
        )

    def resolve_token(
        self, *, session_id: str, tenant_id: str | None, token: str
    ) -> TokenRecord | None:
        tenant = json.dumps(tenant_id)
        with self._transaction("DEFERRED") as conn:
            row = conn.execute(
                "SELECT payload FROM dbcloak_tokens WHERE tenant = ? AND session = ? AND token = ?",
                (tenant, session_id, token),
            ).fetchone()
        return None if row is None else self._record(tenant, session_id, token, row[0])

    def resolve_tokens(
        self, *, session_id: str, tenant_id: str | None, tokens: Sequence[str]
    ) -> dict[str, TokenRecord]:
        tenant = json.dumps(tenant_id)
        unique = list(dict.fromkeys(tokens))
        rows: list[tuple[str, bytes]] = []
        with self._transaction("DEFERRED") as conn:
            for start in range(0, len(unique), 500):
                chunk = unique[start : start + 500]
                marks = ", ".join("?" * len(chunk))
                rows += conn.execute(
                    "SELECT token, payload FROM dbcloak_tokens"
                    f" WHERE tenant = ? AND session = ? AND token IN ({marks})",
                    (tenant, session_id, *chunk),
                ).fetchall()
        return {token: self._record(tenant, session_id, token, payload) for token, payload in rows}

    def max_sequences(self, *, session_id: str, tenant_id: str | None) -> dict[str, int]:
        with self._transaction("DEFERRED") as conn:
            rows = conn.execute(
                "SELECT token FROM dbcloak_tokens WHERE tenant = ? AND session = ?",
                (json.dumps(tenant_id), session_id),
            ).fetchall()
        return _max_sequences(row[0] for row in rows)

    def list_records(self, *, session_id: str, tenant_id: str | None) -> list[TokenRecord]:
        tenant = json.dumps(tenant_id)
        with self._transaction("DEFERRED") as conn:
            rows = conn.execute(
                "SELECT token, payload FROM dbcloak_tokens"
                " WHERE tenant = ? AND session = ? ORDER BY rowid",
                (tenant, session_id),
            ).fetchall()
        return [self._record(tenant, session_id, token, payload) for token, payload in rows]

    def clear_session(self, *, session_id: str, tenant_id: str | None) -> None:
        tenant = json.dumps(tenant_id)
        with self._transaction() as conn:
            for table in ("dbcloak_tokens", "dbcloak_sessions"):
                conn.execute(
                    f"DELETE FROM {table} WHERE tenant = ? AND session = ?", (tenant, session_id)
                )


class FernetCipher:
    """``Cipher`` backed by ``cryptography``'s Fernet (install ``dbcloak[crypto]``).

    Fernet has no associated-data input, so a SHA-256 of it is sealed inside the authenticated
    plaintext and checked on decrypt.
    """

    def __init__(self, key: str | bytes) -> None:
        try:
            from cryptography.fernet import Fernet
        except ImportError as exc:
            raise ImportError(
                "FernetCipher requires the 'cryptography' package: pip install 'dbcloak[crypto]'"
            ) from exc
        self._fernet = Fernet(key)

    def encrypt(self, plaintext: bytes, *, associated_data: bytes = b"") -> bytes:
        return self._fernet.encrypt(hashlib.sha256(associated_data).digest() + plaintext)

    def decrypt(self, ciphertext: bytes, *, associated_data: bytes = b"") -> bytes:
        sealed = self._fernet.decrypt(ciphertext)
        if not hmac.compare_digest(sealed[:32], hashlib.sha256(associated_data).digest()):
            raise VaultError("ciphertext is bound to different associated data")
        return sealed[32:]


class AESGCMCipher:
    """``Cipher`` backed by AES-GCM with native associated data (install ``dbcloak[crypto]``).

    Ciphertexts are ``nonce (12 random bytes) || ciphertext || tag``. With random nonces, rotate
    the key well before 2**32 encryptions.
    """

    def __init__(self, key: bytes) -> None:
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        except ImportError as exc:
            raise ImportError(
                "AESGCMCipher requires the 'cryptography' package: pip install 'dbcloak[crypto]'"
            ) from exc
        if len(key) not in (16, 24, 32):
            raise ValueError("AES-GCM key must be 16, 24, or 32 bytes")
        self._aesgcm = AESGCM(key)

    @staticmethod
    def generate_key() -> bytes:
        return os.urandom(32)

    def encrypt(self, plaintext: bytes, *, associated_data: bytes = b"") -> bytes:
        nonce = os.urandom(12)
        return nonce + self._aesgcm.encrypt(nonce, plaintext, associated_data)

    def decrypt(self, ciphertext: bytes, *, associated_data: bytes = b"") -> bytes:
        from cryptography.exceptions import InvalidTag

        if len(ciphertext) < 28:  # nonce + tag
            raise VaultError("ciphertext is too short")
        try:
            return self._aesgcm.decrypt(ciphertext[:12], ciphertext[12:], associated_data)
        except InvalidTag as exc:
            raise VaultError("ciphertext failed authentication") from exc


def _table_names(table_prefix: str, schema: str | None) -> tuple[str, str]:
    """Validated, schema-qualified ``(sessions, tokens)`` table names, safe to interpolate."""
    for label, name in (("table_prefix", table_prefix), ("schema", schema)):
        if name is not None and not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
            raise ValueError(f"{label} must match ^[A-Za-z_][A-Za-z0-9_]*$, got {name!r}")
    qualifier = f"{schema}." if schema is not None else ""
    return f"{qualifier}{table_prefix}sessions", f"{qualifier}{table_prefix}tokens"


# (key, nonce, ciphertext/token text, timestamp) column types
_DDL_TYPES = {
    "ansi": ("VARCHAR(64)", "VARCHAR(255)", "TEXT", "DOUBLE PRECISION"),
    "sqlite": ("TEXT", "TEXT", "TEXT", "REAL"),
    "postgresql": ("VARCHAR(64)", "TEXT", "TEXT", "DOUBLE PRECISION"),
    "mysql": ("VARCHAR(64)", "VARCHAR(255)", "LONGTEXT", "DOUBLE"),
    "mssql": ("VARCHAR(64)", "NVARCHAR(255)", "VARCHAR(MAX)", "FLOAT(53)"),
}


def vault_ddl(
    *,
    table_prefix: str = "dbcloak_",
    schema: str | None = None,
    dialect: Literal["ansi", "sqlite", "postgresql", "mysql", "mssql"] = "ansi",
) -> str:
    """``CREATE TABLE`` DDL for ``SQLAlchemyVault`` / ``DBAPIVault`` with ``create_tables=False``.

    Ciphertexts and tokens are ASCII (base64 and token syntax), stored in the dialect's large text
    type. The default ``"ansi"`` DDL works on most databases; pass the dialect for native types.
    ``last_used_at`` is nullable, so it can be added to an existing sessions table with
    ``ALTER TABLE``. This is not the schema of ``SQLiteVault``.
    """
    if dialect not in _DDL_TYPES:
        raise ValueError(f"dialect must be one of {sorted(_DDL_TYPES)}, got {dialect!r}")
    key, nonce, text, number = _DDL_TYPES[dialect]
    sessions, tokens = _table_names(table_prefix, schema)
    return f"""CREATE TABLE {sessions} (
    tenant {key} NOT NULL,
    session {key} NOT NULL,
    nonce {nonce},
    lookup_key {text} NOT NULL,
    created_at {number} NOT NULL,
    last_used_at {number},
    PRIMARY KEY (tenant, session)
);

CREATE TABLE {tokens} (
    tenant {key} NOT NULL,
    session {key} NOT NULL,
    lookup {key} NOT NULL,
    token_hash {key} NOT NULL,
    token {text} NOT NULL,
    payload {text} NOT NULL,
    created_at {number} NOT NULL,
    PRIMARY KEY (tenant, session, lookup),
    UNIQUE (tenant, session, token_hash)
);
"""
