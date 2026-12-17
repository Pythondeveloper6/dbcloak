"""Durable vaults on any SQL database: SQLAlchemy Core, or a plain PEP 249 driver.

Both use the schema from :func:`dbcloak.vault.vault_ddl`. Tenant, session and token are matched by
SHA-256 so case-insensitive collations and index length limits cannot merge or reject keys.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import secrets
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import AbstractContextManager, closing, contextmanager
from datetime import timedelta
from threading import RLock
from typing import Any, Literal, Protocol, TypeVar

from dbcloak.exceptions import VaultError
from dbcloak.types import Cipher, TokenRecord
from dbcloak.vault import (
    _aad,
    _new_token,
    _PlaintextCipher,
    _table_names,
    decode_value,
    encode_value,
    vault_ddl,
)

__all__ = ["DBAPIVault", "SQLAlchemyVault"]

_T = TypeVar("_T")
_MAX_CONFLICT_ATTEMPTS = 10
_AAD_VERSION = "1:"


class _Conflict(Exception):
    """A concurrent writer won; retry in a fresh transaction and read its row."""


class _Tx(Protocol):
    """One open transaction. ``table`` is ``"sessions"`` or ``"tokens"``; ``where`` is ANDed."""

    def select(
        self,
        table: str,
        columns: Sequence[str],
        where: Mapping[str, Any],
        order_by: str | None = None,
    ) -> list[Sequence[Any]]: ...

    def insert(self, table: str, values: Mapping[str, Any]) -> None: ...

    def set_nonce(self, nonce: str, where: Mapping[str, Any]) -> int:
        """Set the nonce only where it is still NULL; return the number of rows changed."""
        ...

    def delete(self, table: str, where: Mapping[str, Any]) -> None: ...

    def update(self, table: str, column: str, value: str, where: Mapping[str, Any]) -> None: ...


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _scope(tenant: str, session: str) -> dict[str, str]:
    return {"tenant": _digest(tenant), "session": _digest(session)}


def _record_aad(tenant_hash: str, session_hash: str, kind: str, token: str = "") -> bytes:
    return _aad(_AAD_VERSION, tenant_hash, session_hash, kind, token)


def _seal(cipher: Cipher, plaintext: bytes, associated_data: bytes) -> str:
    ciphertext = cipher.encrypt(plaintext, associated_data=associated_data)
    return _AAD_VERSION + base64.b64encode(ciphertext).decode("ascii")


class _SQLVault:
    def __init__(self, cipher: Cipher | None, allow_plaintext: bool) -> None:
        if cipher is None and not allow_plaintext:
            raise VaultError(
                f"{type(self).__name__} needs a cipher; pass allow_plaintext=True to store raw "
                "values unencrypted (local development only)"
            )
        self._lock = RLock()
        self._cipher: Cipher = cipher if cipher is not None else _PlaintextCipher()

    def _transaction(self) -> AbstractContextManager[_Tx]:
        raise NotImplementedError

    def _run(self, operation: Callable[[_Tx], _T]) -> _T:
        with self._lock:
            for _ in range(_MAX_CONFLICT_ATTEMPTS):
                try:
                    with self._transaction() as tx:
                        return operation(tx)
                except _Conflict:
                    continue
        raise VaultError("vault operation kept conflicting with concurrent writers")

    def _decrypt(self, stored: str, associated_data: bytes) -> bytes:
        try:
            ciphertext = base64.b64decode(stored.removeprefix(_AAD_VERSION), validate=True)
            return self._cipher.decrypt(ciphertext, associated_data=associated_data)
        except Exception as exc:
            raise VaultError("vault record failed decryption or authentication") from exc

    def _session_row(self, tx: _Tx, tenant: str, session: str) -> tuple[str | None, bytes]:
        """Return (nonce, plaintext lookup key), creating the session row if needed."""
        scope = _scope(tenant, session)
        aad = _record_aad(scope["tenant"], scope["session"], "lookup_key")
        rows = tx.select("sessions", ("nonce", "lookup_key"), scope)
        if rows:
            nonce, stored = rows[0]
            if not stored.startswith(_AAD_VERSION):
                aad = _aad(tenant, session, "lookup_key")
            return nonce, self._decrypt(stored, aad)
        key = secrets.token_bytes(32)
        tx.insert(
            "sessions",
            {
                **scope,
                "lookup_key": _seal(self._cipher, key, aad),
                "created_at": time.time(),
            },
        )
        return None, key

    def get_or_create_nonce(
        self, *, session_id: str, tenant_id: str | None, nonce_factory: Callable[[], str]
    ) -> str:
        tenant = json.dumps(tenant_id)

        def operation(tx: _Tx) -> str:
            nonce, _ = self._session_row(tx, tenant, session_id)
            if nonce is None:
                nonce = nonce_factory()
                if tx.set_nonce(nonce, _scope(tenant, session_id)) != 1:
                    raise _Conflict
            return nonce

        return self._run(operation)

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
        tenant = json.dumps(tenant_id)
        scope = _scope(tenant, session_id)
        encoded_type, encoded = encode_value(raw_value)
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

        def operation(tx: _Tx) -> str:
            _, key = self._session_row(tx, tenant, session_id)
            lookup = hmac.digest(key, _aad(namespace, canonical_key), "sha256").hex()
            rows = tx.select("tokens", ("token",), {**scope, "lookup": lookup})
            if rows:
                return str(rows[0][0])

            def taken(candidate: str) -> bool:
                where = {**scope, "token_hash": _digest(candidate)}
                return bool(tx.select("tokens", ("token_hash",), where))

            token = _new_token(token_factory, taken)
            tx.insert(
                "tokens",
                {
                    **scope,
                    "lookup": lookup,
                    "token_hash": _digest(token),
                    "token": token,
                    "payload": _seal(
                        self._cipher,
                        payload,
                        _record_aad(scope["tenant"], scope["session"], "payload", token),
                    ),
                    "created_at": time.time(),
                },
            )
            return token

        return self._run(operation)

    def _record(self, tenant: str, session: str, token: str, stored: str) -> TokenRecord:
        aad = (
            _record_aad(_digest(tenant), _digest(session), "payload", token)
            if stored.startswith(_AAD_VERSION)
            else _aad(tenant, session, token)
        )
        data = json.loads(self._decrypt(stored, aad))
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
        where = {**_scope(tenant, session_id), "token_hash": _digest(token)}

        def operation(tx: _Tx) -> TokenRecord | None:
            rows = tx.select("tokens", ("payload",), where)
            return self._record(tenant, session_id, token, rows[0][0]) if rows else None

        return self._run(operation)

    def list_records(self, *, session_id: str, tenant_id: str | None) -> list[TokenRecord]:
        tenant = json.dumps(tenant_id)
        where = _scope(tenant, session_id)

        def operation(tx: _Tx) -> list[TokenRecord]:
            rows = tx.select("tokens", ("token", "payload"), where, order_by="created_at")
            return [self._record(tenant, session_id, token, stored) for token, stored in rows]

        return self._run(operation)

    def clear_session(self, *, session_id: str, tenant_id: str | None) -> None:
        where = _scope(json.dumps(tenant_id), session_id)

        def operation(tx: _Tx) -> None:
            tx.delete("tokens", where)
            tx.delete("sessions", where)

        self._run(operation)

    def purge(self, *, older_than: timedelta | float) -> int:
        """Delete expired sessions and their tokens, returning the deleted session count."""
        seconds = older_than.total_seconds() if isinstance(older_than, timedelta) else older_than
        if not isinstance(seconds, (int, float)) or not math.isfinite(seconds) or seconds < 0:
            raise ValueError("older_than must be a finite, nonnegative duration")
        cutoff = time.time() - seconds

        def operation(tx: _Tx) -> int:
            count = 0
            for tenant, session, created_at in tx.select(
                "sessions", ("tenant", "session", "created_at"), {}
            ):
                if created_at < cutoff:
                    scope = {"tenant": tenant, "session": session}
                    tx.delete("tokens", scope)
                    tx.delete("sessions", scope)
                    count += 1
            return count

        return self._run(operation)

    def rewrap(self, new_cipher: Cipher) -> int:
        """Rotate ciphertexts and return the number of sessions and tokens re-encrypted.

        Pause other vault instances during rotation and reopen them with the new cipher.
        Legacy records require original IDs to reconstruct their associated data and cause
        rotation to fail atomically.
        """

        def operation(tx: _Tx) -> int:
            count = 0
            for table, column, extra_keys in (
                ("sessions", "lookup_key", ()),
                ("tokens", "payload", ("lookup", "token")),
            ):
                for tenant, session, stored, *extra in tx.select(
                    table, ("tenant", "session", column, *extra_keys), {}
                ):
                    if not stored.startswith(_AAD_VERSION):
                        raise VaultError("cannot rewrap legacy vault records without original IDs")
                    scope = {"tenant": tenant, "session": session}
                    if extra:
                        scope["lookup"] = extra[0]
                    aad = _record_aad(tenant, session, column, extra[1] if extra else "")
                    tx.update(
                        table, column, _seal(new_cipher, self._decrypt(stored, aad), aad), scope
                    )
                    count += 1
            return count

        with self._lock:
            if isinstance(self._cipher, _PlaintextCipher):
                raise VaultError("cannot rewrap a plaintext vault")
            count = self._run(operation)
            self._cipher = new_cipher
            return count


class _SQLAlchemyTx:
    def __init__(self, sa: Any, conn: Any, tables: Mapping[str, Any]) -> None:
        self._sa, self._conn, self._tables = sa, conn, tables

    def _where(self, table: Any, where: Mapping[str, Any]) -> list[Any]:
        return [table.c[column] == value for column, value in where.items()]

    def select(
        self,
        table: str,
        columns: Sequence[str],
        where: Mapping[str, Any],
        order_by: str | None = None,
    ) -> list[Sequence[Any]]:
        t = self._tables[table]
        query = self._sa.select(*(t.c[c] for c in columns)).where(*self._where(t, where))
        if order_by is not None:
            query = query.order_by(t.c[order_by])
        return [tuple(row) for row in self._conn.execute(query)]

    def insert(self, table: str, values: Mapping[str, Any]) -> None:
        self._conn.execute(self._tables[table].insert().values(**values))

    def set_nonce(self, nonce: str, where: Mapping[str, Any]) -> int:
        t = self._tables["sessions"]
        statement = t.update().where(*self._where(t, where), t.c.nonce.is_(None))
        return int(self._conn.execute(statement.values(nonce=nonce)).rowcount)

    def delete(self, table: str, where: Mapping[str, Any]) -> None:
        t = self._tables[table]
        self._conn.execute(t.delete().where(*self._where(t, where)))

    def update(self, table: str, column: str, value: str, where: Mapping[str, Any]) -> None:
        t = self._tables[table]
        self._conn.execute(t.update().where(*self._where(t, where)).values({column: value}))


class SQLAlchemyVault(_SQLVault):
    """Durable vault on a SQLAlchemy ``Engine`` (install ``dbcloak[sqlalchemy]``).

    Every operation runs in its own transaction from ``engine.begin()``. The engine stays owned
    by the caller.
    """

    def __init__(
        self,
        engine: Any,
        *,
        cipher: Cipher | None = None,
        allow_plaintext: bool = False,
        schema: str | None = None,
        table_prefix: str = "dbcloak_",
        create_tables: bool = True,
    ) -> None:
        try:
            import sqlalchemy as sa
            from sqlalchemy.dialects.mysql import LONGTEXT
        except ImportError as exc:
            raise ImportError(
                "SQLAlchemyVault requires SQLAlchemy: pip install 'dbcloak[sqlalchemy]'"
            ) from exc
        super().__init__(cipher, allow_plaintext)
        _table_names(table_prefix, schema)
        self._sa: Any = sa
        self._engine = engine
        metadata = sa.MetaData(schema=schema)

        def key(name: str) -> Any:
            return sa.Column(name, sa.String(64), primary_key=True)

        def text(name: str) -> Any:
            return sa.Column(name, sa.Text().with_variant(LONGTEXT(), "mysql"), nullable=False)

        def created_at() -> Any:
            return sa.Column("created_at", sa.Double(), nullable=False)

        self._tables = {
            "sessions": sa.Table(
                f"{table_prefix}sessions",
                metadata,
                key("tenant"),
                key("session"),
                sa.Column("nonce", sa.String(255)),
                text("lookup_key"),
                created_at(),
            ),
            "tokens": sa.Table(
                f"{table_prefix}tokens",
                metadata,
                key("tenant"),
                key("session"),
                key("lookup"),
                sa.Column("token_hash", sa.String(64), nullable=False),
                text("token"),
                text("payload"),
                created_at(),
                sa.UniqueConstraint("tenant", "session", "token_hash"),
            ),
        }
        if create_tables:
            try:
                metadata.create_all(engine)
            except sa.exc.SQLAlchemyError as exc:
                raise VaultError(f"cannot create vault tables ({type(exc).__name__})") from getattr(
                    exc, "orig", None
                )

    @contextmanager
    def _transaction(self) -> Iterator[_Tx]:
        exc_types = self._sa.exc
        try:
            with self._engine.begin() as conn:
                yield _SQLAlchemyTx(self._sa, conn, self._tables)
        except exc_types.IntegrityError as exc:
            raise _Conflict from getattr(exc, "orig", None)
        except exc_types.SQLAlchemyError as exc:
            # Chain the driver error only: SQLAlchemy's own message includes bound parameters.
            raise VaultError(
                f"SQLAlchemy vault operation failed ({type(exc).__name__})"
            ) from getattr(exc, "orig", None)


_PLACEHOLDERS: dict[str, Callable[[int], str]] = {
    "qmark": lambda i: "?",
    "format": lambda i: "%s",
    "pyformat": lambda i: f"%(p{i})s",
}


class _DBAPITx:
    def __init__(self, cursor: Any, tables: Mapping[str, str], paramstyle: str) -> None:
        self._cursor, self._tables, self._paramstyle = cursor, tables, paramstyle

    def _execute(self, sql: str, params: Sequence[Any]) -> None:
        # Only validated table names and literal column names are interpolated; values are bound.
        placeholder = _PLACEHOLDERS[self._paramstyle]
        sql = sql.format(*(placeholder(i) for i in range(len(params))))
        if self._paramstyle == "pyformat":
            self._cursor.execute(sql, {f"p{i}": value for i, value in enumerate(params)})
        else:
            self._cursor.execute(sql, tuple(params))

    @staticmethod
    def _where(where: Mapping[str, Any]) -> str:
        return " AND ".join(f"{column} = {{}}" for column in where)

    def select(
        self,
        table: str,
        columns: Sequence[str],
        where: Mapping[str, Any],
        order_by: str | None = None,
    ) -> list[Sequence[Any]]:
        sql = f"SELECT {', '.join(columns)} FROM {self._tables[table]}"
        if where:
            sql += f" WHERE {self._where(where)}"
        if order_by is not None:
            sql += f" ORDER BY {order_by}"
        self._execute(sql, list(where.values()))
        return list(self._cursor.fetchall())

    def insert(self, table: str, values: Mapping[str, Any]) -> None:
        marks = ", ".join("{}" for _ in values)
        sql = f"INSERT INTO {self._tables[table]} ({', '.join(values)}) VALUES ({marks})"
        self._execute(sql, list(values.values()))

    def set_nonce(self, nonce: str, where: Mapping[str, Any]) -> int:
        sql = (
            f"UPDATE {self._tables['sessions']} SET nonce = {{}}"
            f" WHERE {self._where(where)} AND nonce IS NULL"
        )
        self._execute(sql, [nonce, *where.values()])
        return int(self._cursor.rowcount)

    def delete(self, table: str, where: Mapping[str, Any]) -> None:
        sql = f"DELETE FROM {self._tables[table]} WHERE {self._where(where)}"
        self._execute(sql, list(where.values()))

    def update(self, table: str, column: str, value: str, where: Mapping[str, Any]) -> None:
        sql = f"UPDATE {self._tables[table]} SET {column} = {{}} WHERE {self._where(where)}"
        self._execute(sql, [value, *where.values()])


class DBAPIVault(_SQLVault):
    """Durable vault on any PEP 249 driver, without SQLAlchemy.

    ``connection_factory`` is called once per operation and must return a connection that is not
    in autocommit mode; the vault commits or rolls back and then closes it.
    """

    def __init__(
        self,
        connection_factory: Callable[[], Any],
        *,
        cipher: Cipher | None = None,
        allow_plaintext: bool = False,
        table_prefix: str = "dbcloak_",
        schema: str | None = None,
        paramstyle: Literal["qmark", "format", "pyformat"] = "qmark",
        create_tables: bool = True,
    ) -> None:
        super().__init__(cipher, allow_plaintext)
        if paramstyle not in _PLACEHOLDERS:
            raise ValueError(f"paramstyle must be one of {sorted(_PLACEHOLDERS)}")
        sessions, tokens = _table_names(table_prefix, schema)
        self._tables = {"sessions": sessions, "tokens": tokens}
        self._paramstyle = paramstyle
        self._connect = connection_factory
        if create_tables:
            statements = vault_ddl(table_prefix=table_prefix, schema=schema).split(";")
            for table, statement in zip((sessions, tokens), statements, strict=False):
                self._create_if_missing(table, statement)

    def _create_if_missing(self, table: str, statement: str) -> None:
        # Probe instead of IF NOT EXISTS, which is not ANSI (and missing on SQL Server).
        with closing(self._connect()) as conn:
            cursor = conn.cursor()
            probe = f"SELECT 1 FROM {table} WHERE 1 = 0"
            try:
                cursor.execute(probe)
                conn.rollback()
                return
            except Exception:
                conn.rollback()
            try:
                cursor.execute(statement)
                conn.commit()
            except Exception as exc:
                conn.rollback()
                try:  # another process may have created it between the probe and the CREATE
                    cursor.execute(probe)
                    conn.rollback()
                except Exception:
                    raise VaultError(f"cannot create vault table {table}") from exc

    @contextmanager
    def _transaction(self) -> Iterator[_Tx]:
        try:
            conn = self._connect()
        except Exception as exc:
            raise VaultError("DB-API vault could not connect") from exc
        with closing(conn):
            try:
                with closing(conn.cursor()) as cursor:
                    yield _DBAPITx(cursor, self._tables, self._paramstyle)
                conn.commit()
            except BaseException as exc:
                conn.rollback()
                if not isinstance(exc, Exception) or isinstance(exc, (VaultError, _Conflict)):
                    raise
                # PEP 249 has no shared base classes, so drivers are matched by class name.
                names = {cls.__name__ for cls in type(exc).__mro__}
                if "IntegrityError" in names:
                    raise _Conflict from exc
                if "DatabaseError" in names or "InterfaceError" in names:
                    raise VaultError("DB-API vault operation failed") from exc
                raise
