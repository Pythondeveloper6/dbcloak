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
from contextlib import AbstractContextManager, closing, contextmanager, nullcontext
from datetime import timedelta
from functools import partial
from threading import RLock
from typing import Any, Literal, Protocol, TypeVar

from dbcloak.exceptions import VaultError
from dbcloak.types import Cipher, TokenRecord
from dbcloak.vault import (
    _aad,
    _Item,
    _max_sequences,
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
_IN_CHUNK = 500  # stays under SQL Server's 2100 and older SQLite's 999 bound parameters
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

    def select_in(
        self,
        table: str,
        columns: Sequence[str],
        where: Mapping[str, Any],
        column: str,
        values: Sequence[Any],
    ) -> list[Sequence[Any]]:
        """``select`` with an extra ``column IN (values)``, one statement per ``_IN_CHUNK``."""
        ...

    def insert(self, table: str, values: Mapping[str, Any]) -> None: ...

    def insert_many(self, table: str, rows: Sequence[Mapping[str, Any]]) -> None: ...

    def touch(self, now: float, where: Mapping[str, Any]) -> None: ...

    def purge(self, cutoff: float, use_last_used: bool) -> int:
        """Delete sessions older than ``cutoff`` and their tokens; return the session count."""
        ...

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
        self._lock: AbstractContextManager[Any] = RLock()
        self._cipher: Cipher = cipher if cipher is not None else _PlaintextCipher()
        # None until the sessions table has been seen; 0.2 tables have no last_used_at column.
        self._last_used: bool | None = None

    def _transaction(self) -> AbstractContextManager[_Tx]:
        raise NotImplementedError

    def _probe(self, column: str) -> bool:
        """Whether ``SELECT column FROM sessions`` runs, in a transaction of its own."""
        try:
            with self._transaction() as tx:
                tx.select("sessions", (column,), {"tenant": ""})
        except (VaultError, _Conflict):
            return False
        return True

    def _has_last_used(self) -> bool:
        if self._last_used is None:
            with self._lock:
                if self._probe("last_used_at"):
                    self._last_used = True
                elif self._probe("created_at"):
                    self._last_used = False
                # Neither: no table (or no database) yet. Ask again next time.
        return bool(self._last_used)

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

    def _session_row(
        self, tx: _Tx, tenant: str, session: str, last_used: bool
    ) -> tuple[str | None, bytes, bool]:
        """Return (nonce, plaintext lookup key, created), creating the session row if needed."""
        scope = _scope(tenant, session)
        aad = _record_aad(scope["tenant"], scope["session"], "lookup_key")
        rows = tx.select("sessions", ("nonce", "lookup_key"), scope)
        if rows:
            nonce, stored = rows[0]
            if not stored.startswith(_AAD_VERSION):
                aad = _aad(tenant, session, "lookup_key")
            return nonce, self._decrypt(stored, aad), False
        key = secrets.token_bytes(32)
        now = time.time()
        tx.insert(
            "sessions",
            {
                **scope,
                "lookup_key": _seal(self._cipher, key, aad),
                "created_at": now,
                **({"last_used_at": now} if last_used else {}),
            },
        )
        return None, key, True

    def get_or_create_nonce(
        self, *, session_id: str, tenant_id: str | None, nonce_factory: Callable[[], str]
    ) -> str:
        tenant = json.dumps(tenant_id)
        last_used = self._has_last_used()

        def operation(tx: _Tx) -> str:
            nonce, _, _ = self._session_row(tx, tenant, session_id, last_used)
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
        """Return ``{(namespace, canonical_key): token}``, creating missing tokens in one batch.

        ``token_factory`` is called with the namespace of each token to issue.
        """
        if not items:
            return {}
        tenant = json.dumps(tenant_id)
        scope = _scope(tenant, session_id)
        payloads: dict[tuple[str, str], bytes] = {}
        for namespace, canonical_key, raw_value, value_type, metadata in items:
            encoded_type, encoded = encode_value(raw_value)
            payloads.setdefault(
                (namespace, canonical_key),
                json.dumps(
                    {
                        "namespace": namespace,
                        "value_type": value_type,
                        "codec": encoded_type,
                        "value": encoded,
                        "metadata": dict(metadata or {}),
                    },
                    ensure_ascii=False,
                ).encode(),
            )
        last_used = self._has_last_used()

        def operation(tx: _Tx) -> dict[tuple[str, str], str]:
            if last_used:
                # First statement on purpose: it locks an existing session row against purge
                # and other writers before anything is read.
                tx.touch(time.time(), scope)
            _, key, created = self._session_row(tx, tenant, session_id, last_used)
            lookups = {hmac.digest(key, _aad(*item), "sha256").hex(): item for item in payloads}
            found: dict[tuple[str, str], str] = {}
            if not created:
                rows = tx.select_in("tokens", ("lookup", "token"), scope, "lookup", list(lookups))
                found = {lookups[lookup]: str(token) for lookup, token in rows}
            missing = {lookup: item for lookup, item in lookups.items() if item not in found}
            if not missing:
                return found
            tokens = self._issue(
                tx, scope, [item[0] for item in missing.values()], token_factory, check=not created
            )
            now = time.time()
            tx.insert_many(
                "tokens",
                [
                    {
                        **scope,
                        "lookup": lookup,
                        "token_hash": _digest(token),
                        "token": token,
                        "payload": _seal(
                            self._cipher,
                            payloads[item],
                            _record_aad(scope["tenant"], scope["session"], "payload", token),
                        ),
                        "created_at": now,
                    }
                    for (lookup, item), token in zip(missing.items(), tokens, strict=True)
                ],
            )
            return {**found, **dict(zip(missing.values(), tokens, strict=True))}

        return self._run(operation)

    @staticmethod
    def _issue(
        tx: _Tx,
        scope: Mapping[str, str],
        namespaces: Sequence[str],
        token_factory: Callable[[str], str],
        check: bool,
    ) -> list[str]:
        """One unused token per namespace, in at most two statements however many are taken."""
        used: set[str] = set()
        tokens: list[str] = []
        for namespace in namespaces:
            token = _new_token(partial(token_factory, namespace), used.__contains__)
            used.add(token)
            tokens.append(token)
        if not check:
            return tokens
        hashes = [_digest(token) for token in tokens]
        taken = {
            row[0] for row in tx.select_in("tokens", ("token_hash",), scope, "token_hash", hashes)
        }
        if taken:
            taken = {row[0] for row in tx.select("tokens", ("token_hash",), scope)}
            for i, namespace in enumerate(namespaces):
                if hashes[i] in taken:
                    tokens[i] = _new_token(
                        partial(token_factory, namespace),
                        lambda t: t in used or _digest(t) in taken,
                    )
                    used.add(tokens[i])
        return tokens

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

    def resolve_tokens(
        self, *, session_id: str, tenant_id: str | None, tokens: Sequence[str]
    ) -> dict[str, TokenRecord]:
        """Records for the ``tokens`` that exist in this session, keyed by token."""
        if not tokens:
            return {}
        tenant = json.dumps(tenant_id)
        scope = _scope(tenant, session_id)
        by_hash = {_digest(token): token for token in tokens}

        def operation(tx: _Tx) -> dict[str, TokenRecord]:
            rows = tx.select_in(
                "tokens", ("token_hash", "payload"), scope, "token_hash", list(by_hash)
            )
            return {
                by_hash[token_hash]: self._record(tenant, session_id, by_hash[token_hash], stored)
                for token_hash, stored in rows
            }

        return self._run(operation)

    def max_sequences(self, *, session_id: str, tenant_id: str | None) -> dict[str, int]:
        """Highest issued sequence number per namespace, in one query."""
        scope = _scope(json.dumps(tenant_id), session_id)
        return self._run(
            lambda tx: _max_sequences(str(row[0]) for row in tx.select("tokens", ("token",), scope))
        )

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

    def purge(
        self,
        *,
        older_than: timedelta | float,
        by: Literal["last_used_at", "created_at"] = "last_used_at",
    ) -> int:
        """Delete expired sessions and their tokens, returning the deleted session count.

        ``by="last_used_at"`` measures from the last token write (reads do not count) and falls
        back to ``created_at`` for rows, or whole tables, that have no ``last_used_at``.
        """
        seconds = older_than.total_seconds() if isinstance(older_than, timedelta) else older_than
        if not isinstance(seconds, (int, float)) or not math.isfinite(seconds) or seconds < 0:
            raise ValueError("older_than must be a finite, nonnegative duration")
        if by not in ("last_used_at", "created_at"):
            raise ValueError("by must be 'last_used_at' or 'created_at'")
        cutoff = time.time() - seconds
        use_last_used = by == "last_used_at" and self._has_last_used()
        return self._run(lambda tx: tx.purge(cutoff, use_last_used))

    def forget_value(self, *, tenant_id: str | None, namespace: str, raw_value: Any) -> int:
        """Delete records for ``(tenant_id, namespace, raw_value)`` across the tenant's sessions.

        Records are encrypted per-session, so this scans and decrypts every token row owned by
        the tenant (O(N) in that tenant's token count) inside one transaction. Legacy records
        from before the AAD version prefix cannot be decrypted without their original session id
        and are left untouched.
        """
        tenant = json.dumps(tenant_id)
        tenant_hash = _digest(tenant)

        def matches(session_hash: str, token: str, stored: str) -> bool:
            if not stored.startswith(_AAD_VERSION):
                return False
            aad = _record_aad(tenant_hash, session_hash, "payload", token)
            data = json.loads(self._decrypt(stored, aad))
            if data["namespace"] != namespace:
                return False
            return bool(decode_value(data["codec"], data["value"]) == raw_value)

        def operation(tx: _Tx) -> int:
            rows = tx.select(
                "tokens", ("session", "token_hash", "token", "payload"), {"tenant": tenant_hash}
            )
            removed = 0
            for session_hash, token_hash, token, payload in rows:
                if matches(session_hash, token, payload):
                    tx.delete(
                        "tokens",
                        {"tenant": tenant_hash, "session": session_hash, "token_hash": token_hash},
                    )
                    removed += 1
            return removed

        return self._run(operation)

    def rewrap(self, new_cipher: Cipher, *, batch_size: int = 500) -> int:
        """Rotate ciphertexts and return the number of sessions and tokens re-encrypted.

        Runs in one transaction, reading and re-encrypting ``batch_size`` ciphertexts at a time.
        Pause other users of the vault during rotation and reopen them with the new cipher.
        Legacy records require original IDs to reconstruct their associated data and cause
        rotation to fail atomically.
        """
        if isinstance(batch_size, bool) or not isinstance(batch_size, int) or batch_size <= 0:
            raise ValueError("batch_size must be a positive integer")

        def operation(tx: _Tx) -> int:
            count = 0
            for table, column, key_columns, extra in (
                ("sessions", "lookup_key", ("tenant", "session"), ()),
                ("tokens", "payload", ("tenant", "session", "lookup"), ("token",)),
            ):
                # shortcut: primary keys are read up front because LIMIT is not portable across
                # DB-API drivers; switch to keyset pagination if the keys alone outgrow memory.
                keys = [tuple(row) for row in tx.select(table, key_columns, {})]
                for start in range(0, len(keys), batch_size):
                    batch = set(keys[start : start + batch_size])
                    rows = tx.select_in(
                        table,
                        (*key_columns, column, *extra),
                        {},
                        key_columns[-1],
                        list({key[-1] for key in batch}),
                    )
                    for row in rows:
                        key = tuple(row[: len(key_columns)])
                        if key not in batch:
                            continue
                        stored = row[len(key_columns)]
                        if not stored.startswith(_AAD_VERSION):
                            raise VaultError(
                                "cannot rewrap legacy vault records without original IDs"
                            )
                        aad = _record_aad(key[0], key[1], column, row[-1] if extra else "")
                        tx.update(
                            table,
                            column,
                            _seal(new_cipher, self._decrypt(stored, aad), aad),
                            dict(zip(key_columns, key, strict=True)),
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

    def select_in(
        self,
        table: str,
        columns: Sequence[str],
        where: Mapping[str, Any],
        column: str,
        values: Sequence[Any],
    ) -> list[Sequence[Any]]:
        t = self._tables[table]
        query = self._sa.select(*(t.c[c] for c in columns)).where(*self._where(t, where))
        rows: list[Sequence[Any]] = []
        for start in range(0, len(values), _IN_CHUNK):
            chunk = values[start : start + _IN_CHUNK]
            result = self._conn.execute(query.where(t.c[column].in_(chunk)))
            rows += (tuple(row) for row in result)
        return rows

    def insert(self, table: str, values: Mapping[str, Any]) -> None:
        self._conn.execute(self._tables[table].insert().values(**values))

    def insert_many(self, table: str, rows: Sequence[Mapping[str, Any]]) -> None:
        self._conn.execute(self._tables[table].insert(), list(rows))

    def touch(self, now: float, where: Mapping[str, Any]) -> None:
        t = self._tables["sessions"]
        self._conn.execute(t.update().where(*self._where(t, where)).values(last_used_at=now))

    def purge(self, cutoff: float, use_last_used: bool) -> int:
        s, t = self._tables["sessions"], self._tables["tokens"]
        age = self._sa.func.coalesce(s.c.last_used_at, s.c.created_at)
        expired = (age if use_last_used else s.c.created_at) < cutoff
        owned = self._sa.exists().where(
            s.c.tenant == t.c.tenant, s.c.session == t.c.session, expired
        )
        self._conn.execute(t.delete().where(owned))
        return int(self._conn.execute(s.delete().where(expired)).rowcount)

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

    Every operation runs in its own transaction from ``engine.begin()``, so threads are limited
    only by the engine's pool (a ``StaticPool`` shares one connection and is serialized). The
    engine stays owned by the caller.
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
        if not isinstance(getattr(engine, "pool", None), sa.pool.StaticPool):
            self._lock = nullcontext()
        self._sa: Any = sa
        self._engine = engine
        metadata = sa.MetaData(schema=schema)

        def key(name: str) -> Any:
            return sa.Column(name, sa.String(64), primary_key=True)

        def text(name: str) -> Any:
            return sa.Column(name, sa.Text().with_variant(LONGTEXT(), "mysql"), nullable=False)

        def created_at() -> Any:
            return sa.Column("created_at", sa.Double(), nullable=False)

        def last_used_at() -> Any:
            return sa.Column("last_used_at", sa.Double(), nullable=True)

        self._tables = {
            "sessions": sa.Table(
                f"{table_prefix}sessions",
                metadata,
                key("tenant"),
                key("session"),
                sa.Column("nonce", sa.String(255)),
                text("lookup_key"),
                created_at(),
                last_used_at(),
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
            self._has_last_used()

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

    def _sql(self, sql: str, count: int) -> str:
        # Only validated table names and literal column names are interpolated; values are bound.
        placeholder = _PLACEHOLDERS[self._paramstyle]
        return sql.format(*(placeholder(i) for i in range(count)))

    def _params(self, params: Sequence[Any]) -> Any:
        if self._paramstyle == "pyformat":
            return {f"p{i}": value for i, value in enumerate(params)}
        return tuple(params)

    def _execute(self, sql: str, params: Sequence[Any]) -> None:
        self._cursor.execute(self._sql(sql, len(params)), self._params(params))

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

    def select_in(
        self,
        table: str,
        columns: Sequence[str],
        where: Mapping[str, Any],
        column: str,
        values: Sequence[Any],
    ) -> list[Sequence[Any]]:
        rows: list[Sequence[Any]] = []
        for start in range(0, len(values), _IN_CHUNK):
            chunk = values[start : start + _IN_CHUNK]
            conditions = [self._where(where)] if where else []
            conditions.append(f"{column} IN ({', '.join('{}' for _ in chunk)})")
            sql = (
                f"SELECT {', '.join(columns)} FROM {self._tables[table]}"
                f" WHERE {' AND '.join(conditions)}"
            )
            self._execute(sql, [*where.values(), *chunk])
            rows += self._cursor.fetchall()
        return rows

    def _insert_sql(self, table: str, columns: Sequence[str]) -> str:
        marks = ", ".join("{}" for _ in columns)
        sql = f"INSERT INTO {self._tables[table]} ({', '.join(columns)}) VALUES ({marks})"
        return self._sql(sql, len(columns))

    def insert(self, table: str, values: Mapping[str, Any]) -> None:
        self._cursor.execute(
            self._insert_sql(table, list(values)), self._params(list(values.values()))
        )

    def insert_many(self, table: str, rows: Sequence[Mapping[str, Any]]) -> None:
        self._cursor.executemany(
            self._insert_sql(table, list(rows[0])),
            [self._params(list(row.values())) for row in rows],
        )

    def touch(self, now: float, where: Mapping[str, Any]) -> None:
        sql = (
            f"UPDATE {self._tables['sessions']} SET last_used_at = {{}} WHERE {self._where(where)}"
        )
        self._execute(sql, [now, *where.values()])

    def purge(self, cutoff: float, use_last_used: bool) -> int:
        s, t = self._tables["sessions"], self._tables["tokens"]
        age = f"COALESCE({s}.last_used_at, {s}.created_at)" if use_last_used else f"{s}.created_at"
        self._execute(
            f"DELETE FROM {t} WHERE EXISTS (SELECT 1 FROM {s} WHERE {s}.tenant = {t}.tenant"
            f" AND {s}.session = {t}.session AND {age} < {{}})",
            [cutoff],
        )
        self._execute(f"DELETE FROM {s} WHERE {age} < {{}}", [cutoff])
        return max(int(self._cursor.rowcount), 0)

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
            self._has_last_used()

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
