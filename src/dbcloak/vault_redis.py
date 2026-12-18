"""A Redis-backed token vault with optional session expiry."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
from collections.abc import Callable, Mapping, Sequence
from functools import partial
from typing import Any

from dbcloak.exceptions import VaultError
from dbcloak.types import Cipher, TokenRecord
from dbcloak.vault import (
    _aad,
    _Item,
    _max_sequences,
    _new_token,
    _PlaintextCipher,
    decode_value,
    encode_value,
)


def _text(value: bytes | str) -> str:
    return value.decode() if isinstance(value, bytes) else value


class RedisVault:
    """Store encrypted records and keyed lookup hashes in Redis.

    A write renews the expiry of all existing keys for the session. The client
    must support WATCH and transactions across the three session keys.

    ``key_prefix`` namespaces keys so one Redis instance can host multiple tenants, but it is
    not an access control: anyone with command access to this Redis instance can read, write or
    delete any key regardless of prefix. Protect the instance itself with Redis ACLs (scoped to
    this vault's key pattern) and TLS in transit.
    """

    def __init__(
        self,
        client: Any,
        *,
        cipher: Cipher | None = None,
        allow_plaintext: bool = False,
        ttl: int | None = None,
        key_prefix: str = "dbcloak",
    ) -> None:
        if cipher is None and not allow_plaintext:
            raise VaultError("RedisVault needs a cipher or allow_plaintext=True")
        if ttl is not None and (isinstance(ttl, bool) or not isinstance(ttl, int) or ttl <= 0):
            raise VaultError("RedisVault ttl must be a positive integer or None")
        self._client = client
        self._cipher: Cipher = cipher if cipher is not None else _PlaintextCipher()
        self._ttl = ttl
        self._key_prefix = key_prefix

    def _keys(self, tenant_id: str | None, session_id: str) -> tuple[str, str, str]:
        tenant_hash = hashlib.sha256(_aad(tenant_id)).hexdigest()
        session_hash = hashlib.sha256(_aad(session_id)).hexdigest()
        prefix = f"{self._key_prefix}:{tenant_hash}:{session_hash}"
        return f"{prefix}:meta", f"{prefix}:lookup", f"{prefix}:tokens"

    def _seal(self, payload: bytes, aad: bytes) -> str:
        return base64.b64encode(self._cipher.encrypt(payload, associated_data=aad)).decode("ascii")

    def _open(self, payload: bytes | str, aad: bytes) -> bytes:
        try:
            return self._cipher.decrypt(
                base64.b64decode(payload, validate=True), associated_data=aad
            )
        except Exception as exc:
            raise VaultError("vault record failed decryption or authentication") from exc

    def _expire(self, pipe: Any, keys: tuple[str, str, str]) -> None:
        if self._ttl is not None:
            for key in keys:
                pipe.expire(key, self._ttl)

    def get_or_create_nonce(
        self, *, session_id: str, tenant_id: str | None, nonce_factory: Callable[[], str]
    ) -> str:
        keys = self._keys(tenant_id, session_id)
        meta, _, _ = keys

        def write(pipe: Any) -> str:
            existing = pipe.hget(meta, "nonce")
            if existing is not None:
                return _text(existing)
            nonce = nonce_factory()
            pipe.multi()
            pipe.hset(meta, "nonce", nonce)
            self._expire(pipe, keys)
            return nonce

        result: str = self._client.transaction(write, *keys, value_from_callable=True)
        return result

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
        if not items:
            return {}
        keys = self._keys(tenant_id, session_id)
        meta, lookup, tokens = keys
        lookup_aad = _aad(tenant_id, session_id, "lookup_key")
        payloads: dict[tuple[str, str], bytes] = {}
        for namespace, canonical_key, raw_value, value_type, metadata in items:
            codec, encoded = encode_value(raw_value)
            payloads.setdefault(
                (namespace, canonical_key),
                json.dumps(
                    {
                        "namespace": namespace,
                        "value_type": value_type,
                        "codec": codec,
                        "value": encoded,
                        "metadata": dict(metadata or {}),
                    },
                    ensure_ascii=False,
                ).encode(),
            )

        def write(pipe: Any) -> dict[tuple[str, str], str]:
            sealed_key = pipe.hget(meta, "lookup_key")
            if sealed_key is None:
                lookup_key = secrets.token_bytes(32)
            else:
                lookup_key = self._open(sealed_key, lookup_aad)
                if len(lookup_key) != 32:
                    raise VaultError("invalid vault lookup key")
            fields = {
                hmac.digest(lookup_key, _aad(*item), "sha256").hex(): item for item in payloads
            }
            found: dict[tuple[str, str], str] = {}
            missing: dict[str, tuple[str, str]] = {}
            for (field, item), existing in zip(
                fields.items(), pipe.hmget(lookup, list(fields)), strict=True
            ):
                if existing is None:
                    missing[field] = item
                else:
                    found[item] = _text(existing)
            if not missing:
                return found

            used: set[str] = set()
            issued: list[str] = []
            for namespace, _ in missing.values():
                token = _new_token(partial(token_factory, namespace), used.__contains__)
                used.add(token)
                issued.append(token)
            clashes = [value is not None for value in pipe.hmget(tokens, issued)]
            if any(clashes):
                taken = {_text(token) for token in pipe.hkeys(tokens)}
                for i, (namespace, _) in enumerate(missing.values()):
                    if clashes[i]:
                        issued[i] = _new_token(
                            partial(token_factory, namespace), lambda t: t in used or t in taken
                        )
                        used.add(issued[i])

            created = dict(zip(missing.values(), issued, strict=True))
            sealed = {
                token: self._seal(payloads[item], _aad(tenant_id, session_id, token))
                for item, token in created.items()
            }
            pipe.multi()
            if sealed_key is None:
                pipe.hset(meta, "lookup_key", self._seal(lookup_key, lookup_aad))
            pipe.hset(lookup, mapping=dict(zip(missing, issued, strict=True)))
            pipe.hset(tokens, mapping=sealed)
            self._expire(pipe, keys)
            return {**found, **created}

        result: dict[tuple[str, str], str] = self._client.transaction(
            write, *keys, value_from_callable=True
        )
        return result

    def _record(
        self, tenant_id: str | None, session_id: str, token: str, ciphertext: bytes | str
    ) -> TokenRecord:
        payload = self._open(ciphertext, _aad(tenant_id, session_id, token))
        try:
            data = json.loads(payload)
            return TokenRecord(
                token,
                data["namespace"],
                decode_value(data["codec"], data["value"]),
                data["value_type"],
                data["metadata"],
            )
        except (ValueError, TypeError, KeyError) as exc:
            raise VaultError("invalid vault record payload") from exc

    def resolve_token(
        self, *, session_id: str, tenant_id: str | None, token: str
    ) -> TokenRecord | None:
        _, _, tokens = self._keys(tenant_id, session_id)
        ciphertext = self._client.hget(tokens, token)
        if ciphertext is None:
            return None
        return self._record(tenant_id, session_id, token, ciphertext)

    def resolve_tokens(
        self, *, session_id: str, tenant_id: str | None, tokens: Sequence[str]
    ) -> dict[str, TokenRecord]:
        unique = list(dict.fromkeys(tokens))
        if not unique:
            return {}
        _, _, key = self._keys(tenant_id, session_id)
        return {
            token: self._record(tenant_id, session_id, token, ciphertext)
            for token, ciphertext in zip(unique, self._client.hmget(key, unique), strict=True)
            if ciphertext is not None
        }

    def max_sequences(self, *, session_id: str, tenant_id: str | None) -> dict[str, int]:
        _, _, key = self._keys(tenant_id, session_id)
        return _max_sequences(_text(token) for token in self._client.hkeys(key))

    def list_records(self, *, session_id: str, tenant_id: str | None) -> list[TokenRecord]:
        _, _, tokens = self._keys(tenant_id, session_id)
        return [
            self._record(tenant_id, session_id, _text(token), ciphertext)
            for token, ciphertext in self._client.hgetall(tokens).items()
        ]

    def clear_session(self, *, session_id: str, tenant_id: str | None) -> None:
        self._client.delete(*self._keys(tenant_id, session_id))

    def forget_value(self, *, tenant_id: str | None, namespace: str, raw_value: Any) -> int:
        raise NotImplementedError(
            "RedisVault does not maintain a cross-session reverse index; "
            "use clear_session() or TTL expiry."
        )
