import json
import sqlite3
from contextlib import closing

import pytest
from cryptography.fernet import Fernet

from dbcloak import (
    FernetCipher,
    Masker,
    Policy,
    SQLiteVault,
    TokenResolutionError,
    UnauthorizedUnmaskError,
    VaultError,
)
from dbcloak import transforms as t

EMAIL = "person@example.test"


@pytest.fixture
def streaming_example():
    session = Masker(Policy({"users": {"name": t.token("user")}})).session()

    def token_for(name):
        return session.mask({"name": name}, source="users").to_dicts()[0]["name"]

    plain = token_for("Alice")
    containing_token = token_for(f"raw {plain}")
    message = f"before [[fake {plain}{containing_token} after"
    expected = f"before [[fake Aliceraw {plain} after"
    return session, message, expected


def chunkings(message):
    for offset in range(len(message) + 1):
        yield [message[:offset], message[offset:]]
    yield list(message)


def test_unmask_stream_at_every_boundary(streaming_example):
    session, message, expected = streaming_example
    for chunks in chunkings(message):
        assert "".join(session.unmask_stream(chunks)) == expected, chunks
    false_start = "[[" + "a" * 4096
    assert "".join(session.unmask_stream(iter(false_start))) == false_start


async def test_aunmask_stream_at_every_boundary(streaming_example):
    session, message, expected = streaming_example

    async def chunks_from(parts):
        for part in parts:
            yield part

    for chunks in chunkings(message):
        assert "".join([part async for part in session.aunmask_stream(chunks_from(chunks))]) == (
            expected
        ), chunks
    false_start = "[[" + "a" * 4096
    assert (
        "".join([part async for part in session.aunmask_stream(chunks_from(false_start))])
        == false_start
    )


def test_persistent_chat_history_permissions_tenant_isolation_and_tampering(tmp_path):
    path = tmp_path / "vault.sqlite3"
    history = tmp_path / "history.txt"
    cipher = FernetCipher(Fernet.generate_key())
    policy = Policy({"users": {"email": t.token("email")}})
    scope = {"session_id": "chat", "tenant_id": "tenant-a"}

    with closing(SQLiteVault(path, cipher=cipher)) as vault:
        with Masker(policy, vault=vault).session(**scope) as session:
            token = session.mask({"email": EMAIL}, source="users").to_dicts()[0]["email"]
            history.write_text(f"Contact {token}", encoding="utf-8")
    replay = history.read_text(encoding="utf-8")
    assert replay == f"Contact {token}"
    assert EMAIL not in replay

    def permission_for(role):
        return lambda namespace, metadata: (
            role == "admin" and namespace == "email" and metadata["field"] == "email"
        )

    with closing(SQLiteVault(path, cipher=cipher)) as vault:
        masker = Masker(policy, vault=vault)
        with masker.session(**scope, actor_id="admin") as session:
            assert session.unmask(replay, can_unmask=permission_for("admin")) == f"Contact {EMAIL}"
        with masker.session(**scope, actor_id="support") as session:
            assert session.unmask(replay, can_unmask=permission_for("support")) == replay
            assert (
                session.unmask(
                    replay, can_unmask=permission_for("support"), denied_placeholder="[redacted]"
                )
                == "Contact [redacted]"
            )
        with masker.session(session_id="chat", tenant_id="tenant-b", actor_id="admin") as session:
            assert session.unmask(replay, can_unmask=permission_for("admin")) == replay
            with pytest.raises(TokenResolutionError, match="unknown token"):
                session.unmask_args({"email": token}, allow={"email": "email"})

    with closing(sqlite3.connect(path)) as db, db:
        assert (
            db.execute(
                "UPDATE dbcloak_tokens SET payload = ? "
                "WHERE tenant = ? AND session = ? AND token = ?",
                (b"corrupted", json.dumps(scope["tenant_id"]), scope["session_id"], token),
            ).rowcount
            == 1
        )
    with closing(SQLiteVault(path, cipher=cipher)) as vault:
        with Masker(policy, vault=vault).session(**scope) as session:
            with pytest.raises(VaultError):
                session.unmask(replay, can_unmask=permission_for("admin"))


def test_unmask_args_enforces_argument_namespace_and_permission():
    policy = Policy({"users": {"id": t.token("user"), "email": t.token("email")}})
    session = Masker(policy).session()
    [tokens] = session.mask({"id": 42, "email": EMAIL}, source="users").to_dicts()
    allow = {"id": "user", "email": "email"}
    restored = session.unmask_args(tokens, allow=allow)
    assert restored == {"id": 42, "email": EMAIL}
    assert type(restored["id"]) is int
    assert type(restored["email"]) is str
    with pytest.raises(TokenResolutionError, match="accepts 'user' tokens"):
        session.unmask_args({"id": f"Use {tokens['email']} instead"}, allow=allow)
    with pytest.raises(TokenResolutionError, match="not allowed"):
        session.unmask_args({"notes": {"value": tokens["email"]}}, allow=allow)
    with pytest.raises(UnauthorizedUnmaskError, match="not permitted"):
        session.unmask_args(tokens, allow=allow, can_unmask=lambda ns, _: ns == "user")


def test_leak_guard_masks_copied_values_and_preserves_words_and_numbers():
    row = {
        "email": EMAIL,
        "phone": "+1-202-555-0117",
        "name": "Morgan Reed",
        "short_id": 1,
        "nickname": "Al",
        "notes": f"Call Morgan Reed at +1-202-555-0117 or {EMAIL}. Alice joined in 2021.",
    }
    rules = {
        key: t.token(key, leak_guard=True)
        for key in ("email", "phone", "name", "short_id", "nickname")
    }
    rules["notes"] = t.keep()
    session = Masker(Policy({"people": rules}), leak_guard=True).session()
    batch = session.mask(row, source="people")
    [masked] = batch.to_dicts()
    assert masked["notes"] == (
        f"Call {masked['name']} at {masked['phone']} or {masked['email']}. Alice joined in 2021."
    )
    assert batch.audit.leak_guard_hits == 3
    assert session.unmask(masked["notes"]) == row["notes"]
