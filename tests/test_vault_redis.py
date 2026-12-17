"""Tests for the Redis token vault."""

import time
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import fakeredis
import pytest
from cryptography.fernet import Fernet

from dbcloak import Masker, Policy, VaultError, transforms
from dbcloak.vault import FernetCipher
from dbcloak.vault_redis import RedisVault

SCOPE = {"session_id": "private-session", "tenant_id": "private-tenant"}
EMAIL = "private@example.test"


@pytest.fixture(params=[False, True])
def client(request):
    return fakeredis.FakeRedis(decode_responses=request.param)


@pytest.fixture
def cipher():
    return FernetCipher(Fernet.generate_key())


@pytest.fixture
def vault(client, cipher):
    return RedisVault(client, cipher=cipher)


def _mask(vault, **scope):
    policy = Policy({"customers": {"email": transforms.token("email")}})
    session = Masker(policy, vault=vault).session(**scope)
    token = session.mask([{"email": EMAIL}], source="customers").to_dicts()[0]["email"]
    return session, token


def test_encrypted_round_trip(client, cipher, vault):
    session, token = _mask(vault, **SCOPE)
    assert token != EMAIL
    assert session.unmask(token) == EMAIL
    resumed, repeated = _mask(RedisVault(client, cipher=cipher), **SCOPE)
    assert repeated == token
    assert resumed.unmask(token) == EMAIL
    records = vault.list_records(**SCOPE)
    assert [(record.token, record.raw_value) for record in records] == [(token, EMAIL)]
    assert len(client.keys()) == 3
    for key in client.keys():
        contents = repr((key, client.hgetall(key)))
        for private_value in (EMAIL, *SCOPE.values()):
            assert private_value not in contents


def test_requires_explicit_plaintext_opt_in(client):
    with pytest.raises(VaultError, match="needs a cipher"):
        RedisVault(client, allow_plaintext=False)
    session, token = _mask(RedisVault(client, allow_plaintext=True), **SCOPE)
    assert session.unmask(token) == EMAIL


@pytest.mark.parametrize("ttl", [0, -1, True, 1.5, "10"])
def test_invalid_ttl(client, cipher, ttl):
    with pytest.raises(VaultError, match="positive integer"):
        RedisVault(client, cipher=cipher, ttl=ttl)


def test_expiry(client, cipher):
    vault = RedisVault(client, cipher=cipher, ttl=1)
    _, token = _mask(vault, **SCOPE)
    keys = client.keys()
    assert len(keys) == 3
    assert all(0 < client.pttl(key) <= 1_000 for key in keys)
    time.sleep(1.05)
    assert vault.resolve_token(**SCOPE, token=token) is None
    assert vault.list_records(**SCOPE) == []
    assert not client.keys()


def test_cross_tenant_isolation_and_ciphertext_binding(client, vault):
    _, token = _mask(vault, **SCOPE)
    other = dict(SCOPE, tenant_id="other-tenant")
    assert vault.resolve_token(**other, token=token) is None
    _, _, origin = vault._keys(SCOPE["tenant_id"], SCOPE["session_id"])
    _, _, destination = vault._keys(other["tenant_id"], other["session_id"])
    ciphertext = client.hget(origin, token)
    client.hset(destination, token, ciphertext)
    client.hset(origin, "different-token", ciphertext)
    with pytest.raises(VaultError, match="authentication"):
        vault.resolve_token(**other, token=token)
    with pytest.raises(VaultError, match="authentication"):
        vault.resolve_token(**SCOPE, token="different-token")


@pytest.mark.parametrize("payload", ["%%%", "YWJj"])
def test_corrupted_ciphertext(client, vault, payload):
    _, token = _mask(vault, **SCOPE)
    _, _, tokens = vault._keys(SCOPE["tenant_id"], SCOPE["session_id"])
    client.hset(tokens, token, payload)
    with pytest.raises(VaultError, match="authentication"):
        vault.resolve_token(**SCOPE, token=token)
    with pytest.raises(VaultError, match="authentication"):
        vault.list_records(**SCOPE)


def test_clear_session(client, vault):
    _, token = _mask(vault, **SCOPE)
    other = dict(SCOPE, session_id="other-session")
    _, other_token = _mask(vault, **other)
    vault.clear_session(**SCOPE)
    assert len(client.keys()) == 3
    assert vault.resolve_token(**SCOPE, token=token) is None
    assert vault.resolve_token(**other, token=other_token).raw_value == EMAIL


def test_concurrent_creators_converge(client, cipher, vault):
    barrier = Barrier(2)

    def create(candidate):
        def token_factory():
            barrier.wait(timeout=5)
            return candidate

        return RedisVault(client, cipher=cipher).get_or_create_token(
            **SCOPE,
            namespace="email",
            canonical_key=EMAIL,
            raw_value=EMAIL,
            value_type="str",
            token_factory=token_factory,
        )

    with ThreadPoolExecutor(max_workers=2) as executor:
        first, second = executor.map(create, ["first", "second"])

    assert first == second
    assert [record.token for record in vault.list_records(**SCOPE)] == [first]


def _items(count):
    return [("email", f"k{i}", f"v{i}", "str", None) for i in range(count)]


def _factory(start=1):
    counter = iter(range(start, 10_000))
    return lambda namespace: f"[[{namespace}-abcd-{next(counter)}]]"


def test_batch_round_trip_in_few_round_trips(client, vault, monkeypatch):
    calls = []
    pipeline_cls = type(client.pipeline())
    original = pipeline_cls.immediate_execute_command

    def counted(self, *args, **kwargs):
        calls.append(args[0])
        return original(self, *args, **kwargs)

    monkeypatch.setattr(pipeline_cls, "immediate_execute_command", counted)
    created = vault.get_or_create_tokens(**SCOPE, items=_items(100), token_factory=_factory())
    assert len(set(created.values())) == 100
    # WATCH, HGET lookup key, HMGET lookups, HMGET clash check; writes go in one MULTI/EXEC.
    assert len(calls) <= 5
    again = vault.get_or_create_tokens(
        **SCOPE, items=_items(100), token_factory=lambda _: pytest.fail("issued")
    )
    assert again == created
    records = vault.resolve_tokens(**SCOPE, tokens=[*created.values(), "[[email-abcd-999]]"])
    assert {t: r.raw_value for t, r in records.items()} == {
        created["email", f"k{i}"]: f"v{i}" for i in range(100)
    }
    assert vault.max_sequences(**SCOPE) == {"email": 100}


def test_batch_skips_taken_tokens(vault):
    vault.get_or_create_tokens(**SCOPE, items=_items(3), token_factory=_factory())
    grown = vault.get_or_create_tokens(**SCOPE, items=_items(6), token_factory=_factory())
    assert len(set(grown.values())) == 6
    assert len(vault.list_records(**SCOPE)) == 6


def test_empty_batches(vault):
    assert vault.get_or_create_tokens(**SCOPE, items=[], token_factory=_factory()) == {}
    assert vault.resolve_tokens(**SCOPE, tokens=[]) == {}
    assert vault.max_sequences(**SCOPE) == {}
