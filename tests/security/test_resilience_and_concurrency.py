"""T30–T35: concurrent scopes and failure paths."""

import asyncio
from concurrent.futures import ThreadPoolExecutor

import pytest

from dbcloak import Masker, MemoryVault, Policy, SQLiteVault
from dbcloak import transforms as t
from dbcloak.exceptions import UnauthorizedUnmaskError
from dbcloak.tools import ToolArgPolicy, ToolContext, guard_tool_args

from .conftest import ALPHA, SECRET


def _masker(vault=None):
    return Masker(
        Policy({"users": {"email": t.token("email"), "label": t.keep()}}), vault=vault, strict=True
    )


def _one(masker, i, fake_llm):
    raw = f"CANARY_USER_{i:02d}@example.invalid"
    scope = masker.session(session_id=f"session-{i}", tenant_id=f"tenant-{i}")
    row = scope.mask([{"email": raw, "label": "public"}], source="users").to_dicts()[0]
    fake_llm(row)
    return scope, row, raw


def test_t30_threads_and_async_tasks_have_isolated_contexts(fake_llm):
    masker = _masker()
    with ThreadPoolExecutor(max_workers=10) as pool:
        threaded = list(pool.map(lambda i: _one(masker, i, fake_llm), range(10)))

    async def run():
        async def task(i):
            await asyncio.sleep(0)
            return _one(masker, i, fake_llm)

        return await asyncio.gather(*(task(i) for i in range(10, 20)))

    results = threaded + asyncio.run(run())
    for i, (scope, row, raw) in enumerate(results):
        assert scope.unmask(row["email"]) == raw
        assert scope._lookup(results[(i + 1) % 20][1]["email"]) is None
        assert row["label"] == "public"
    assert all(raw not in repr(fake_llm.recorded_payloads) for _, _, raw in results)


def test_t31_async_cancellation_and_timeout_leave_no_context(fake_llm):
    masker = _masker()

    async def run():
        async def interrupted():
            scope, row, _ = _one(masker, 30, fake_llm)
            await asyncio.sleep(10)
            return scope, row

        task = asyncio.create_task(interrupted())
        await asyncio.sleep(0)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        with pytest.raises(asyncio.TimeoutError):
            await asyncio.wait_for(interrupted(), timeout=0.01)
        return _one(masker, 31, fake_llm)

    scope, row, raw = asyncio.run(run())
    assert scope.unmask(row["email"]) == raw
    assert all("CANARY_USER_30" not in repr(p) for p in fake_llm.recorded_payloads)
    assert raw not in repr(fake_llm.recorded_payloads)


def test_t32_vault_outage_fails_closed(fake_llm):
    class BrokenVault(MemoryVault):
        def get_or_create_token(self, **kwargs):
            raise RuntimeError("vault outage")

        def get_or_create_tokens(self, **kwargs):
            raise RuntimeError("vault outage")

    masker = _masker(BrokenVault())
    with pytest.raises(RuntimeError):
        masker.session().mask([{"email": ALPHA, "label": "public"}], source="users")
    assert fake_llm.recorded_payloads == []
    scope, row, _ = _one(_masker(), 32, fake_llm)
    assert scope.unmask(row["email"]) == "CANARY_USER_32@example.invalid"
    assert ALPHA not in repr(fake_llm.recorded_payloads)

    class BrokenResolve(MemoryVault):
        def resolve_token(self, **kwargs):
            raise RuntimeError("vault outage")

        def resolve_tokens(self, **kwargs):
            raise RuntimeError("vault outage")

    resolver = _masker(BrokenResolve())
    scoped = resolver.session(session_id="resolve", tenant_id="tenant-a")
    token = scoped.mask([{"email": ALPHA, "label": "public"}], source="users").to_dicts()[0][
        "email"
    ]
    fake_llm(token)
    with pytest.raises(RuntimeError):
        scoped.unmask(token)
    assert ALPHA not in repr(fake_llm.recorded_payloads)


def test_t33_failing_callbacks_deny_restore_and_send(fake_llm):
    scope, row, raw = _one(_masker(), 33, fake_llm)

    def broken(*_):
        raise RuntimeError("callback outage")

    with pytest.raises(UnauthorizedUnmaskError):
        scope.unmask(row["email"], can_unmask=broken)
    policy = ToolArgPolicy(paths={"email": {"email"}}, can_send=broken)
    with pytest.raises(UnauthorizedUnmaskError):
        guard_tool_args(
            scope,
            {"email": row["email"]},
            policy=policy,
            context=ToolContext(tenant_id="tenant-33"),
        )
    assert scope.unmask(row["email"], can_unmask=lambda *_: True) == raw
    assert raw not in repr(fake_llm.recorded_payloads)


@pytest.mark.parametrize("kind", ["memory", "sqlite"])
def test_t34_token_expires_mid_workflow(kind, tmp_path, fake_llm):
    clock = [100.0]
    vault = (
        MemoryVault(ttl=1, clock=lambda: clock[0])
        if kind == "memory"
        else SQLiteVault(
            tmp_path / "expire.db", allow_plaintext=True, ttl=1, clock=lambda: clock[0]
        )
    )
    try:
        masker = _masker(vault)
        scope = masker.session(session_id="expiry", tenant_id="tenant-a")
        row = scope.mask([{"email": ALPHA, "label": "public"}], source="users").to_dicts()[0]
        fake_llm(row)
        assert scope.unmask(row["email"]) == ALPHA
        clock[0] += 2
        assert scope.unmask(row["email"], unresolved="keep") != ALPHA
        assert ALPHA not in repr(fake_llm.recorded_payloads)
    finally:
        if kind == "sqlite":
            vault.close()


def test_t35_clear_exit_purge_and_forget_invalidate_mappings(fake_llm):
    vault = MemoryVault()
    masker = _masker(vault)
    scope = masker.session(session_id="clear", tenant_id="tenant-a")
    row = scope.mask([{"email": ALPHA, "label": "public"}], source="users").to_dicts()[0]
    fake_llm(row)
    assert scope.unmask(row["email"]) == ALPHA
    vault.clear_session(session_id="clear", tenant_id="tenant-a")
    assert scope.unmask(row["email"], unresolved="keep") != ALPHA
    with masker.session(session_id="exit", tenant_id="tenant-a", clear_on_exit=True) as temporary:
        token = temporary.mask([{"email": SECRET, "label": "public"}], source="users").to_dicts()[
            0
        ]["email"]
        fake_llm(token)
    assert temporary.unmask(token, unresolved="keep") != SECRET
    forgotten = masker.session(session_id="forget", tenant_id="tenant-a")
    forgotten_token = forgotten.mask(
        [{"email": ALPHA, "label": "public"}], source="users"
    ).to_dicts()[0]["email"]
    fake_llm(forgotten_token)
    assert forgotten.forget("email", ALPHA) >= 1
    assert forgotten.unmask(forgotten_token, unresolved="keep") != ALPHA
    purged = masker.session(session_id="purge", tenant_id="tenant-a")
    purged_token = purged.mask([{"email": SECRET, "label": "public"}], source="users").to_dicts()[
        0
    ]["email"]
    fake_llm(purged_token)
    assert vault.purge(older_than=0) >= 1
    assert purged.unmask(purged_token, unresolved="keep") != SECRET
    assert ALPHA not in repr(fake_llm.recorded_payloads) and SECRET not in repr(
        fake_llm.recorded_payloads
    )
