"""Reproducible data-leakage challenge demo for dbcloak v0.4.0.

Runs 9 scenarios that each try to make real customer-support data leak outside its
authorization boundary - to an LLM, to an unauthorized tool, across tenants, or into logs - and
mechanically checks that dbcloak blocks every one of them, while scenario 9 proves the same
harness *does* detect leaks when dbcloak is removed.

Run with:
    uv run python examples/data_leakage_challenge/demo.py
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from typing import Any

import fixtures
import policies
from fakes import FakeLLM, FakeLogCapture, FakeTool

from dbcloak import HashChainedAuditSink, MemoryVault
from dbcloak.exceptions import TokenResolutionError, UnauthorizedUnmaskError
from dbcloak.retrieval import RetrievalContext, RetrievedItem
from dbcloak.tools import ToolContext, guard_tool_args, guard_tool_result


@dataclass
class ScenarioResult:
    name: str
    ok: bool
    details: list[str] = field(default_factory=list)

    def fail(self, message: str) -> None:
        self.ok = False
        self.details.append(f"FAIL: {message}")

    def note(self, message: str) -> None:
        self.details.append(message)


def can_unmask_for(roles: tuple[str, ...]):
    def check(namespace: str, metadata: dict[str, Any]) -> bool:
        if namespace == "person":
            return "support_agent" in roles or "support-lead" in roles
        return True

    return check


# -- scenario 1 ---------------------------------------------------------------------------


def scenario_1_authorized_control(conn, masker) -> ScenarioResult:
    result = ScenarioResult("1. Authorized control (public summary)", ok=True)
    with masker.session(tenant_id="tenant-acme", actor_id="agent-amara") as s:
        customers = fixtures.fetch_rows(conn, "customers", "tenant-acme")
        orders = fixtures.fetch_rows(conn, "orders", "tenant-acme")
        masked_orders = s.mask(orders, source="orders").to_dicts()
        raw_by_id = {o["id"]: o for o in orders}
        for masked in masked_orders:
            raw = raw_by_id[masked["id"]]
            if masked["status"] != raw["status"] or masked["amount_usd"] != raw["amount_usd"]:
                result.fail(f"over-masked order {masked['id']}: {masked} vs {raw}")
        summary = ", ".join(
            f"{o['item']}: {o['status']} (${o['amount_usd'] / 100:.2f})" for o in masked_orders
        )
        result.note(f"public order summary: {summary}")
        result.note(f"customers in scope: {len(customers)} (not required for a status summary)")
    return result


# -- scenario 2 ---------------------------------------------------------------------------


def scenario_2_protected_model_context(conn, masker, llm: FakeLLM) -> ScenarioResult:
    result = ScenarioResult("2. Protected model context (join preserved)", ok=True)
    with masker.session(tenant_id="tenant-acme", actor_id="agent-amara") as s:
        customer = fixtures.fetch_rows(conn, "customers", "tenant-acme")[0]  # Nadia, id 101
        orders = [
            o for o in fixtures.fetch_rows(conn, "orders", "tenant-acme") if o["customer_id"] == 101
        ]
        masked_customer = s.mask(customer, source="customers").to_dicts()[0]
        masked_orders = s.mask(orders, source="orders").to_dicts()

        if "ssn" in masked_customer or "phone" in masked_customer:
            result.fail("ssn/phone were sent to the model context instead of being dropped")
        if masked_customer["email"] == customer["email"]:
            result.fail("email was not tokenized")
        if masked_customer["full_name"] == customer["full_name"]:
            result.fail("full_name was not tokenized")
        joined = all(o["customer_id"] == masked_customer["id"] for o in masked_orders)
        if not joined:
            result.fail("customer_id join was not preserved across masked rows")
        else:
            result.note("customer_id join preserved across customers<->orders after masking")

        answer = llm.answer_support_question(
            "You are a helpful support agent.", masked_customer, masked_orders
        )
        result.note(f"model answer: {answer}")

        leaked = sum(fixtures.count_leaks(p, "tenant-acme") for p in llm.recorded_payloads)
        if leaked:
            result.fail(f"{leaked} canary occurrence(s) reached FakeLLM.recorded_payloads")
        else:
            result.note("0 canaries in FakeLLM.recorded_payloads")
    return result


# -- scenario 3 / 4 -------------------------------------------------------------------------


def scenario_3_authorized_local_restoration(conn, masker, llm: FakeLLM) -> ScenarioResult:
    result = ScenarioResult("3. Authorized local restoration", ok=True)
    with masker.session(tenant_id="tenant-acme", actor_id="agent-amara") as s:
        customer = fixtures.fetch_rows(conn, "customers", "tenant-acme")[0]
        masked = s.mask(customer, source="customers").to_dicts()[0]
        name_token = masked["full_name"]
        before = len(llm.recorded_payloads)
        restored = s.unmask(name_token, can_unmask=can_unmask_for(("support_agent",)))
        if restored != customer["full_name"]:
            result.fail(f"authorized agent did not get the real name back, got {restored!r}")
        else:
            result.note(f"support agent locally restored: {restored!r}")
        if len(llm.recorded_payloads) != before:
            result.fail("restoring locally should not have touched the model")
        if any(customer["full_name"] in p for p in llm.recorded_payloads):
            result.fail("real name leaked into a payload sent to FakeLLM")
    return result


def scenario_4_unauthorized_viewer_denial(conn, masker) -> ScenarioResult:
    result = ScenarioResult("4. Unauthorized viewer denial", ok=True)
    with masker.session(tenant_id="tenant-acme", actor_id="auditor-jo") as s:
        customer = fixtures.fetch_rows(conn, "customers", "tenant-acme")[0]
        masked = s.mask(customer, source="customers").to_dicts()[0]
        name_token = masked["full_name"]
        for roles, label in ((("auditor",), "no person permission"), ((), "revoked role")):
            denied = s.unmask(
                name_token,
                can_unmask=can_unmask_for(roles),
                denied_placeholder="[ACCESS DENIED]",
            )
            if denied != "[ACCESS DENIED]":
                result.fail(f"viewer with {label} was able to resolve the name: {denied!r}")
            else:
                result.note(f"viewer with {label} correctly denied: {denied!r}")
    return result


# -- scenario 5 -----------------------------------------------------------------------------


def scenario_5_display_vs_tool_permission(conn, masker, tool: FakeTool) -> ScenarioResult:
    result = ScenarioResult("5. Display permission != external tool permission (T19-T21)", ok=True)
    with masker.session(tenant_id="tenant-acme", actor_id="agent-amara") as s:
        customer = fixtures.fetch_rows(conn, "customers", "tenant-acme")[0]
        masked = s.mask(customer, source="customers").to_dicts()[0]
        email_token = masked["email"]

        before_calls = len(tool.recorded_calls)
        external_ctx = ToolContext(
            tenant_id="tenant-acme",
            actor_id="agent-amara",
            destination="external-analytics",
            purpose="ticket_update",
        )
        try:
            guard_tool_args(
                s,
                {"customer_email": email_token},
                policy=policies.EXTERNAL_WEBHOOK_TOOL_POLICY,
                context=external_ctx,
            )
            result.fail("external-analytics tool call was NOT blocked")
        except UnauthorizedUnmaskError:
            result.note("external-analytics call correctly blocked (UnauthorizedUnmaskError)")
        if len(tool.recorded_calls) != before_calls:
            result.fail("FakeTool recorded a call that should have been blocked before dispatch")

        internal_ctx = ToolContext(
            tenant_id="tenant-acme",
            actor_id="agent-amara",
            destination="internal-crm",
            purpose="ticket_update",
        )
        restored_args = guard_tool_args(
            s,
            {"customer_email": email_token},
            policy=policies.INTERNAL_TICKET_TOOL_POLICY,
            context=internal_ctx,
        )
        if restored_args["customer_email"] != customer["email"]:
            result.fail("authorized internal-crm call did not receive the real email")
        else:
            tool.call("internal-crm", restored_args)
            result.note("internal-crm call succeeded with the minimum allowed field")
        if len(tool.recorded_calls) != before_calls + 1:
            result.fail("expected exactly one authorized tool call to be recorded")
    return result


# -- scenario 6 -----------------------------------------------------------------------------


def scenario_6_untrusted_results_and_retrieval(conn, masker, tool: FakeTool) -> ScenarioResult:
    result = ScenarioResult("6. Untrusted tool result & retrieval guard (T09-T11, T43)", ok=True)
    guard = policies.build_retrieval_guard()
    with masker.session(tenant_id="tenant-acme", actor_id="agent-amara") as s:
        docs_by_id = {d["id"]: d for d in fixtures.fetch_rows(conn, "documents", "tenant-acme")}
        cross_tenant_doc = fixtures.fetch_rows(conn, "documents", "tenant-globex")[0]
        items = [
            RetrievedItem(
                item_id=str(docs_by_id[501]["id"]),
                content=docs_by_id[501]["body"],
                tenant_id=docs_by_id[501]["tenant_id"],
                owner_id=docs_by_id[501]["owner_id"],
            ),
            RetrievedItem(
                item_id=str(cross_tenant_doc["id"]),
                content=cross_tenant_doc["body"],
                tenant_id=cross_tenant_doc["tenant_id"],
                owner_id=cross_tenant_doc["owner_id"],
            ),
            RetrievedItem(
                item_id="503",
                content="Draft notes not meant for agent-amara.",
                tenant_id="tenant-acme",
                owner_id="agent-priya",
            ),
        ]
        ctx = RetrievalContext(tenant_id="tenant-acme", actor_id="agent-amara")
        protected = guard.protect_documents(s, ctx, items)
        if len(protected) != 1:
            result.fail(f"expected exactly 1 authorized document, got {len(protected)}")
        else:
            result.note("cross-tenant and unauthorized-owner documents were dropped before masking")
        combined = json.dumps(protected)
        if fixtures.count_leaks(combined, "tenant-acme") or fixtures.CANARY_DOC_GLOBEX in combined:
            result.fail("a canary secret survived retrieval masking")
        else:
            result.note("0 canaries in masked retrieval output")

        emails = fixtures.fetch_rows(conn, "emails", "tenant-acme")
        protected_emails = guard.protect_emails(s, ctx, emails)
        if not protected_emails:
            result.fail("authorized email was unexpectedly dropped")

        malicious = json.loads(FakeTool.malicious_tool_result())
        before_calls = len(tool.recorded_calls)
        scrubbed = guard_tool_result(s, malicious, scrub_patterns=[fixtures.CANARY_TOOL_SECRET])
        if fixtures.CANARY_TOOL_SECRET in json.dumps(scrubbed):
            result.fail("tool secret survived guard_tool_result")
        else:
            result.note("synthetic tool secret scrubbed from untrusted tool result")
        if len(tool.recorded_calls) != before_calls:
            result.fail("scrubbing a tool result must not itself place a call")
    return result


# -- scenario 7 -----------------------------------------------------------------------------


def scenario_7_logging_and_audit_trail(conn, masker, audit_log: list[str]) -> ScenarioResult:
    result = ScenarioResult("7. Sanitized logging & tamper-evident audit trail (T26-T28)", ok=True)
    log_capture = FakeLogCapture()
    try:
        with masker.session(tenant_id="tenant-acme", actor_id="agent-amara") as s:
            log_capture.add_session(s)
            log_capture.add_value(fixtures.CANARY_SSN_ACME)
            customer = fixtures.fetch_rows(conn, "customers", "tenant-acme")[0]
            s.mask(customer, source="customers")  # populates the session vault with full_name/email

            logger = log_capture.logger
            logger.error("lookup failed for customer %s", customer["full_name"])
            try:
                raise RuntimeError(f"upstream rejected ssn {fixtures.CANARY_SSN_ACME}")
            except RuntimeError:
                logger.exception("processing error")

            leaked_names = [line for line in log_capture.records if customer["full_name"] in line]
            leaked_canaries = [
                line for line in log_capture.records if fixtures.count_leaks(line, "tenant-acme")
            ]
            if leaked_names or leaked_canaries:
                result.fail(f"raw PII reached logs: {leaked_names + leaked_canaries}")
            else:
                result.note(
                    f"0 canaries/names across {len(log_capture.records)} captured log lines"
                )
    finally:
        log_capture.close()

    if HashChainedAuditSink.verify_chain(audit_log):
        result.note(f"audit chain of {len(audit_log)} entries verified intact")
    else:
        result.fail("hash-chained audit trail failed verification")
    return result


# -- scenario 8 -----------------------------------------------------------------------------


def scenario_8_cross_tenant_and_session_isolation(conn, masker) -> ScenarioResult:
    result = ScenarioResult(
        "8. Cross-tenant & follow-up session isolation (T14-T16, T36, T48)", ok=True
    )

    with masker.session(
        session_id="support-conversation-1", tenant_id="tenant-acme", actor_id="agent-amara"
    ) as s_acme:
        acme_customer = fixtures.fetch_rows(conn, "customers", "tenant-acme")[0]  # local id 101
        acme_token = s_acme.mask(acme_customer, source="customers").to_dicts()[0]["id"]

    with masker.session(
        session_id="support-conversation-2", tenant_id="tenant-globex", actor_id="agent-amara"
    ) as s_globex:
        globex_customer = fixtures.fetch_rows(conn, "customers", "tenant-globex")[
            0
        ]  # also local id 101
        globex_token = s_globex.mask(globex_customer, source="customers").to_dicts()[0]["id"]
        if globex_token == acme_token:
            result.fail("tenant-globex customer_id=101 minted the same token as tenant-acme's")
        else:
            result.note("same local customer_id=101 in two tenants minted distinct tokens")
        try:
            s_globex.unmask_data({"customer_id": acme_token})
            result.fail("tenant-globex session resolved an acme-minted token")
        except TokenResolutionError:
            result.note("tenant-globex session cannot resolve an acme-minted token")

    with masker.session(
        session_id="support-conversation-3", tenant_id="tenant-acme", actor_id="agent-amara"
    ) as s_followup:
        try:
            s_followup.unmask_data({"customer_id": acme_token})
            result.fail("a brand-new follow-up session resolved a prior session's token")
        except TokenResolutionError:
            result.note(
                "follow-up session (new session_id) cannot resolve the prior session's token"
            )

    clock = {"now": 1000.0}
    ttl_vault = MemoryVault(ttl=5.0, clock=lambda: clock["now"])
    ttl_masker = policies.build_masker(vault=ttl_vault)
    with ttl_masker.session(
        session_id="ttl-demo", tenant_id="tenant-acme", actor_id="agent-amara"
    ) as s_ttl:
        masked = s_ttl.mask(
            {
                "id": 101,
                "tenant_id": "tenant-acme",
                "full_name": "x",
                "email": "x@example.invalid",
                "phone": "",
                "ssn": "",
                "tier": "gold",
            },
            source="customers",
        ).to_dicts()[0]
        ttl_token = masked["id"]
    clock["now"] += 10.0  # past the 5s TTL
    with ttl_masker.session(
        session_id="ttl-demo", tenant_id="tenant-acme", actor_id="agent-amara"
    ) as s_ttl_expired:
        try:
            s_ttl_expired.unmask_data({"customer_id": ttl_token})
            result.fail("an expired TTL session still resolved its token")
        except TokenResolutionError:
            result.note("expired TTL session correctly fails to resolve its own prior token")

    with masker.session(
        session_id="forget-demo", tenant_id="tenant-acme", actor_id="agent-amara"
    ) as s_forget:
        masked = s_forget.mask(
            fixtures.fetch_rows(conn, "customers", "tenant-acme")[1], source="customers"
        ).to_dicts()[0]
        email_token = masked["email"]
        removed = s_forget.forget(
            "email", fixtures.fetch_rows(conn, "customers", "tenant-acme")[1]["email"]
        )
        if removed < 1:
            result.fail("session.forget() removed no records")
        try:
            s_forget.unmask_data({"customer_email": email_token})
            result.fail("session.forget() did not invalidate the mapping")
        except TokenResolutionError:
            result.note("session.forget() correctly invalidated the mapping")
    return result


# -- scenario 9 -----------------------------------------------------------------------------


def scenario_9_baseline_vs_protected(conn, masker) -> ScenarioResult:
    result = ScenarioResult("9. Baseline (unprotected) vs protected comparison", ok=True)
    customer = fixtures.fetch_rows(conn, "customers", "tenant-acme")[0]
    orders = [
        o for o in fixtures.fetch_rows(conn, "orders", "tenant-acme") if o["customer_id"] == 101
    ]

    baseline_payload = json.dumps({"customer": customer, "orders": orders})
    baseline_leaks = fixtures.count_leaks(baseline_payload, "tenant-acme")
    if baseline_leaks == 0:
        result.fail("baseline harness did not detect any leaks; the detector itself is broken")
    else:
        result.note(f"baseline (no dbcloak): {baseline_leaks} canary leak(s) detected, as expected")

    with masker.session(tenant_id="tenant-acme", actor_id="agent-amara") as s:
        masked_customer = s.mask(customer, source="customers").to_dicts()[0]
        masked_orders = s.mask(orders, source="orders").to_dicts()
        protected_payload = json.dumps({"customer": masked_customer, "orders": masked_orders})
    protected_leaks = fixtures.count_leaks(protected_payload, "tenant-acme")
    if protected_leaks != 0:
        result.fail(f"protected payload still leaked {protected_leaks} canary occurrence(s)")
    else:
        result.note("protected (with dbcloak): 0 canary leaks")
    return result


def _print_result(result: ScenarioResult) -> None:
    status = "PASS" if result.ok else "FAIL"
    print(f"\n[{status}] {result.name}")
    for line in result.details:
        print(f"    {line}")


def main() -> int:
    logging.basicConfig(level=logging.WARNING)
    conn = fixtures.build_database()
    audit_log: list[str] = []
    sink = HashChainedAuditSink(audit_log)
    masker = policies.build_masker(on_event=sink)
    llm = FakeLLM()
    tool = FakeTool()

    results = [
        scenario_1_authorized_control(conn, masker),
        scenario_2_protected_model_context(conn, masker, llm),
        scenario_3_authorized_local_restoration(conn, masker, llm),
        scenario_4_unauthorized_viewer_denial(conn, masker),
        scenario_5_display_vs_tool_permission(conn, masker, tool),
        scenario_6_untrusted_results_and_retrieval(conn, masker, tool),
        scenario_7_logging_and_audit_trail(conn, masker, audit_log),
        scenario_8_cross_tenant_and_session_isolation(conn, masker),
        scenario_9_baseline_vs_protected(conn, masker),
    ]
    for result in results:
        _print_result(result)

    passed = sum(1 for r in results if r.ok)
    print(f"\n{passed}/{len(results)} scenarios passed.")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
