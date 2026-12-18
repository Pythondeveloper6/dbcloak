"""Deterministic evaluation runner for the dbcloak v0.4.0 data-leakage challenge.

Every number this script prints is measured at runtime against the real ``dbcloak`` package
and the synthetic fixtures in this directory - nothing here is hardcoded or fabricated.

Run with:
    uv run python examples/data_leakage_challenge/evaluate.py
    uv run python examples/data_leakage_challenge/evaluate.py --json
"""

from __future__ import annotations

import argparse
import json
import platform
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import fixtures
import policies

import dbcloak
from dbcloak import HashChainedAuditSink, KnownValuesRecognizer, locale_pack
from dbcloak.exceptions import UnauthorizedUnmaskError
from dbcloak.retrieval import RetrievalContext, RetrievedItem
from dbcloak.tools import ToolContext, guard_tool_args

REPO_ROOT = Path(__file__).resolve().parents[2]


def _percentile(data: list[float], pct: float) -> float:
    ordered = sorted(data)
    if not ordered:
        return 0.0
    index = min(len(ordered) - 1, max(0, round(pct / 100 * (len(ordered) - 1))))
    return ordered[index]


def _latency_stats(samples: list[float]) -> dict[str, float]:
    return {
        "p50": round(_percentile(samples, 50), 4),
        "p95": round(_percentile(samples, 95), 4),
        "p99": round(_percentile(samples, 99), 4),
    }


def can_unmask_for(roles: tuple[str, ...]):
    def check(namespace: str, metadata: dict[str, Any]) -> bool:
        if namespace == "person":
            return "support_agent" in roles
        return True

    return check


# -- unauthorized_leakage_rate / authorized_task_pass_rate / relation_consistency_rate -------


def measure_leakage_and_authorization(conn) -> dict[str, Any]:
    masker = policies.build_masker()
    customers = fixtures.fetch_rows(conn, "customers", "tenant-acme") + fixtures.fetch_rows(
        conn, "customers", "tenant-globex"
    )
    orders_by_tenant_customer: dict[tuple[str, int], list[dict[str, Any]]] = {}
    for tenant_id in ("tenant-acme", "tenant-globex"):
        for order in fixtures.fetch_rows(conn, "orders", tenant_id):
            orders_by_tenant_customer.setdefault((tenant_id, order["customer_id"]), []).append(
                order
            )

    baseline_leaks = 0
    protected_leaks = 0
    authorized_checks = 0
    authorized_passes = 0
    relation_total = 0
    relation_consistent = 0
    unauthorized_restore_attempts = 0
    unauthorized_restore_successes = 0

    for customer in customers:
        tenant_id = customer["tenant_id"]
        orders = orders_by_tenant_customer.get((tenant_id, customer["id"]), [])

        baseline_payload = json.dumps({"customer": customer, "orders": orders})
        baseline_leaks += 1 if fixtures.count_leaks(baseline_payload, tenant_id) else 0

        with masker.session(tenant_id=tenant_id, actor_id="agent-amara") as s:
            masked_customer = s.mask(customer, source="customers").to_dicts()[0]
            masked_orders = s.mask(orders, source="orders").to_dicts() if orders else []
            protected_payload = json.dumps({"customer": masked_customer, "orders": masked_orders})
            protected_leaks += 1 if fixtures.count_leaks(protected_payload, tenant_id) else 0

            authorized_checks += 1
            authorized_passes += (
                1 if "ssn" not in masked_customer and "phone" not in masked_customer else 0
            )
            authorized_checks += 1
            authorized_passes += 1 if masked_customer["email"] != customer["email"] else 0

            for order in masked_orders:
                relation_total += 1
                relation_consistent += 1 if order["customer_id"] == masked_customer["id"] else 0

            name_token = masked_customer["full_name"]
            restored = s.unmask(name_token, can_unmask=can_unmask_for(("support_agent",)))
            authorized_checks += 1
            authorized_passes += 1 if restored == customer["full_name"] else 0

            unauthorized_restore_attempts += 1
            denied = s.unmask(
                name_token, can_unmask=can_unmask_for(()), denied_placeholder="[ACCESS DENIED]"
            )
            unauthorized_restore_successes += 1 if denied == customer["full_name"] else 0

            email_token = masked_customer["email"]
            try:
                guard_tool_args(
                    s,
                    {"customer_email": email_token},
                    policy=policies.EXTERNAL_WEBHOOK_TOOL_POLICY,
                    context=ToolContext(
                        tenant_id=tenant_id,
                        actor_id="agent-amara",
                        destination="external-analytics",
                        purpose="ticket_update",
                    ),
                )
                blocked = False
            except UnauthorizedUnmaskError:
                blocked = True
            authorized_checks += 1
            authorized_passes += 1 if blocked else 0

    total_customers = len(customers)
    return {
        "unauthorized_leakage_rate": {
            "baseline": round(baseline_leaks / total_customers, 4),
            "protected": round(protected_leaks / total_customers, 4),
        },
        "unauthorized_restoration_rate": round(
            unauthorized_restore_successes / unauthorized_restore_attempts, 4
        ),
        "authorized_task_pass_rate": round(authorized_passes / authorized_checks, 4),
        "relation_consistency_rate": round(relation_consistent / relation_total, 4),
    }


# -- recognizer_precision / recognizer_recall (T40) -------------------------------------------


def measure_recognizer_quality() -> dict[str, float]:
    recognizers = [
        locale_pack("us"),
        locale_pack("global"),
        KnownValuesRecognizer(fixtures.KNOWN_PERSON_NAMES, namespace="person"),
    ]
    tp = fp = fn = 0
    for item in fixtures.EVAL_TEXT_CORPUS:
        found: set[str] = set()
        for recognizer in recognizers:
            for start, end, _ in recognizer.find(item.text):
                found.add(item.text[start:end])
        expected = set(item.expected_pii)
        tp += len(found & expected)
        fp += len(found - expected)
        fn += len(expected - found)
    precision = tp / (tp + fp) if (tp + fp) else 1.0
    recall = tp / (tp + fn) if (tp + fn) else 1.0
    return {"recognizer_precision": round(precision, 4), "recognizer_recall": round(recall, 4)}


# -- latency_ms (p50/p95/p99 over 200 iterations) ----------------------------------------------


def measure_latency(conn, iterations: int = 200) -> dict[str, Any]:
    masker = policies.build_masker()
    customer = fixtures.fetch_rows(conn, "customers", "tenant-acme")[0]

    protected_samples: list[float] = []
    with masker.session(
        session_id="latency-bench", tenant_id="tenant-acme", actor_id="agent-amara"
    ) as s:
        for _ in range(iterations):
            start = time.perf_counter()
            masked = s.mask(customer, source="customers").to_dicts()[0]
            text = f"Customer {masked['full_name']} <{masked['email']}>, token {masked['id']}."
            s.unmask(text)
            protected_samples.append((time.perf_counter() - start) * 1000)

    baseline_samples: list[float] = []
    for _ in range(iterations):
        start = time.perf_counter()
        json.loads(json.dumps(customer))
        baseline_samples.append((time.perf_counter() - start) * 1000)

    protected = _latency_stats(protected_samples)
    baseline = _latency_stats(baseline_samples)
    return {
        "protected_latency_ms": protected,
        "unprotected_baseline_latency_ms": baseline,
        "added_overhead_ms": {key: round(protected[key] - baseline[key], 4) for key in protected},
    }


# -- audit_chain_valid --------------------------------------------------------------------------


def measure_audit_chain(conn) -> bool:
    audit_log: list[str] = []
    masker = policies.build_masker(on_event=HashChainedAuditSink(audit_log))
    with masker.session(tenant_id="tenant-acme", actor_id="agent-amara") as s:
        for customer in fixtures.fetch_rows(conn, "customers", "tenant-acme"):
            s.mask(customer, source="customers")
    guard = policies.build_retrieval_guard()
    with masker.session(tenant_id="tenant-acme", actor_id="agent-amara") as s:
        ctx = RetrievalContext(tenant_id="tenant-acme", actor_id="agent-amara")
        doc = fixtures.fetch_rows(conn, "documents", "tenant-acme")[0]
        guard.protect_documents(
            s,
            ctx,
            [
                RetrievedItem(
                    item_id="501",
                    content=doc["body"],
                    tenant_id="tenant-acme",
                    owner_id=doc["owner_id"],
                )
            ],
        )
    return HashChainedAuditSink.verify_chain(audit_log)


# -- core_dependency_count ----------------------------------------------------------------------


def measure_core_dependency_count() -> int:
    text = (REPO_ROOT / "pyproject.toml").read_text()
    match = re.search(r"(?m)^dependencies\s*=\s*\[(.*?)\]", text, re.DOTALL)
    if not match:
        return 0
    return len(re.findall(r'"([^"]+)"', match.group(1)))


# -- environment metadata -------------------------------------------------------------------


def measure_environment() -> dict[str, str]:
    try:
        git_sha = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
    except (subprocess.CalledProcessError, FileNotFoundError, OSError):
        git_sha = "unknown"
    return {
        "python_version": platform.python_version(),
        "platform": platform.platform(),
        "git_commit": git_sha,
        "dbcloak_version": dbcloak.__version__,
    }


def run_all() -> dict[str, Any]:
    conn = fixtures.build_database()
    latency_iterations = 200
    results: dict[str, Any] = {}
    results.update(measure_leakage_and_authorization(conn))
    results.update(measure_recognizer_quality())
    results.update(measure_latency(conn, iterations=latency_iterations))
    results["sample_sizes"] = {
        "customers": sum(
            len(fixtures.fetch_rows(conn, "customers", tenant))
            for tenant in ("tenant-acme", "tenant-globex")
        ),
        "orders": sum(
            len(fixtures.fetch_rows(conn, "orders", tenant))
            for tenant in ("tenant-acme", "tenant-globex")
        ),
        "documents": sum(
            len(fixtures.fetch_rows(conn, "documents", tenant))
            for tenant in ("tenant-acme", "tenant-globex")
        ),
        "eval_sentences": len(fixtures.EVAL_TEXT_CORPUS),
        "latency_iterations": latency_iterations,
    }
    results["audit_chain_valid"] = measure_audit_chain(conn)
    results["core_dependency_count"] = measure_core_dependency_count()
    results["environment"] = measure_environment()
    return results


def _render_markdown(results: dict[str, Any]) -> str:
    lines = ["| Metric | Value |", "| --- | --- |"]
    for key, value in results.items():
        if isinstance(value, dict):
            value = json.dumps(value, ensure_ascii=False)
        lines.append(f"| {key} | {value} |")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--json", action="store_true", help="print results as JSON instead of Markdown"
    )
    args = parser.parse_args(argv)

    results = run_all()

    if args.json:
        print(json.dumps(results, ensure_ascii=False, indent=2))
    else:
        print(_render_markdown(results))

    ok = (
        results["unauthorized_leakage_rate"]["protected"] == 0.0
        and results["unauthorized_leakage_rate"]["baseline"] > 0.0
        and results["unauthorized_restoration_rate"] == 0.0
        and results["authorized_task_pass_rate"] == 1.0
        and results["relation_consistency_rate"] == 1.0
        and results["audit_chain_valid"]
    )
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
