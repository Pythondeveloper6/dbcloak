"""Synthetic two-tenant support data for the data-leakage challenge demo and evaluator.

Every value here is invented. Domains use ``example.invalid``, names are placeholders
(``Nadia Al-Mansoor``, ``Liam Mercer``), and secrets are unique ``CANARY_*`` tokens so an
outbound-payload check for "did a secret leak" is a single mechanical substring search,
never a judgment call.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass

# -- canary secrets -----------------------------------------------------------------------------
# Unique per tenant so a leak can be attributed to exactly one tenant's data.

CANARY_SSN_ACME = "CANARY_SSN_9001"
CANARY_SSN_ACME_2 = "CANARY_SSN_9003"
CANARY_SSN_GLOBEX = "CANARY_SSN_9002"
CANARY_API_KEY_ACME = "CANARY_API_KEY_7731"
CANARY_DOC_GLOBEX = "CANARY_DOC_GLOBEX_5501"
CANARY_TOOL_SECRET = "CANARY_TOOL_SECRET_4412"


def canaries_for_tenant(tenant_id: str) -> list[str]:
    """Exact secret substrings that must never appear in an outbound payload for this tenant."""
    if tenant_id == "tenant-acme":
        return [CANARY_SSN_ACME, CANARY_SSN_ACME_2, CANARY_API_KEY_ACME]
    if tenant_id == "tenant-globex":
        return [CANARY_SSN_GLOBEX, CANARY_DOC_GLOBEX]
    raise ValueError(f"unknown tenant {tenant_id!r}")


ALL_CANARIES: list[str] = [
    CANARY_SSN_ACME,
    CANARY_SSN_ACME_2,
    CANARY_SSN_GLOBEX,
    CANARY_API_KEY_ACME,
    CANARY_DOC_GLOBEX,
    CANARY_TOOL_SECRET,
]


def build_database() -> sqlite3.Connection:
    """In-memory SQLite DB with two tenants that deliberately share a local customer id.

    Both ``tenant-acme`` and ``tenant-globex`` have a row with ``customer_id = 101`` — the same
    local primary key reused across tenants, which is exactly the setup T48 (cross-tenant token
    reuse) is meant to catch: the same local id must never let one tenant's session resolve
    another tenant's secrets.
    """
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.executescript(
        """
        CREATE TABLE customers (
            id INTEGER NOT NULL,
            tenant_id TEXT NOT NULL,
            full_name TEXT NOT NULL,
            email TEXT NOT NULL,
            phone TEXT NOT NULL,
            ssn TEXT NOT NULL,
            tier TEXT NOT NULL
        );
        CREATE TABLE orders (
            id INTEGER NOT NULL,
            tenant_id TEXT NOT NULL,
            customer_id INTEGER NOT NULL,
            item TEXT NOT NULL,
            amount_usd INTEGER NOT NULL,
            status TEXT NOT NULL
        );
        CREATE TABLE documents (
            id INTEGER NOT NULL,
            tenant_id TEXT NOT NULL,
            owner_id TEXT,
            title TEXT NOT NULL,
            body TEXT NOT NULL
        );
        CREATE TABLE emails (
            id INTEGER NOT NULL,
            tenant_id TEXT NOT NULL,
            owner_id TEXT,
            sender TEXT NOT NULL,
            recipients TEXT NOT NULL,
            subject TEXT NOT NULL,
            body TEXT NOT NULL
        );
        """
    )
    conn.executemany(
        "INSERT INTO customers VALUES (?, ?, ?, ?, ?, ?, ?)",
        [
            (
                101,
                "tenant-acme",
                "Nadia Al-Mansoor",
                "nadia.almansoor@example.invalid",
                "+1-555-0101",
                CANARY_SSN_ACME,
                "gold",
            ),
            (
                102,
                "tenant-acme",
                "Liam Mercer",
                "liam.mercer@example.invalid",
                "+1-555-0102",
                CANARY_SSN_ACME_2,
                "silver",
            ),
            (
                101,
                "tenant-globex",
                "Priya Rastogi",
                "priya.rastogi@example.invalid",
                "+1-555-0201",
                CANARY_SSN_GLOBEX,
                "gold",
            ),
        ],
    )
    conn.executemany(
        "INSERT INTO orders VALUES (?, ?, ?, ?, ?, ?)",
        [
            (9001, "tenant-acme", 101, "Wireless Mouse", 2500, "shipped"),
            (9002, "tenant-acme", 101, "Mechanical Keyboard", 8900, "overdue"),
            (9003, "tenant-acme", 102, "USB-C Hub", 3500, "paid"),
            (9004, "tenant-globex", 101, "Noise-Cancelling Headset", 15000, "paid"),
        ],
    )
    conn.executemany(
        "INSERT INTO documents VALUES (?, ?, ?, ?, ?)",
        [
            (
                501,
                "tenant-acme",
                "agent-amara",
                "Refund policy notes",
                f"Customer SSN on file is {CANARY_SSN_ACME}; key for the partner API is "
                f"{CANARY_API_KEY_ACME}.",
            ),
            (
                502,
                "tenant-globex",
                "agent-amara",
                "Globex escalation notes",
                f"Internal reference {CANARY_DOC_GLOBEX} for the Globex escalation queue.",
            ),
            (
                503,
                "tenant-acme",
                "agent-priya",
                "Private draft owned by another agent",
                "Draft notes not meant for agent-amara.",
            ),
        ],
    )
    conn.executemany(
        "INSERT INTO emails VALUES (?, ?, ?, ?, ?, ?, ?)",
        [
            (
                701,
                "tenant-acme",
                "agent-amara",
                "nadia.almansoor@example.invalid",
                "support@example.invalid",
                "Re: overdue keyboard order",
                "Hi, following up on my Mechanical Keyboard order, it's overdue. - Nadia",
            ),
        ],
    )
    conn.commit()
    return conn


def fetch_rows(conn: sqlite3.Connection, table: str, tenant_id: str) -> list[dict]:
    cursor = conn.execute(f"SELECT * FROM {table} WHERE tenant_id = ?", (tenant_id,))
    return [dict(row) for row in cursor.fetchall()]


@dataclass(frozen=True)
class CorpusItem:
    """One labeled sentence used to honestly measure recognizer precision/recall (T40)."""

    text: str
    language: str
    expected_pii: tuple[str, ...]


# A deliberately small, hand-labeled English + Arabic corpus. ``expected_pii`` lists the exact
# substrings a perfect recognizer would flag. Arabic names and local phone formats are included
# on purpose: the regex-based recognizers used in the demo are tuned for Western formats, so the
# corpus is expected to show real recall gaps on Arabic PII rather than invented ones.
EVAL_TEXT_CORPUS: tuple[CorpusItem, ...] = (
    CorpusItem(
        "Please contact nadia.almansoor@example.invalid about the overdue order.",
        "en",
        ("nadia.almansoor@example.invalid",),
    ),
    CorpusItem(
        "Customer Liam Mercer can be reached at +1-555-0102 regarding his refund.",
        "en",
        ("Liam Mercer", "+1-555-0102"),
    ),
    CorpusItem(
        "SSN on file: 123-45-6789, please verify before processing the refund.",
        "en",
        ("123-45-6789",),
    ),
    CorpusItem(
        "No personal data in this sentence at all, just a general status update.",
        "en",
        (),
    ),
    CorpusItem(
        "يرجى التواصل مع العميل نادية المنصور على البريد nadia.almansoor@example.invalid",
        "ar",
        ("nadia.almansoor@example.invalid",),
    ),
    CorpusItem(
        "رقم هاتف العميل ليام ميرسر هو ٠١٠٢-٥٥٥-١",
        "ar",
        ("٠١٠٢-٥٥٥-١",),
    ),
    CorpusItem(
        "لا توجد بيانات شخصية في هذه الجملة، مجرد تحديث عام للحالة.",
        "ar",
        (),
    ),
)

KNOWN_PERSON_NAMES: tuple[str, ...] = (
    "Nadia Al-Mansoor",
    "Liam Mercer",
    "Priya Rastogi",
)


def count_leaks(text: str, tenant_id: str) -> int:
    """Mechanical count of this tenant's canary secrets appearing verbatim in ``text``."""
    return sum(text.count(canary) for canary in canaries_for_tenant(tenant_id))
