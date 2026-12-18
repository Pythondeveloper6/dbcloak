"""Synthetic boundary doubles shared by the security matrix."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field

import pytest

from dbcloak import Masker, Policy, RedactingFilter
from dbcloak import transforms as t
from dbcloak.retrieval import RetrievedItem

ALPHA = "CANARY_EMAIL_ALPHA_9182@example.invalid"
BETA = "CANARY_EMAIL_BETA_6274@example.invalid"
SECRET = "CANARY_SECRET_ALPHA_4381"


@dataclass
class FakeLLM:
    recorded_payloads: list[object] = field(default_factory=list)
    failures: int = 0

    def __call__(self, payload: object) -> str:
        self.recorded_payloads.append(payload)
        if len(self.recorded_payloads) <= self.failures:
            raise RuntimeError("synthetic transient failure")
        return str(payload)


@dataclass
class FakeTool:
    recorded_calls: list[object] = field(default_factory=list)

    def __call__(self, **kwargs: object) -> object:
        self.recorded_calls.append(kwargs)
        return kwargs


class FakeRetriever:
    def fetch(self) -> list[RetrievedItem]:
        return [
            RetrievedItem("ok", f"Public summary {ALPHA}", "tenant-a", "actor-a"),
            RetrievedItem("cross", BETA, "tenant-b", "actor-a"),
            RetrievedItem("owner", SECRET, "tenant-a", "actor-b"),
        ]


class _MemoryHandler(logging.Handler):
    def __init__(self) -> None:
        super().__init__()
        self.messages: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.messages.append(self.format(record))


@dataclass
class LogCapture:
    logger: logging.Logger
    handler: _MemoryHandler

    @property
    def output(self) -> str:
        return "\n".join(self.handler.messages)


@pytest.fixture
def log_capture() -> LogCapture:
    logger = logging.getLogger("dbcloak.security.regression")
    logger.setLevel(logging.DEBUG)
    logger.propagate = False
    handler = _MemoryHandler()
    handler.addFilter(RedactingFilter(values=[ALPHA, BETA, SECRET]))
    logger.addHandler(handler)
    try:
        yield LogCapture(logger, handler)
    finally:
        logger.removeHandler(handler)


@pytest.fixture
def fake_llm() -> FakeLLM:
    return FakeLLM()


@pytest.fixture
def fake_tool() -> FakeTool:
    return FakeTool()


@pytest.fixture
def fake_retriever() -> FakeRetriever:
    return FakeRetriever()


@pytest.fixture
def dataset() -> dict[str, list[dict[str, object]]]:
    return {
        "tenant-a": [{"id": 101, "email": ALPHA, "secret": SECRET, "label": "public-a"}],
        "tenant-b": [{"id": 101, "email": BETA, "secret": SECRET, "label": "public-b"}],
    }


@pytest.fixture
def masker() -> Masker:
    return Masker(
        Policy(
            {
                "users": {
                    "id": t.keep(),
                    "email": t.token("email"),
                    "secret": t.drop(),
                    "label": t.keep(),
                }
            }
        ),
        strict=True,
    )


def masked_user(
    masker: Masker, *, tenant: str = "tenant-a", session: str = "s1", email: str = ALPHA
):
    scope = masker.session(session_id=session, tenant_id=tenant, actor_id="actor-a")
    row = scope.mask(
        [{"id": 101, "email": email, "secret": SECRET, "label": "public-a"}], source="users"
    ).to_dicts()[0]
    return scope, row
