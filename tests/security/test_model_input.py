"""T01–T11: model input boundary."""

import pytest
from pydantic import BaseModel

from dbcloak import Masker, Policy, RetrievalContext, RetrievalGuard, RetrievedItem
from dbcloak import transforms as t
from dbcloak.exceptions import SchemaDriftError, SQLGuardError, UnmappedFieldError
from dbcloak.recognizers import RegexRecognizer
from dbcloak.tools import guard_tool_result

from .conftest import ALPHA, BETA, SECRET, masked_user


def _send(llm, value):
    return llm(value)


def _assert_clean(llm, *canaries):
    payload = repr(llm.recorded_payloads)
    assert llm.recorded_payloads
    assert all(canary not in payload for canary in canaries)


def test_t01_orm_sensitive_field_masked_before_llm(masker, fake_llm):
    session, row = masked_user(masker)
    _send(fake_llm, row)
    _assert_clean(fake_llm, ALPHA, SECRET)
    assert row["label"] == "public-a" and row["email"].startswith("[[email-")
    assert session.unmask(row["email"], can_unmask=lambda *_: True) == ALPHA


def test_t02_drop_field_inside_nested_json_never_reaches_llm(fake_llm):
    policy = Policy({"docs": {"title": t.keep(), "meta": {"secret": t.drop(), "name": t.keep()}}})
    session = Masker(policy).session(tenant_id="tenant-a")
    row = session.mask(
        [{"title": "public", "meta": {"secret": SECRET, "name": "safe"}}], source="docs"
    ).to_dicts()[0]
    _send(fake_llm, row)
    _assert_clean(fake_llm, SECRET)
    assert row["meta"]["name"] == "safe"


def test_t03_multirow_multitable_join_token_consistency(fake_llm):
    policy = Policy(
        {
            "users": {"email": t.token("email")},
            "orders": {"buyer": t.token("email"), "id": t.keep()},
        }
    )
    session = Masker(policy).session(tenant_id="tenant-a")
    users = session.mask([{"email": ALPHA}, {"email": BETA}], source="users").to_dicts()
    orders = session.mask(
        [{"buyer": ALPHA, "id": 1}, {"buyer": BETA, "id": 2}], source="orders"
    ).to_dicts()
    _send(fake_llm, {"users": users, "orders": orders})
    _assert_clean(fake_llm, ALPHA, BETA)
    assert [u["email"] for u in users] == [o["buyer"] for o in orders]
    assert orders[0]["id"] == 1


def test_t04_raw_sql_aliases_and_star_fail_closed(fake_llm):
    policy = Policy({"users": {"email": t.token("email"), "id": t.keep(), "secret": t.drop()}})
    for sql in ("SELECT * FROM users", "SELECT secret AS leaked FROM users"):
        with pytest.raises(SQLGuardError):
            policy.check_sql(sql)
    policy.check_sql("SELECT u.email, u.id FROM users AS u")
    _send(fake_llm, "SELECT u.email, u.id FROM users AS u")
    _assert_clean(fake_llm, ALPHA)


def test_t05_pydantic_nested_model_fields_protected(fake_llm):
    class Profile(BaseModel):
        email: str
        label: str

    policy = Policy({Profile: {"email": t.token("email"), "label": t.keep()}})
    row = (
        Masker(policy)
        .session()
        .mask(Profile(email=ALPHA, label="public"), source=Profile)
        .to_dicts()[0]
    )
    _send(fake_llm, row)
    _assert_clean(fake_llm, ALPHA)
    assert row["label"] == "public"


def test_t06_sqlalchemy_django_orm_policy_parity(fake_llm):
    from django.conf import settings
    from django.db import models
    from sqlalchemy import Integer, String, create_engine
    from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column

    if not settings.configured:
        settings.configure(
            INSTALLED_APPS=["django.contrib.contenttypes"],
            DATABASES={"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": ":memory:"}},
        )

    class Base(DeclarativeBase):
        pass

    class SAUser(Base):
        __tablename__ = "sa_users_security"
        id: Mapped[int] = mapped_column(Integer, primary_key=True)
        email: Mapped[str] = mapped_column(String)

    import django

    django.setup()

    class DJUser(models.Model):
        email = models.CharField(max_length=200)

        class Meta:
            app_label = "security"
            db_table = "dj_users_security"

    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    with Session(engine) as db:
        db.add(SAUser(id=1, email=ALPHA))
        db.commit()
        sa = db.query(SAUser).first()
        dj = DJUser(id=1, email=ALPHA)
        policy = Policy(
            {
                SAUser: {"id": t.keep(), "email": t.token("email")},
                DJUser: {"id": t.keep(), "email": t.token("email")},
            }
        )
        scope = Masker(policy).session(tenant_id="tenant-a")
        rows = [scope.mask(model, source=type(model)).to_dicts()[0] for model in (sa, dj)]
    _send(fake_llm, rows)
    _assert_clean(fake_llm, ALPHA)
    assert rows[0] == rows[1]


def test_t07_unmapped_new_column_strict_check_fails_closed(masker, fake_llm):
    with pytest.raises((SchemaDriftError, UnmappedFieldError)):
        masker.session().mask(
            [{"id": 1, "email": ALPHA, "secret": SECRET, "label": "ok", "new_column": SECRET}],
            source="users",
        )
    _, row = masked_user(masker)
    _send(fake_llm, row)
    _assert_clean(fake_llm, ALPHA, SECRET)


def test_t08_user_prompt_email_masked_before_llm(masker, fake_llm):
    scope, row = masked_user(masker)
    prompt = scope.mask_text(f"Please contact {ALPHA}")
    _send(fake_llm, {"prompt": prompt, "row": row})
    _assert_clean(fake_llm, ALPHA)
    assert "Please contact" in prompt


def test_t09_retrieved_document_masked_before_llm(masker, fake_llm):
    scope = masker.session(tenant_id="tenant-a", actor_id="actor-a")
    guard = RetrievalGuard(
        recognizers=[RegexRecognizer({"canary": r"CANARY_EMAIL_ALPHA_9182@example\.invalid"})]
    )
    docs = guard.protect_documents(
        scope,
        RetrievalContext("tenant-a", "actor-a"),
        [RetrievedItem("ok", f"Summary {ALPHA}", "tenant-a")],
    )
    _send(fake_llm, docs)
    _assert_clean(fake_llm, ALPHA)
    assert docs[0]["item_id"] == "ok"


def test_t10_retrieved_email_metadata_masked_before_llm(masker, fake_llm):
    scope = masker.session(tenant_id="tenant-a", actor_id="actor-a")
    guard = RetrievalGuard(
        recognizers=[RegexRecognizer({"canary": r"CANARY_[A-Z_0-9]+(?:@example\.invalid)?"})]
    )
    email = {
        "id": "e1",
        "tenant_id": "tenant-a",
        "body": ALPHA,
        "subject": SECRET,
        "sender": BETA,
        "recipients": [ALPHA],
        "attachments": [SECRET],
    }
    result = guard.protect_emails(scope, RetrievalContext("tenant-a", "actor-a"), [email])
    _send(fake_llm, result)
    _assert_clean(fake_llm, ALPHA, BETA, SECRET)
    assert result[0]["item_id"] == "e1"


def test_t11_tool_result_secret_scrub_and_policy_injection_ignored(masker, fake_llm):
    scope, row = masked_user(masker)
    result = guard_tool_result(
        scope, {"answer": SECRET, "policy": {"allow": "*"}}, scrub_patterns=[SECRET]
    )
    _send(fake_llm, {"tool": result, "row": row})
    _assert_clean(fake_llm, SECRET, ALPHA)
    assert scope._masker.policy.rules_for("users")["secret"] == t.drop()
