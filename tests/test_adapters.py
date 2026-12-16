import sqlite3
from contextlib import closing
from dataclasses import dataclass
from types import SimpleNamespace

import django
import pytest
from django.conf import settings
from django.db import connection, models
from django.test.utils import CaptureQueriesContext, isolate_apps
from pydantic import BaseModel
from sqlalchemy import String, create_engine, select, text
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, load_only, mapped_column

from dbcloak import (
    ExtractionError,
    Masker,
    Policy,
    RowLimitExceeded,
    SchemaDriftError,
    UnmappedFieldError,
)
from dbcloak import transforms as t

EMAIL = "person@example.test"


@pytest.fixture
def django_data():
    if not settings.configured:
        settings.configure(
            INSTALLED_APPS=["django.contrib.contenttypes"],
            DATABASES={"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": ":memory:"}},
        )
        django.setup()

    with isolate_apps("django.contrib.contenttypes"):

        class EncryptedTextField(models.TextField):
            pass

        class Contact(models.Model):
            email = models.EmailField(null=True)
            secret = EncryptedTextField()

            class Meta:
                app_label = "contenttypes"

        class Ticket(models.Model):
            contact = models.ForeignKey(
                Contact, null=True, on_delete=models.CASCADE, related_name="tickets"
            )
            watchers = models.ManyToManyField(Contact, related_name="watched_tickets")

            class Meta:
                app_label = "contenttypes"

        with connection.schema_editor() as schema:
            schema.create_model(Contact)
            schema.create_model(Ticket)
        try:
            contact = Contact.objects.create(email=EMAIL, secret="sealed")
            empty_contact = Contact.objects.create(email=None, secret="sealed")
            Ticket.objects.create(contact=contact)
            Ticket.objects.create(contact=None)
            Ticket.objects.create(contact=empty_contact)
            yield SimpleNamespace(Contact=Contact, Ticket=Ticket, contact=contact)
        finally:
            with connection.schema_editor() as schema:
                schema.delete_model(Ticket)
                schema.delete_model(Contact)


def test_django_queryset_and_cached_instances(django_data):
    Contact, Ticket = django_data.Contact, django_data.Ticket
    policy = Policy(
        {
            Ticket: {"contact": t.nested(Contact)},
            Contact: {"email": t.keep()},
        }
    )
    session = Masker(policy).session()
    queryset = Ticket.objects.order_by("pk")
    expected = [{"contact": {"email": EMAIL}}, {"contact": None}, {"contact": {"email": None}}]
    with CaptureQueriesContext(connection) as queries:
        assert session.mask(queryset).to_dicts() == expected
    assert len(queries) == 1
    assert queryset._result_cache is None

    cached = queryset.select_related("contact")
    instances = list(cached)
    with CaptureQueriesContext(connection) as queries:
        assert session.mask(cached).to_dicts() == expected
        assert session.mask(instances).to_dicts() == expected
    assert len(queries) == 0


@pytest.mark.parametrize("relation", ["tickets", "watched_tickets", "watchers"])
def test_django_queryset_rejects_to_many_before_query(django_data, relation):
    Contact, Ticket = django_data.Contact, django_data.Ticket
    parent, child = (Ticket, Contact) if relation == "watchers" else (Contact, Ticket)
    policy = Policy({parent: {relation: t.nested(child)}, child: {"id": t.keep()}})
    with (
        CaptureQueriesContext(connection) as queries,
        pytest.raises(ExtractionError, match=r"shared token namespace.*prefetched instances"),
    ):
        Masker(policy).session().mask(parent.objects.all(), max_rows=1)
    assert len(queries) == 0


def test_django_queryset_rejects_to_many_below_to_one(django_data):
    Contact, Ticket = django_data.Contact, django_data.Ticket
    policy = Policy(
        {
            Ticket: {"contact": t.nested(Contact)},
            Contact: {"tickets": t.nested("related_tickets")},
            "related_tickets": {"id": t.keep()},
        }
    )
    with (
        CaptureQueriesContext(connection) as queries,
        pytest.raises(ExtractionError, match="contact__tickets"),
    ):
        Masker(policy).session().mask(Ticket.objects.all())
    assert len(queries) == 0


def test_django_drops_all_nested_fields_but_preserves_relation_presence(django_data):
    Contact, Ticket = django_data.Contact, django_data.Ticket
    policy = Policy({Ticket: {"contact": t.nested(Contact)}, Contact: {"email": t.drop()}})
    rows = Masker(policy).session().mask(Ticket.objects.order_by("pk")).to_dicts()
    assert rows == [{"contact": {}}, {"contact": None}, {"contact": {}}]


def test_django_missing_data_never_queries(django_data):
    Contact, Ticket = django_data.Contact, django_data.Ticket
    contact = Contact.objects.only("id").get(pk=django_data.contact.pk)
    ticket = Ticket.objects.exclude(contact=None).first()
    policy = Policy({Ticket: {"contact": t.nested(Contact)}, Contact: {"email": t.keep()}})
    session = Masker(policy).session()
    with CaptureQueriesContext(connection) as queries:
        with pytest.raises(ExtractionError, match=r"email.*deferred"):
            session.mask(contact)
        with pytest.raises(ExtractionError, match=r"contact.*uncached"):
            session.mask(ticket)
    assert len(queries) == 0
    with pytest.raises(RowLimitExceeded):
        session.mask(Ticket.objects.order_by("pk"), max_rows=2)


def test_django_validate_drift_and_encrypted_keep(django_data):
    Contact = django_data.Contact
    policy = Policy({Contact: {"id": t.keep(), "email": t.keep(), "secret": t.drop()}})
    policy.validate(Contact)
    drifted = Policy({Contact: {"id": t.keep(), "old_email": t.keep(), "secret": t.drop()}})
    with pytest.raises(SchemaDriftError, match=r"(?s)email has no policy rule.*old_email.*exist"):
        drifted.validate(Contact)
    exposes_secret = Policy({Contact: {"id": t.keep(), "email": t.keep(), "secret": t.keep()}})
    with pytest.raises(SchemaDriftError, match="secret is an encrypted field"):
        exposes_secret.validate(Contact)
    exposes_secret.validate(Contact, allow_encrypted_keep={"secret"})


class Base(DeclarativeBase):
    pass


class Person(Base):
    __tablename__ = "person"
    id: Mapped[int] = mapped_column(primary_key=True)
    email: Mapped[str] = mapped_column(String)


@pytest.fixture
def sqlalchemy_db():
    engine = create_engine("sqlite://")
    try:
        Base.metadata.create_all(engine)
        with Session(engine) as db:
            db.add_all([Person(id=1, email=EMAIL), Person(id=2, email="other@example.test")])
            db.commit()
            yield db
    finally:
        engine.dispose()


def test_sqlalchemy_result_scalar_result_and_row_mapping(sqlalchemy_db):
    db = sqlalchemy_db
    rules = {"id": t.keep(), "email": t.keep()}
    policy = Policy({Person: rules, "people": rules})
    policy.validate(Person)
    session = Masker(policy).session()
    expected = [{"id": 1, "email": EMAIL}, {"id": 2, "email": "other@example.test"}]
    columns = select(Person.id, Person.email).order_by(Person.id)
    orm = select(Person).order_by(Person.id)

    result = db.execute(columns)
    assert session.mask(result, source="people").to_dicts() == expected
    assert result.fetchone() is None
    assert session.mask(db.scalars(orm), source=Person).to_dicts() == expected
    assert (
        session.mask(db.execute(columns).first()._mapping, source="people").to_dicts()
        == (expected[:1])
    )
    assert session.mask(db.execute(columns).first(), source="people").to_dicts() == expected[:1]
    assert session.mask(db.scalars(orm).all()).to_dicts() == expected

    with pytest.raises(SchemaDriftError, match="email has no policy rule"):
        Policy({Person: {"id": t.keep()}}).validate(Person)
    with pytest.raises(ExtractionError, match="Duplicate SQLAlchemy result labels"):
        session.mask(db.execute(text("SELECT 1 AS id, 2 AS id")), source="people")
    with pytest.raises(ExtractionError, match="Duplicate SQLAlchemy row labels"):
        session.mask(db.execute(text("SELECT 1 AS id, 2 AS id")).one(), source="people")
    with pytest.raises(RowLimitExceeded):
        session.mask(db.scalars(orm), source=Person, max_rows=1)


@pytest.mark.parametrize("state", ["unloaded", "expired", "detached"])
def test_sqlalchemy_unavailable_fields_raise_extraction_error(sqlalchemy_db, state):
    db = sqlalchemy_db
    person = db.scalars(select(Person).where(Person.id == 1).options(load_only(Person.id))).one()
    if state == "expired":
        assert person.email == EMAIL
        db.expire(person, ["email"])
    elif state == "detached":
        db.expunge(person)
    session = Masker(Policy({Person: {"id": t.keep(), "email": t.keep()}})).session()
    with pytest.raises(ExtractionError, match=r"email.*unloaded or expired"):
        session.mask(person)


def test_dbapi_consumption_limits_and_description():
    policy = Policy({"rows": {"id": t.keep()}})
    session = Masker(policy).session()
    with closing(sqlite3.connect(":memory:")) as db, closing(db.cursor()) as cursor:
        with pytest.raises(ExtractionError, match="no result description"):
            session.mask(cursor, source="rows")
        cursor.execute("SELECT 1 AS id UNION ALL SELECT 2")
        policy.validate_keys("rows", [column[0] for column in cursor.description])
        assert session.mask(cursor, source="rows").to_dicts() == [{"id": 1}, {"id": 2}]
        assert session.mask(cursor, source="rows").to_dicts() == []
        cursor.execute("SELECT 1 AS id UNION ALL SELECT 2 UNION ALL SELECT 3")
        with pytest.raises(RowLimitExceeded):
            session.mask(cursor, source="rows", max_rows=1)
        assert cursor.fetchone() == (3,)
        cursor.execute("SELECT 1 AS id, 2 AS id")
        with pytest.raises(ExtractionError, match="Duplicate cursor column names"):
            session.mask(cursor, source="rows")
        cursor.execute("SELECT 1 AS id, 2 AS extra")
        with pytest.raises(SchemaDriftError, match="extra"):
            policy.validate_keys("rows", [column[0] for column in cursor.description])
        with pytest.raises(UnmappedFieldError, match="extra"):
            session.mask(cursor, source="rows")


@dataclass
class DataclassRecord:
    email: str
    extra: str


class PydanticRecord(BaseModel):
    email: str
    extra: str


@pytest.mark.parametrize("record_type", [DataclassRecord, PydanticRecord, dict])
def test_mapping_and_model_adapters_handle_unmapped_fields(record_type):
    row = record_type(email=EMAIL, extra="private")
    source = "rows" if record_type is dict else record_type
    explicit = {"source": source} if record_type is dict else {}
    rules = {source: {"email": t.token("email")}}
    with pytest.raises(UnmappedFieldError, match="extra"):
        Masker(Policy(rules, unmapped="error")).session().mask(row, **explicit)
    session = Masker(Policy(rules, unmapped="drop")).session()
    [masked] = session.mask(row, **explicit).to_dicts()
    assert set(masked) == {"email"}
    assert masked["email"] != EMAIL
    assert session.unmask(masked["email"]) == EMAIL


@pytest.mark.parametrize(
    "payload",
    [
        {"profile": {"email": EMAIL, "extra": "private"}},
        '{"profile": {"email": "person@example.test", "extra": "private"}}',
    ],
)
def test_nested_json_keys_are_checked_and_masked(payload):
    row = {"payload": payload}
    rules = {"rows": {"payload": {"profile": {"email": t.token("email")}}}}
    with pytest.raises(UnmappedFieldError, match=r"payload\.profile\.extra"):
        Masker(Policy(rules, unmapped="error")).session().mask(row, source="rows")
    session = Masker(Policy(rules, unmapped="drop")).session()
    [masked] = session.mask(row, source="rows").to_dicts()
    profile = masked["payload"]["profile"]
    assert set(profile) == {"email"}
    assert session.unmask(profile["email"]) == EMAIL
