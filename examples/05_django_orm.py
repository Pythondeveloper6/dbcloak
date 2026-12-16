"""Example 5: Standalone Django ORM with Policy-Driven Extraction (1 SQL Query, Zero N+1).

Run with:
    uv run python examples/05_django_orm.py
"""

from __future__ import annotations

import django
from django.conf import settings

if not settings.configured:
    settings.configure(
        DATABASES={"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": ":memory:"}},
        INSTALLED_APPS=["django.contrib.contenttypes"],
        DEFAULT_AUTO_FIELD="django.db.models.BigAutoField",
    )
    django.setup()

from django.db import connection, models
from django.test.utils import CaptureQueriesContext

from dbcloak import Masker, Policy
from dbcloak import transforms as t


class Account(models.Model):
    email = models.EmailField()
    api_secret = models.CharField(max_length=128)
    tier = models.CharField(max_length=32)

    class Meta:
        app_label = "contenttypes"


def main() -> None:
    with connection.schema_editor() as editor:
        editor.create_model(Account)

    Account.objects.create(
        email="ops@example.com", api_secret="sk_live_secret_1", tier="enterprise"
    )
    Account.objects.create(email="dev@example.com", api_secret="sk_live_secret_2", tier="starter")

    policy = Policy(
        {
            Account: {
                "id": t.token("account"),
                "email": t.token("email"),
                "api_secret": t.drop(),  # Never even selected by SQL!
                "tier": t.keep(),
            }
        },
        unmapped="error",
    )

    # Fails CI if a migration adds an unclassified column to Account
    policy.validate(Account)

    masker = Masker(policy)
    with masker.session() as s:
        with CaptureQueriesContext(connection) as queries:
            batch = s.mask(Account.objects.filter(tier="enterprise"), max_rows=100)

        print(f"SQL queries executed: {len(queries)}")
        print(f"SQL issued: {queries[0]['sql']}")
        print("\nMasked payload sent to LLM:")
        print(batch.to_markdown())

        row = batch.to_dicts()[0]
        print("\nUnmasked LLM reply:")
        print(s.unmask(f"Enterprise account {row['id']} is owned by {row['email']}."))


if __name__ == "__main__":
    main()
