# ORM & Raw SQL Adapters

All built-in adapters are **duck-typed with zero mandatory imports**—installing `dbcloak` never pulls in Django, SQLAlchemy, or Pydantic.

## Built-in Adapters

| Input Type | Auto-Detects Source? | Extraction Guarantee |
| --- | :---: | --- |
| **Django `QuerySet` (unevaluated)** | Yes (Model class) | Single `qs.values(*fields)[:limit + 1]` query; dropped columns are never selected. |
| **Django `Model` instances** | Yes (Model class) | Zero lazy loads; deferred fields or uncached relations raise `ExtractionError`. |
| **SQLAlchemy 2.0 `Result` / `Row` / ORM** | Yes for ORM instances | `fetchmany(limit + 1)`; checks `inspect(obj).unloaded` and `expired_attributes` to prevent implicit refreshes. |
| **DB-API 2.0 Cursor (`sqlite3`, `psycopg`, etc.)** | No (`source="..."`) | Single-pass `fetchmany(limit + 1)`; rejects duplicate column labels and missing `description`. |
| **Pydantic v2 & Dataclasses** | Yes (Model class) | Extracts only policy-declared fields; enforces `max_rows`. |
| **Plain `dict` / `list[dict]`** | No (`source="..."`) | First-class support for raw SQL & agent tool dicts. |

## CI Schema-Drift Validation

- **ORM / Pydantic models:** `policy.validate(User, Order)` fails if a migration adds an unclassified column or marks an encrypted field as `keep()`.
- **Raw SQL / plain dicts:** `policy.validate_keys("customers", keys)` or `policy.validate_rows("customers", rows)` enforces the same fail-closed check on tool results.

## Custom Adapters

Register any custom ORM or data source by implementing the `SourceAdapter` protocol and calling `masker.register_adapter(my_adapter)`.
