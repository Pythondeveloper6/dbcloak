"""Check and scaffold policies against live database metadata."""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

from dbcloak.exceptions import SchemaDriftError
from dbcloak.transforms import KeepTransform, ScrubTextTransform
from dbcloak.types import SourceKey

if TYPE_CHECKING:
    from dbcloak.policy import Policy

__all__ = [
    "ColumnInfo",
    "MetadataReader",
    "SQLAlchemyMetadataReader",
    "scaffold_policy",
    "validate_database",
]


@dataclass(frozen=True)
class ColumnInfo:
    name: str
    encrypted: bool = False
    type_name: str = ""


@runtime_checkable
class MetadataReader(Protocol):
    def table_columns(
        self, engine: Any, table: str, *, schema: str | None = None
    ) -> list[ColumnInfo]: ...


class SQLAlchemyMetadataReader:
    """Read columns with SQLAlchemy; on SQL Server also flag Always Encrypted columns."""

    def table_columns(
        self, engine: Any, table: str, *, schema: str | None = None
    ) -> list[ColumnInfo]:
        try:
            from sqlalchemy import inspect as sa_inspect
            from sqlalchemy import text
        except ImportError as exc:
            raise ImportError(
                "Install dbcloak[sqlalchemy] (`pip install 'dbcloak[sqlalchemy]'`) "
                "or pass your own MetadataReader."
            ) from exc

        columns = [
            ColumnInfo(name=col["name"], type_name=str(col["type"]))
            for col in sa_inspect(engine).get_columns(table, schema=schema)
        ]
        if engine.dialect.name != "mssql":
            return columns

        quote = engine.dialect.identifier_preparer.quote_identifier
        qualified = ".".join(quote(part) for part in (schema, table) if part)
        # shortcut: sys.columns of the current database only, qualify it for cross-database schemas
        query = text(
            "SELECT name, CASE WHEN encryption_type IS NOT NULL THEN 1 ELSE 0 END "
            "FROM sys.columns WHERE object_id = OBJECT_ID(:qualified)"
        )
        with engine.connect() as conn:
            flags = {
                name: bool(flag) for name, flag in conn.execute(query, {"qualified": qualified})
            }
        unread = [col.name for col in columns if col.name not in flags]
        if unread:
            raise SchemaDriftError(
                f"could not read encryption metadata from sys.columns for {qualified}: "
                f"{', '.join(unread)}"
            )
        return [replace(col, encrypted=flags[col.name]) for col in columns]


def _read(reader: MetadataReader | None, engine: Any, qualified: str) -> list[ColumnInfo]:
    schema, _, table = qualified.rpartition(".")
    return (reader or SQLAlchemyMetadataReader()).table_columns(
        engine, table, schema=schema or None
    )


def _sends_in_clear(rule: Any) -> bool:
    if isinstance(rule, Mapping):
        return any(_sends_in_clear(child) for child in rule.values())
    return isinstance(rule, (KeepTransform, ScrubTextTransform))


def validate_database(
    policy: Policy,
    engine: Any,
    tables: Mapping[SourceKey, str],
    *,
    reader: MetadataReader | None = None,
    encrypted_columns: Mapping[SourceKey, Iterable[str]] | None = None,
    allow_encrypted_keep: Mapping[SourceKey, Iterable[str]] | None = None,
    column_map: Mapping[SourceKey, Mapping[str, str]] | None = None,
) -> None:
    """Fail if database columns are unclassified or encrypted columns are sent in clear.

    ``tables`` maps each policy source to ``"table"`` or ``"schema.table"``. The
    ``encrypted_columns``, ``allow_encrypted_keep``, and ``column_map`` use the same source keys.
    ``column_map`` maps reshaped result keys to bare or qualified database column names.
    """
    from dbcloak.policy import source_name

    encrypted_columns = encrypted_columns or {}
    allow_encrypted_keep = allow_encrypted_keep or {}
    column_map = column_map or {}
    problems = [
        f"{option} references source {source_name(source)!r}, which is not in tables"
        for option, mapping in (
            ("encrypted_columns", encrypted_columns),
            ("allow_encrypted_keep", allow_encrypted_keep),
            ("column_map", column_map),
        )
        for source in mapping
        if source not in tables
    ]
    for source, qualified in tables.items():
        rules = policy.rules_for(source)
        columns = _read(reader, engine, qualified)
        if not columns:
            problems.append(f"no columns found for table {qualified!r}")
            continue
        # Casefolded: many databases treat identifiers case-insensitively, and this fails closed.
        declared = {name.casefold(): name for name in encrypted_columns.get(source, ())}
        allowed = {name.casefold() for name in allow_encrypted_keep.get(source, ())}
        present = {col.name.casefold() for col in columns}
        problems.extend(
            f"encrypted_columns references {qualified}.{name}, which does not exist"
            for folded, name in declared.items()
            if folded not in present
        )
        aliases = column_map.get(source, {})
        names = {col.name for col in columns}
        result_keys: dict[str, list[str]] = {}
        for key, target in aliases.items():
            qualifier, _, column = target.rpartition(".")
            if target in names:
                column = target
                qualifier = ""
            if column not in names or (
                qualifier and qualifier not in (qualified, qualified.rsplit(".", 1)[-1])
            ):
                problems.append(f"column_map references unknown column {target!r} for {qualified}")
            elif key not in rules:
                problems.append(f"column_map references {key!r}, which has no policy rule")
            else:
                result_keys.setdefault(column, []).append(key)
        for col in columns:
            keys = result_keys.get(col.name, [])
            if col.name in rules and col.name not in aliases:
                keys = [*keys, col.name]
            if not keys:
                if policy.unmapped == "error":
                    problems.append(f"{qualified}.{col.name} has no policy rule")
                continue
            folded = col.name.casefold()
            encrypted = col.encrypted or folded in declared
            if (
                encrypted
                and folded not in allowed
                and any(_sends_in_clear(rules[key]) for key in keys)
            ):
                problems.append(
                    f"{qualified}.{col.name} is an encrypted column but its rule sends it in "
                    "clear; add it to allow_encrypted_keep if intended"
                )
    if problems:
        raise SchemaDriftError("\n".join(problems))


_TOKEN_NAMES = (
    ("email", re.compile(r"(?:^|_)e_?mail(?:_?address)?$", re.IGNORECASE)),
    ("phone", re.compile(r"(?:^|_)(?:phone|mobile)(?:_?(?:number|no))?$", re.IGNORECASE)),
)


def _literal(value: str) -> str:
    # A JSON string is a valid Python string literal; database names never reach code unescaped.
    return json.dumps(value, ensure_ascii=False)


def scaffold_policy(
    engine: Any,
    tables: Mapping[str, str],
    *,
    reader: MetadataReader | None = None,
    encrypted_columns: Mapping[str, Iterable[str]] | None = None,
) -> str:
    """Return Python source for a starting Policy. Every suggested rule drops or tokenizes."""
    lines = [
        "from dbcloak import Policy",
        "from dbcloak import transforms as t",
        "",
        "policy = Policy(",
        "    {",
    ]
    for source, qualified in tables.items():
        declared = {name.casefold() for name in (encrypted_columns or {}).get(source, ())}
        lines.append(f"        {_literal(source)}: {{")
        for col in _read(reader, engine, qualified):
            rule = "t.drop()"
            note = "TODO: review"
            if col.encrypted or col.name.casefold() in declared:
                note = "encrypted"
                for namespace, pattern in _TOKEN_NAMES:
                    if pattern.search(col.name):
                        rule = f't.token("{namespace}")'
                        break
            type_name = " ".join(col.type_name.split())  # a newline would end the comment
            if type_name:
                note += f" ({type_name})"
            lines.append(f"            {_literal(col.name)}: {rule},  # {note}")
        lines.append("        },")
    lines += ["    }", ")", ""]
    return "\n".join(lines)
