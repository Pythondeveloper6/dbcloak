"""Policy: which transform applies to which field of which source."""

from __future__ import annotations

import dataclasses
import json
from collections.abc import Iterable, Mapping
from typing import Any

from dbcloak.exceptions import PolicyError, SchemaDriftError
from dbcloak.transforms import (
    DropTransform,
    KeepTransform,
    NestedTransform,
    ScrubTextTransform,
    Transform,
)
from dbcloak.types import SourceKey, UnmappedBehavior


def _aliases(source: SourceKey) -> set[str]:
    """String names a source key answers to. Class names are deliberately not aliases."""
    if isinstance(source, str):
        return {source}
    names: set[str] = set()
    meta = getattr(source, "_meta", None)
    for value in (
        getattr(meta, "db_table", None),
        getattr(meta, "label", None),
        getattr(meta, "label_lower", None),
        getattr(source, "__tablename__", None),
        getattr(getattr(source, "__table__", None), "name", None),
    ):
        if isinstance(value, str) and value:
            names.add(value)
    return names


def source_name(source: SourceKey) -> str:
    """Human-readable source name for errors, audit events and token metadata."""
    if isinstance(source, type):
        return f"{source.__module__}.{source.__qualname__}"
    return str(source)


def _copy_rules(rules: Mapping[str, Any], where: str) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, rule in rules.items():
        if isinstance(rule, Mapping):
            out[key] = _copy_rules(rule, f"{where}.{key}")
        elif isinstance(rule, Transform) and type(rule) is not Transform:
            out[key] = rule
        else:
            raise PolicyError(f"rule for {where}.{key} must be a Transform or a dict, got {rule!r}")
    return out


def _model_schema(model: Any) -> tuple[list[tuple[set[str], str]], set[str]]:
    """Return ([(names of one column, field type name)], names of relations)."""
    columns: list[tuple[set[str], str]] = []
    relations: set[str] = set()
    meta = getattr(model, "_meta", None)
    table = getattr(model, "__table__", None)
    model_fields = getattr(model, "model_fields", None)
    if meta is not None and hasattr(meta, "concrete_fields"):
        for f in meta.concrete_fields:
            columns.append(({f.name, f.attname}, type(f).__name__))
        for f in meta.get_fields():
            if f.is_relation:
                accessor = getattr(f, "get_accessor_name", None)
                relations.add((accessor() if accessor else None) or f.name)
    elif table is not None:
        mapper = getattr(model, "__mapper__", None)
        if mapper is not None:
            for attr in mapper.column_attrs:
                col = attr.columns[0]
                columns.append(({attr.key}, type(getattr(col, "type", None)).__name__))
            relations.update(mapper.relationships.keys())
        else:
            for col in table.columns:
                columns.append(({col.key}, type(col.type).__name__))
    elif isinstance(model_fields, Mapping):
        for name, info in model_fields.items():
            annotation = getattr(info, "annotation", None)
            columns.append(({name}, getattr(annotation, "__name__", str(annotation))))
        for name in getattr(model, "model_computed_fields", {}):
            columns.append(({name}, "computed"))
    elif dataclasses.is_dataclass(model):
        for dc_field in dataclasses.fields(model):
            type_name = getattr(dc_field.type, "__name__", str(dc_field.type))
            columns.append(({dc_field.name}, type_name))
    else:
        raise PolicyError(f"cannot inspect fields of {model!r}")
    return columns, relations


class Policy:
    """Field rules per source. ``unmapped`` decides what happens to unclassified keys."""

    def __init__(
        self,
        rules: Mapping[SourceKey, Mapping[str, Any]],
        *,
        unmapped: UnmappedBehavior = "error",
    ) -> None:
        if unmapped not in ("error", "drop"):
            raise PolicyError(f"unmapped must be 'error' or 'drop', got {unmapped!r}")
        self.unmapped: UnmappedBehavior = unmapped
        self._rules: dict[SourceKey, dict[str, Any]] = {
            source: _copy_rules(fields, source_name(source)) for source, fields in rules.items()
        }
        for fields in self._rules.values():
            self._check_nested_targets(fields)

    def _check_nested_targets(self, rules: Mapping[str, Any]) -> None:
        for rule in rules.values():
            if isinstance(rule, dict):
                self._check_nested_targets(rule)
            elif isinstance(rule, NestedTransform):
                self.resolve_source(rule.source)

    def resolve_source(self, source: SourceKey) -> SourceKey:
        """Map a model class, table name or other key to the key used in the rules."""
        if source in self._rules:
            return source
        aliases = _aliases(source)
        matches = [key for key in self._rules if aliases & _aliases(key)]
        if len(matches) == 1:
            return matches[0]
        if matches:
            raise PolicyError(f"source {source_name(source)!r} matches several policy entries")
        raise PolicyError(f"no policy rules for source {source_name(source)!r}")

    def rules_for(self, source: SourceKey) -> Mapping[str, Any]:
        return self._rules[self.resolve_source(source)]

    def check_sql(
        self,
        sql: str,
        *,
        dialect: str | None = None,
        read_only: bool = True,
        allow_star: bool = False,
    ) -> None:
        """Raise SQLGuardError if the statement violates this policy."""
        from dbcloak.sql_guard import check_sql

        check_sql(self, sql, dialect=dialect, read_only=read_only, allow_star=allow_star)

    def fields_for(self, source: SourceKey) -> tuple[list[str], dict[str, list[str]]]:
        """Return (non-dropped top-level fields, {relation: its non-dropped fields}).

        Deeper relations are flattened into the field list of their top-level relation as
        ``"child__field"``, which is what the adapters expect. A relation that leads back to a
        source already on the path is left out, so self-referencing policies terminate.
        """

        def subfields(key: SourceKey, seen: frozenset[SourceKey]) -> list[str]:
            fields: list[str] = []
            for name, rule in self._rules[key].items():
                if isinstance(rule, DropTransform):
                    continue
                if isinstance(rule, NestedTransform):
                    target = self.resolve_source(rule.source)
                    if target not in seen:
                        fields.extend(f"{name}__{f}" for f in subfields(target, seen | {target}))
                else:
                    fields.append(name)
            return fields

        root = self.resolve_source(source)
        top: list[str] = []
        nested: dict[str, list[str]] = {}
        for name, rule in self._rules[root].items():
            if isinstance(rule, DropTransform):
                continue
            if isinstance(rule, NestedTransform):
                target = self.resolve_source(rule.source)
                if target == root:
                    continue
                nested[name] = subfields(target, frozenset({root, target}))
            top.append(name)
        return top, nested

    def unknown_keys(self, source: SourceKey, row: Mapping[str, Any]) -> list[str]:
        """Dotted paths of keys in ``row`` (including JSON and nested rows) that have no rule."""
        found: list[str] = []

        def walk(rules: Mapping[str, Any], value: Any, prefix: str) -> None:
            if isinstance(value, (list, tuple)):
                for item in value:
                    walk(rules, item, prefix)
            elif isinstance(value, Mapping):
                for key, item in value.items():
                    rule = rules.get(key)
                    if rule is None:
                        found.append(f"{prefix}{key}")
                    elif isinstance(rule, NestedTransform):
                        walk(self.rules_for(rule.source), item, f"{prefix}{key}.")
                    elif isinstance(rule, dict):
                        if isinstance(item, (str, bytes, bytearray)):
                            try:
                                item = json.loads(item)
                            except ValueError:
                                continue  # masking itself fails closed on unparseable JSON
                        walk(rule, item, f"{prefix}{key}.")

        walk(self.rules_for(source), row, "")
        return list(dict.fromkeys(found))

    def validate(self, *models: Any, allow_encrypted_keep: set[str] | None = None) -> None:
        """Fail if model fields and policy rules have drifted apart. Meant for CI."""
        allowed = allow_encrypted_keep or set()
        problems: list[str] = []
        for model in models:
            rules = self.rules_for(model)
            name = source_name(model)
            columns, relations = _model_schema(model)
            known = set(relations)
            for names, type_name in columns:
                known |= names
                mapped = [n for n in names if n in rules]
                if not mapped and self.unmapped == "error":
                    problems.append(f"{name}.{min(names, key=len)} has no policy rule")
                if "Encrypted" in type_name or "Crypt" in type_name:
                    for n in mapped:
                        exposed = isinstance(rules[n], (KeepTransform, ScrubTextTransform))
                        if exposed and not allowed & {n, f"{name}.{n}"}:
                            problems.append(
                                f"{name}.{n} is an encrypted field ({type_name}) but its rule "
                                "sends it in clear; add it to allow_encrypted_keep if intended"
                            )
            problems.extend(
                f"policy references {name}.{key}, which does not exist on the model"
                for key in rules
                if key not in known
            )
        if problems:
            raise SchemaDriftError("\n".join(problems))

    def validate_keys(self, source: SourceKey, keys: Iterable[str]) -> None:
        """Fail if any of ``keys`` is unclassified (under ``unmapped='error'``)."""
        rules = self.rules_for(source)
        unknown = [key for key in keys if key not in rules]
        if unknown and self.unmapped == "error":
            raise SchemaDriftError(
                f"unclassified keys for source {source_name(source)!r}: {', '.join(unknown)}"
            )

    def validate_rows(self, source: SourceKey, rows: Iterable[Mapping[str, Any]]) -> None:
        """Like validate_keys, but also walks nested JSON keys and nested relations."""
        unknown: dict[str, None] = {}
        for row in rows:
            unknown.update(dict.fromkeys(self.unknown_keys(source, row)))
        if unknown and self.unmapped == "error":
            raise SchemaDriftError(
                f"unclassified keys for source {source_name(source)!r}: {', '.join(unknown)}"
            )
