"""Policy: which transform applies to which field of which source."""

from __future__ import annotations

import dataclasses
import hashlib
import json
import re
from collections.abc import Collection, Iterable, Mapping, Sequence
from typing import TYPE_CHECKING, Any, Literal

from dbcloak.exceptions import PolicyError, SchemaDriftError
from dbcloak.recognizers import Recognizer, locale_pack
from dbcloak.transforms import (
    DropTransform,
    KeepTransform,
    NestedTransform,
    ScrubTextTransform,
    TokenTransform,
    Transform,
    _check_namespace,
)
from dbcloak.types import SourceKey, UnmappedBehavior

if TYPE_CHECKING:
    from dbcloak.metadata import MetadataReader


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


def _merge_rules(base: Mapping[str, Any], over: Mapping[str, Any]) -> dict[str, Any]:
    out = dict(base)
    for key, rule in over.items():
        current = out.get(key)
        if isinstance(rule, Mapping) and isinstance(current, dict):
            out[key] = _merge_rules(current, rule)
        else:
            out[key] = rule
    return out


def _serial_name(source: SourceKey) -> str:
    """String a source key is serialized as: its table name when it has one."""
    if isinstance(source, str):
        return source
    for value in (
        getattr(getattr(source, "_meta", None), "db_table", None),
        getattr(source, "__tablename__", None),
        getattr(getattr(source, "__table__", None), "name", None),
    ):
        if isinstance(value, str) and value:
            return value
    return source_name(source)


def _recognizer_from_dict(data: Any, registry: Mapping[str, Recognizer], where: str) -> Recognizer:
    if not isinstance(data, Mapping):
        raise PolicyError(f"invalid recognizer descriptor for {where}")
    kind, name = data.get("kind"), data.get("name")
    if isinstance(name, str) and name in registry:
        return registry[name]
    if kind == "locale":
        return locale_pack(data["locale"])
    if isinstance(name, str):
        hint = f"pass from_dict(..., recognizers={{{name!r}: recognizer}})"
    else:
        hint = "name the recognizer and pass it to from_dict(..., recognizers=...)"
    raise PolicyError(f"cannot restore {kind!r} recognizer for {where}: {hint}")


def _rule_from_dict(data: Any, where: str, registry: Mapping[str, Recognizer]) -> Any:
    kind = data.get("type") if isinstance(data, Mapping) else None
    try:
        if kind == "keep":
            return KeepTransform()
        if kind == "drop":
            return DropTransform()
        if kind == "token":
            leak_guard = data.get("leak_guard")
            if leak_guard is None or isinstance(leak_guard, bool):
                return TokenTransform(data["namespace"], leak_guard)
        elif kind == "nested":
            if isinstance(data["source"], str):
                return NestedTransform(data["source"])
        elif kind == "scrub_text":
            patterns = []
            for item in data["patterns"]:
                _check_namespace(item["namespace"])
                regex = re.compile(item["pattern"], item.get("flags", 0))
                if regex.match(""):
                    raise PolicyError(f"scrub_text pattern for {where} matches the empty string")
                patterns.append((item["namespace"], regex))
            recognizers = tuple(
                _recognizer_from_dict(item, registry, where) for item in data.get("recognizers", ())
            )
            return ScrubTextTransform(tuple(patterns), recognizers)
        elif kind == "json":
            fields = data["fields"]
            if isinstance(fields, Mapping):
                return {k: _rule_from_dict(v, f"{where}.{k}", registry) for k, v in fields.items()}
    except (KeyError, TypeError, ValueError, re.error) as exc:
        raise PolicyError(f"invalid {kind} rule for {where}: {exc!r}") from exc
    raise PolicyError(f"invalid rule for {where}: {data!r}")


def _describe_rule(rule: Any) -> str:
    if isinstance(rule, TokenTransform):
        guard = "" if rule.leak_guard is None else f", leak_guard={rule.leak_guard}"
        return f"token({rule.namespace}{guard})"
    if isinstance(rule, NestedTransform):
        return f"nested({_serial_name(rule.source)})"
    if isinstance(rule, ScrubTextTransform):
        parts = [namespace for namespace, _ in rule.patterns]
        parts += [type(r).__name__ for r in rule.recognizers]
        return f"scrub_text({', '.join(parts)})"
    if isinstance(rule, KeepTransform):
        return "keep"
    if isinstance(rule, DropTransform):
        return "drop"
    return type(rule).__name__


def _cell(text: str) -> str:
    return " ".join(text.replace("|", "\\|").split())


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

    def override(
        self,
        rules: Mapping[SourceKey, Mapping[str, Any]],
        *,
        unmapped: UnmappedBehavior | None = None,
    ) -> Policy:
        """Return a new policy with ``rules`` merged on top of this one.

        JSON key rules (dicts) are merged recursively; any other rule replaces the existing one.
        This policy is not modified.
        """
        merged: dict[SourceKey, Mapping[str, Any]] = dict(self._rules)
        for source, fields in rules.items():
            key = source
            if source in self._rules or any(_aliases(source) & _aliases(k) for k in self._rules):
                key = self.resolve_source(source)
            merged[key] = _merge_rules(merged.get(key, {}), fields)
        return type(self)(merged, unmapped=unmapped if unmapped is not None else self.unmapped)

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
        require_tenant_column: str | None = None,
        trusted_tenant_id: str | int | None = None,
        tenant_param_names: Collection[str] = (),
        params: Mapping[str, Any] | Sequence[Any] | None = None,
        tenant_id_type: Literal["str", "int"] = "str",
        strict_tenant_binding: bool = False,
    ) -> None:
        """Raise SQLGuardError if the statement violates this policy.

        ``require_tenant_column``/``trusted_tenant_id``/``tenant_param_names``/``params``/
        ``tenant_id_type``/``strict_tenant_binding`` add defense-in-depth tenant-filter AST and
        bound-parameter validation; see ``sql_guard.check_sql``. This does NOT replace database
        Row-Level Security (RLS) or parameterized queries.
        """
        from dbcloak.sql_guard import check_sql

        check_sql(
            self,
            sql,
            dialect=dialect,
            read_only=read_only,
            allow_star=allow_star,
            require_tenant_column=require_tenant_column,
            trusted_tenant_id=trusted_tenant_id,
            tenant_param_names=tenant_param_names,
            params=params,
            tenant_id_type=tenant_id_type,
            strict_tenant_binding=strict_tenant_binding,
        )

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

    def validate_database(
        self,
        engine: Any,
        tables: Mapping[SourceKey, str],
        *,
        reader: MetadataReader | None = None,
        encrypted_columns: Mapping[SourceKey, Iterable[str]] | None = None,
        allow_encrypted_keep: Mapping[SourceKey, Iterable[str]] | None = None,
        column_map: Mapping[SourceKey, Mapping[str, str]] | None = None,
    ) -> None:
        """Fail if live table columns and policy rules have drifted apart."""
        from dbcloak.metadata import validate_database

        validate_database(
            self,
            engine,
            tables,
            reader=reader,
            encrypted_columns=encrypted_columns,
            allow_encrypted_keep=allow_encrypted_keep,
            column_map=column_map,
        )

    @classmethod
    def scaffold(
        cls,
        engine: Any,
        tables: Mapping[str, str],
        *,
        reader: MetadataReader | None = None,
        encrypted_columns: Mapping[str, Iterable[str]] | None = None,
    ) -> str:
        """Return Python source for a starting policy covering ``tables``."""
        from dbcloak.metadata import scaffold_policy

        return scaffold_policy(engine, tables, reader=reader, encrypted_columns=encrypted_columns)

    def to_dict(self) -> dict[str, Any]:
        """JSON-serializable form of the policy. Class source keys become their table name."""

        def dump(rule: Any, where: str) -> dict[str, Any]:
            if isinstance(rule, dict):
                fields = {k: dump(v, f"{where}.{k}") for k, v in rule.items()}
                return {"type": "json", "fields": fields}
            kind = type(rule)
            if kind is KeepTransform:
                return {"type": "keep"}
            if kind is DropTransform:
                return {"type": "drop"}
            if kind is TokenTransform:
                out: dict[str, Any] = {"type": "token", "namespace": rule.namespace}
                if rule.leak_guard is not None:
                    out["leak_guard"] = rule.leak_guard
                return out
            if kind is NestedTransform:
                return {"type": "nested", "source": _serial_name(self.resolve_source(rule.source))}
            if kind is ScrubTextTransform:
                scrubbed: dict[str, Any] = {
                    "type": "scrub_text",
                    "patterns": [
                        {"namespace": ns, "pattern": rx.pattern, "flags": rx.flags}
                        for ns, rx in rule.patterns
                    ],
                }
                if rule.recognizers:
                    descriptions = []
                    for rec in rule.recognizers:
                        describe = getattr(rec, "describe", None)
                        descriptions.append(
                            describe()
                            if callable(describe)
                            else {"kind": "custom", "type": type(rec).__qualname__}
                        )
                    scrubbed["recognizers"] = descriptions
                return scrubbed
            raise PolicyError(f"rule for {where} ({kind.__name__}) cannot be serialized")

        sources: dict[str, Any] = {}
        for source, rules in self._rules.items():
            name = _serial_name(source)
            if name in sources:
                raise PolicyError(f"several sources serialize as {name!r}")
            sources[name] = {k: dump(v, f"{name}.{k}") for k, v in rules.items()}
        return {"unmapped": self.unmapped, "sources": sources}

    @classmethod
    def from_dict(
        cls, data: Mapping[str, Any], *, recognizers: Mapping[str, Recognizer] | None = None
    ) -> Policy:
        """Build a policy from the output of to_dict()."""
        sources = data.get("sources") if isinstance(data, Mapping) else None
        if not isinstance(sources, Mapping) or set(data) - {"unmapped", "sources"}:
            raise PolicyError("policy data must have 'sources' and, optionally, 'unmapped'")
        registry = recognizers or {}
        rules: dict[SourceKey, dict[str, Any]] = {}
        for name, fields in sources.items():
            if not isinstance(fields, Mapping):
                raise PolicyError(f"rules for source {name!r} must be an object")
            rules[name] = {
                k: _rule_from_dict(v, f"{name}.{k}", registry) for k, v in fields.items()
            }
        return cls(rules, unmapped=data.get("unmapped", "error"))

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, ensure_ascii=False)

    @classmethod
    def from_json(cls, text: str) -> Policy:
        try:
            data = json.loads(text)
        except ValueError as exc:
            raise PolicyError(f"policy is not valid JSON: {exc}") from exc
        return cls.from_dict(data)

    def fingerprint(self) -> str:
        """Stable 16-character id of the rules, independent of insertion order."""
        canonical = json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode()).hexdigest()[:16]

    def report(self) -> str:
        """Markdown table of every classified field, for security and privacy review."""
        rows: list[tuple[str, str, str, str]] = []

        def walk(source: str, rules: Mapping[str, Any], prefix: str) -> None:
            for field, rule in rules.items():
                if isinstance(rule, dict):
                    walk(source, rule, f"{prefix}{field}.")
                else:
                    rows.append(
                        (source, f"{prefix}{field}", rule.field_class, _describe_rule(rule))
                    )

        for key, rules in self._rules.items():
            walk(_serial_name(key), rules, "")
        lines = ["| Source | Field | Class | Rule |", "| --- | --- | --- | --- |"]
        lines += [f"| {' | '.join(_cell(c) for c in row)} |" for row in sorted(rows)]
        return "\n".join(lines)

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
