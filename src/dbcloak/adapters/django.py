"""Extraction for Django models and QuerySets."""

from collections.abc import Iterator, Mapping, Sequence
from typing import Any, cast

from dbcloak.adapters.mapping import bounded
from dbcloak.adapters.models import first, split_projection
from dbcloak.exceptions import ExtractionError
from dbcloak.types import SourceKey


def _is_queryset(data: Any) -> bool:
    return any(cls.__module__.startswith("django.db.models") for cls in type(data).__mro__) and all(
        hasattr(data, name) for name in ("model", "values", "_result_cache")
    )


def _is_model(data: Any) -> bool:
    return (
        not isinstance(data, type)
        and hasattr(data, "_state")
        and hasattr(getattr(data, "_meta", None), "concrete_fields")
    )


def _model_row(
    obj: Any,
    fields: Sequence[str] | None,
    nested_fields: Mapping[str, Sequence[str]],
    path: tuple[int, ...] = (),
) -> dict[str, Any]:
    if len(path) > 5 or id(obj) in path:
        raise ExtractionError("Relation traversal exceeded depth 5 or encountered a cycle")

    concrete = obj._meta.concrete_fields
    attnames = {name: field.attname for field in concrete for name in (field.name, field.attname)}
    deferred = obj.get_deferred_fields()
    names = [field.attname for field in concrete] if fields is None else fields
    row: dict[str, Any] = {}
    for name in names:
        if name in nested_fields:
            continue
        if name not in attnames:
            raise ExtractionError(f"Unknown concrete field {name!r}")
        attname = attnames[name]
        if attname in deferred or attname not in vars(obj):
            raise ExtractionError(f"Field {name!r} is deferred. Include it in .only().")
        row[name] = vars(obj)[attname]

    cache = obj._state.fields_cache
    for relation, subfields in nested_fields.items():
        if relation not in cache:
            raise ExtractionError(f"Relation {relation!r} is uncached. Use .select_related().")
        related = cache[relation]
        if related is not None and not _is_model(related):
            raise ExtractionError(f"Relation {relation!r} must be a to-one model relation")
        child_fields, child_nested = split_projection(subfields)
        row[relation] = (
            None
            if related is None
            else _model_row(related, child_fields, child_nested, (*path, id(obj)))
        )
    return row


class DjangoAdapter:
    def can_handle(self, data: Any) -> bool:
        return _is_queryset(data) or _is_model(first(data))

    def source(self, data: Any) -> SourceKey | None:
        if _is_queryset(data):
            return cast(SourceKey, data.model)
        obj = first(data)
        return cast(SourceKey, type(obj)) if _is_model(obj) else None

    def rows(
        self,
        data: Any,
        fields: Sequence[str] | None,
        limit: int,
        *,
        nested_fields: Mapping[str, Sequence[str]] | None = None,
    ) -> Iterator[Mapping[str, Any]]:
        nested = nested_fields or {}
        if _is_queryset(data) and data._result_cache is None:
            if fields is None and not nested:
                yield from bounded(data.values()[: limit + 1], limit)
                return
            names = (
                [field.attname for field in data.model._meta.concrete_fields]
                if fields is None
                else fields
            )
            from django.core.exceptions import FieldDoesNotExist  # type: ignore[import-untyped]
            from django.db.models import Value  # type: ignore[import-untyped]

            leaves = [
                (relation, *name.split("__"))
                for relation, subfields in nested.items()
                for name in subfields
            ]
            if any(len(path) > 6 for path in leaves):
                raise ExtractionError("Relation traversal exceeded depth 5")
            relation_models: dict[tuple[str, ...], Any] = {(): data.model}
            paths = dict.fromkeys(
                [(name,) for name in nested]
                + [path[:depth] for path in leaves for depth in range(2, len(path))]
            )
            for path in paths:
                model = relation_models[path[:-1]]
                name = path[-1]
                try:
                    field = model._meta.get_field(name)
                except FieldDoesNotExist:
                    field = next(
                        (
                            candidate
                            for candidate in model._meta.related_objects
                            if candidate.get_accessor_name() == name
                        ),
                        None,
                    )
                if field is not None and (field.one_to_many or field.many_to_many):
                    raise ExtractionError(
                        f"Relation {'__'.join(path)!r} is to-many. Query the child table "
                        "separately with a shared token namespace or mask prefetched instances "
                        "of the child model."
                    )
                if field is None or not (field.many_to_one or field.one_to_one):
                    raise ExtractionError(f"Expected a to-one relation at {'__'.join(path)!r}")
                relation_models[path] = field.related_model

            flat = [name for name in names if name not in nested]
            presence = {path: "__".join((*path, "pk")) for path in paths}
            columns = dict.fromkeys([*flat, *presence.values(), *map("__".join, leaves)])
            if not columns:
                for _ in bounded(data.values_list(Value(1))[: limit + 1], limit):
                    yield {}
                return
            for projected in bounded(data.values(*columns)[: limit + 1], limit):
                row = {name: projected[name] for name in flat}
                targets: dict[tuple[str, ...], dict[str, Any]] = {(): row}
                for path, column in presence.items():
                    parent = targets.get(path[:-1])
                    if parent is not None:
                        if projected[column] is None:
                            parent[path[-1]] = None
                        else:
                            parent[path[-1]] = targets[path] = {}
                for path in leaves:
                    target = targets.get(path[:-1])
                    if target is not None:
                        target[path[-1]] = projected["__".join(path)]
                yield row
            return

        if _is_queryset(data):
            batch = bounded(data._result_cache, limit)
        elif _is_model(data):
            batch = bounded((data,), limit)
        else:
            batch = bounded(data, limit)
        for obj in batch:
            if not _is_model(obj):
                raise ExtractionError("Expected Django model instances")
            yield _model_row(obj, fields, nested)
