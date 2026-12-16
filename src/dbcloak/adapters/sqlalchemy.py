"""Extraction for SQLAlchemy rows, results, and ORM models."""

from collections.abc import Iterator, Mapping, Sequence
from typing import Any, cast

from dbcloak.adapters.mapping import bounded
from dbcloak.adapters.models import first, split_projection
from dbcloak.exceptions import ExtractionError
from dbcloak.types import SourceKey


def is_result(data: Any) -> bool:
    return hasattr(data, "fetchmany") and any(
        cls.__module__.startswith("sqlalchemy.") for cls in type(data).__mro__
    )


def _is_model(data: Any) -> bool:
    return hasattr(data, "_sa_instance_state")


def _orm_row(
    obj: Any,
    fields: Sequence[str] | None,
    nested_fields: Mapping[str, Sequence[str]],
    path: tuple[int, ...] = (),
) -> Mapping[str, Any]:
    from sqlalchemy import inspect

    if len(path) > 5 or id(obj) in path:
        raise ExtractionError("Relation traversal exceeded depth 5 or encountered a cycle")

    state = inspect(obj)
    unavailable = state.unloaded | state.expired_attributes
    names = list(state.mapper.column_attrs.keys()) if fields is None else fields
    row: dict[str, Any] = {}
    for name in dict.fromkeys([*names, *nested_fields]):
        if name in unavailable or name not in state.dict:
            raise ExtractionError(f"Field {name!r} is unloaded or expired. Load it before masking.")
        value = state.dict[name]
        if name in nested_fields and value is not None:
            if not _is_model(value):
                raise ExtractionError(f"Relation {name!r} must be a to-one ORM relation")
            child_fields, child_nested = split_projection(nested_fields[name])
            value = _orm_row(value, child_fields, child_nested, (*path, id(obj)))
        row[name] = value
    return row


class SQLAlchemyAdapter:
    def can_handle(self, data: Any) -> bool:
        if is_result(data) or hasattr(data, "_mapping") or _is_model(data):
            return True
        obj = first(data)
        return hasattr(obj, "_mapping") or _is_model(obj)

    def source(self, data: Any) -> SourceKey | None:
        if is_result(data) or hasattr(data, "_mapping"):
            return None
        obj = data if _is_model(data) else first(data)
        return cast(SourceKey, type(obj)) if _is_model(obj) else None

    def rows(
        self,
        data: Any,
        fields: Sequence[str] | None,
        limit: int,
        *,
        nested_fields: Mapping[str, Sequence[str]] | None = None,
    ) -> Iterator[Mapping[str, Any]]:
        if is_result(data):
            if hasattr(data, "keys"):
                keys = list(data.keys())
                if len(set(keys)) != len(keys):
                    raise ExtractionError("Duplicate SQLAlchemy result labels. Use unique aliases.")
            batch = bounded(data.fetchmany(limit + 1), limit)
        elif hasattr(data, "_mapping") or _is_model(data):
            batch = bounded((data,), limit)
        else:
            batch = bounded(data, limit)

        model = cast(type[Any] | None, self.source(data))
        for obj in batch:
            if model is not None and type(obj) is not model:
                raise ExtractionError("Expected rows of the same ORM model type")
            if _is_model(obj):
                yield _orm_row(obj, fields, nested_fields or {})
            elif hasattr(obj, "_mapping") or isinstance(obj, Mapping):
                mapping = getattr(obj, "_mapping", obj)
                keys = list(mapping.keys())
                if len(set(keys)) != len(keys):
                    raise ExtractionError("Duplicate SQLAlchemy row labels. Use unique aliases.")
                yield dict(mapping)
            else:
                raise ExtractionError("Expected a SQLAlchemy ORM instance or row mapping")
