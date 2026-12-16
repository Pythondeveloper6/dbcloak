"""Extraction for dataclasses and Pydantic models."""

from collections.abc import Iterator, Mapping, Sequence
from dataclasses import fields as dataclass_fields
from dataclasses import is_dataclass
from typing import Any, cast

from dbcloak.adapters.mapping import bounded
from dbcloak.exceptions import ExtractionError
from dbcloak.types import SourceKey


def first(data: Any) -> Any:
    if isinstance(data, Sequence) and not isinstance(data, (str, bytes, bytearray)):
        return data[0] if data else None
    return data


def split_projection(
    fields: Sequence[str],
) -> tuple[list[str], dict[str, Sequence[str]]]:
    flat: list[str] = []
    nested: dict[str, list[str]] = {}
    for field in fields:
        relation, separator, name = field.partition("__")
        if separator:
            nested.setdefault(relation, []).append(name)
        else:
            flat.append(field)
    return flat, dict(nested)


class _ModelAdapter:
    @staticmethod
    def _is_instance(data: Any) -> bool:
        raise NotImplementedError

    @staticmethod
    def _fields(data: Any) -> Sequence[str]:
        raise NotImplementedError

    def can_handle(self, data: Any) -> bool:
        return self._is_instance(first(data))

    def source(self, data: Any) -> SourceKey | None:
        return cast(SourceKey, type(first(data))) if self.can_handle(data) else None

    def rows(
        self,
        data: Any,
        fields: Sequence[str] | None,
        limit: int,
        *,
        nested_fields: Mapping[str, Sequence[str]] | None = None,
    ) -> Iterator[Mapping[str, Any]]:
        model = cast(type[Any] | None, self.source(data))
        batch = bounded((data,) if self._is_instance(data) else data, limit)
        for obj in batch:
            if type(obj) is not model:
                raise ExtractionError("Expected rows of the same model type")
            names = self._fields(obj) if fields is None else fields
            try:
                yield {name: getattr(obj, name) for name in names}
            except AttributeError as exc:
                raise ExtractionError("Requested model field is missing") from exc


class PydanticAdapter(_ModelAdapter):
    @staticmethod
    def _is_instance(data: Any) -> bool:
        return hasattr(data, "model_dump") and hasattr(type(data), "model_fields")

    @staticmethod
    def _fields(data: Any) -> Sequence[str]:
        return list(type(data).model_fields)


class DataclassAdapter(_ModelAdapter):
    @staticmethod
    def _is_instance(data: Any) -> bool:
        return not isinstance(data, type) and is_dataclass(data)

    @staticmethod
    def _fields(data: Any) -> Sequence[str]:
        return [field.name for field in dataclass_fields(data)]
