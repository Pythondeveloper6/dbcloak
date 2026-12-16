"""Extraction for mapping rows and bounded iterables."""

from collections.abc import Iterable, Iterator, Mapping, Sequence
from itertools import islice
from typing import Any, TypeVar

from dbcloak.exceptions import ExtractionError, RowLimitExceeded

_T = TypeVar("_T")


def bounded(items: Iterable[_T], limit: int) -> list[_T]:
    batch = list(islice(items, limit + 1))
    if len(batch) > limit:
        raise RowLimitExceeded(f"Input exceeds the row limit of {limit}")
    return batch


class MappingAdapter:
    def can_handle(self, data: Any) -> bool:
        if isinstance(data, Mapping):
            return True
        if isinstance(data, (str, bytes, bytearray)):
            return False
        if isinstance(data, Sequence):
            return not data or isinstance(data[0], Mapping)
        return isinstance(data, Iterable)

    def source(self, data: Any) -> None:
        return None

    def rows(
        self,
        data: Any,
        fields: Sequence[str] | None,
        limit: int,
        *,
        nested_fields: Mapping[str, Sequence[str]] | None = None,
    ) -> Iterator[Mapping[str, Any]]:
        for row in bounded((data,) if isinstance(data, Mapping) else data, limit):
            if not isinstance(row, Mapping):
                raise ExtractionError("Expected a mapping in each row")
            yield row
