"""Bounded row extraction for DataFrames without optional imports."""

from collections.abc import Iterator, Mapping, Sequence
from typing import Any

from dbcloak.adapters.mapping import bounded


class DataFrameAdapter:
    def can_handle(self, data: Any) -> bool:
        return (
            self._is_polars(data)
            or type(data).__module__.startswith("pandas")
            or (
                hasattr(data, "columns")
                and hasattr(data, "iloc")
                and callable(getattr(data, "to_dict", None))
            )
        )

    @staticmethod
    def _is_polars(data: Any) -> bool:
        return type(data).__module__.startswith("polars") or (
            hasattr(data, "columns")
            and callable(getattr(data, "head", None))
            and callable(getattr(data, "to_dicts", None))
        )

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
        if self._is_polars(data):
            records = data.head(limit + 1).to_dicts()
        else:
            records = data.iloc[: limit + 1].to_dict(orient="records")
        yield from bounded(records, limit)
