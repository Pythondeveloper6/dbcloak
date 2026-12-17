"""Built-in source adapters in dispatch order."""

from dbcloak.adapters.dataframe import DataFrameAdapter
from dbcloak.adapters.dbapi import DBAPIAdapter
from dbcloak.adapters.django import DjangoAdapter
from dbcloak.adapters.mapping import MappingAdapter
from dbcloak.adapters.models import DataclassAdapter, PydanticAdapter
from dbcloak.adapters.sqlalchemy import SQLAlchemyAdapter
from dbcloak.types import SourceAdapter

__all__ = [
    "DBAPIAdapter",
    "DataFrameAdapter",
    "DataclassAdapter",
    "DjangoAdapter",
    "MappingAdapter",
    "PydanticAdapter",
    "SQLAlchemyAdapter",
    "default_adapters",
]


def default_adapters() -> list[SourceAdapter]:
    return [
        DjangoAdapter(),
        SQLAlchemyAdapter(),
        DBAPIAdapter(),
        PydanticAdapter(),
        DataclassAdapter(),
        DataFrameAdapter(),
        MappingAdapter(),
    ]
