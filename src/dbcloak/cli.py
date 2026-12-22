"""``dbcloak check``: fail a CI job when the database has columns the policy does not classify."""

from __future__ import annotations

import argparse
import importlib
import os
import sys
from collections.abc import Sequence

from dbcloak.exceptions import DbCloakError, SchemaDriftError
from dbcloak.policy import Policy
from dbcloak.types import SourceKey

__all__ = ["main"]


def _load_policy(spec: str) -> Policy:
    module_name, _, attribute = spec.partition(":")
    if not module_name or not attribute:
        raise ValueError("policy must be given as module:attribute")
    sys.path.insert(0, os.getcwd())  # a console script does not search the project directory
    try:
        policy = getattr(importlib.import_module(module_name), attribute)
    finally:
        sys.path.remove(os.getcwd())
    if not isinstance(policy, Policy):
        raise ValueError(f"{spec} is not a dbcloak Policy")
    return policy


def main(argv: Sequence[str] | None = None) -> int:
    """Return 0 when in sync, 1 on schema drift, 2 when the check could not run."""
    parser = argparse.ArgumentParser(prog="dbcloak")
    commands = parser.add_subparsers(dest="command", required=True)
    check = commands.add_parser("check", help="compare a policy with the live database")
    check.add_argument("policy", help="where the policy lives, as module:attribute")
    check.add_argument("tables", nargs="+", metavar="source=table", help="table or schema.table")
    check.add_argument(
        "--url-env",
        default="DATABASE_URL",
        metavar="NAME",
        help="environment variable holding the SQLAlchemy URL (default: DATABASE_URL)",
    )
    args = parser.parse_args(argv)

    tables: dict[SourceKey, str] = {}
    for item in args.tables:
        source, _, table = item.partition("=")
        if not source or not table:
            parser.error(f"expected source=table, got {item!r}")
        tables[source] = table
    # Read from the environment so the password never shows up in the process list or CI logs.
    url = os.environ.get(args.url_env)
    if not url:
        parser.error(f"environment variable {args.url_env} is not set")

    try:
        try:
            policy = _load_policy(args.policy)
        except (ValueError, AttributeError, ImportError) as exc:
            print(f"dbcloak check could not run: {exc}", file=sys.stderr)
            return 2
        from sqlalchemy import create_engine

        engine = create_engine(url)
        try:
            policy.validate_database(engine, tables)
        finally:
            engine.dispose()
    except SchemaDriftError as exc:
        print(exc, file=sys.stderr)
        return 1
    except (DbCloakError, ImportError) as exc:
        print(f"dbcloak check could not run: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        # Driver errors can quote the connection string; only the type is safe to print.
        print(f"dbcloak check could not run: {type(exc).__name__}", file=sys.stderr)
        return 2
    print(f"dbcloak: {len(tables)} table(s) match the policy")
    return 0
