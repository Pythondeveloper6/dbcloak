"""Optional SQL AST checks for policy-controlled queries."""

from __future__ import annotations

from collections.abc import Collection
from typing import TYPE_CHECKING, Any

from dbcloak.exceptions import SQLGuardError
from dbcloak.policy import _aliases
from dbcloak.transforms import DropTransform

if TYPE_CHECKING:
    from dbcloak.policy import Policy


def check_sql(
    policy: Policy,
    sql: str,
    *,
    dialect: str | None = None,
    read_only: bool = True,
    allow_star: bool = False,
    require_tenant_column: str | None = None,
    trusted_tenant_id: str | None = None,
    tenant_param_names: Collection[str] = (),
) -> None:
    """Raise SQLGuardError if the statement violates this policy.

    When ``require_tenant_column`` is set, every ``SELECT`` branch of the parsed
    statement must have a top-level ``WHERE ... AND`` conjunct that pins the tenant
    column to ``trusted_tenant_id`` (as a literal) or to a trusted bind parameter.

    This is defense-in-depth AST validation only: it does NOT replace database
    Row-Level Security (RLS), parameterized queries, or application-level
    authorization. Always enforce tenant isolation at the database/RLS layer too.
    """
    try:
        import sqlglot
        from sqlglot import expressions as exp
        from sqlglot.errors import SqlglotError
        from sqlglot.optimizer.scope import Scope, traverse_scope
    except ImportError as exc:
        raise ImportError(
            "Install dbcloak[sql] (`pip install 'dbcloak[sql]'`) to use policy.check_sql()."
        ) from exc

    set_operations = (exp.Union, exp.Intersect, exp.Except)

    def is_query(node: Any) -> bool:
        if isinstance(node, exp.Subquery):
            return is_query(node.this)
        if isinstance(node, set_operations):
            return is_query(node.this) and is_query(node.expression)
        return isinstance(node, exp.Select)

    try:
        statements = sqlglot.parse(sql, read=dialect)
        if len(statements) != 1 or statements[0] is None:
            raise SQLGuardError("Expected exactly one SQL statement")
        statement = statements[0]
        if read_only and (
            not is_query(statement)
            or statement.find(exp.DML, exp.DDL, exp.Command, exp.Into, exp.Lock)
        ):
            raise SQLGuardError("Expected a read-only SQL query")
        scopes = traverse_scope(statement)
        resolved = [(scope, scope.selected_sources) for scope in scopes]
    except (SqlglotError, ValueError) as exc:
        raise SQLGuardError("Could not parse or resolve SQL statement") from exc

    strict = policy.unmapped == "error"
    tables: dict[str, dict[str, Any]] = {}
    for source, rules in policy._rules.items():
        columns = {column.casefold(): rule for column, rule in rules.items()}
        if len(columns) != len(rules):
            raise SQLGuardError("Ambiguous case-insensitive policy columns")
        for name in {alias.casefold() for alias in _aliases(source)}:
            if name in tables:
                raise SQLGuardError(f"Ambiguous policy table {name!r}")
            tables[name] = columns

    def table_rules(table: exp.Table) -> dict[str, Any]:
        parts = ".".join(part.name for part in table.parts).casefold()
        rules = tables.get(parts, tables.get(table.name.casefold()))
        if rules is None and strict:
            raise SQLGuardError(f"Unmapped SQL table {table.name!r}")
        return rules if rules is not None else {}

    # A mapping represents real column rules. A set represents validated query outputs.
    bindings: dict[int, dict[str, dict[str, Any] | set[str]]] = {id(statement): {}}
    derived_tables: set[int] = set()
    for scope, sources in resolved:
        local = bindings.setdefault(id(scope.expression), {})
        for alias, (node, source) in sources.items():
            key = alias.casefold()
            if key in local:
                raise SQLGuardError(f"Ambiguous SQL alias {alias!r}")
            if isinstance(source, exp.Table):
                local[key] = table_rules(source)
            elif isinstance(source, Scope):
                derived_tables.add(id(node))
                names = source.outer_columns or getattr(source.expression, "named_selects", [])
                local[key] = {name.casefold() for name in names}

    def enclosing_bindings(node: Any) -> list[dict[str, dict[str, Any] | set[str]]]:
        result = []
        while node is not None:
            if id(node) in bindings:
                result.append(bindings[id(node)])
            node = node.parent
        return result

    for table in statement.find_all(exp.Table):
        if id(table) not in derived_tables:
            rules = table_rules(table)
            enclosing_bindings(table)[0].setdefault(table.alias_or_name.casefold(), rules)

    def check_column(name: str, candidates: list[dict[str, Any] | set[str]]) -> None:
        if any(
            isinstance(rules, dict) and isinstance(rules.get(name), DropTransform)
            for rules in candidates
        ):
            raise SQLGuardError(f"Dropped SQL column {name!r}")
        if strict and not any(name in rules for rules in candidates):
            raise SQLGuardError(f"Unmapped SQL column {name!r}")

    for column in statement.find_all(exp.Column):
        if column.is_star:
            continue
        name = column.name.casefold()
        qualifier = column.table.casefold()
        levels = enclosing_bindings(column)
        if qualifier:
            candidates = next(([level[qualifier]] for level in levels if qualifier in level), [])
        else:
            candidates = next(
                (
                    list(level.values())
                    for level in levels
                    if any(name in r for r in level.values())
                ),
                [],
            )
            order = column.find_ancestor(exp.Order)
            query = column.find_ancestor(exp.Select, *set_operations)
            if not candidates and query is not None and order is not None and query is order.parent:
                candidates = [{output.casefold() for output in query.named_selects}]
        check_column(name, candidates)

    for insert in statement.find_all(exp.Insert):
        target = insert.this
        if isinstance(target, exp.Schema) and isinstance(target.this, exp.Table):
            rules = table_rules(target.this)
            for column in target.expressions:
                check_column(column.name.casefold(), [rules])

    for join in statement.find_all(exp.Join):
        if join.args.get("method") == "NATURAL":
            raise SQLGuardError("NATURAL JOIN has implicit column references")
        for column in join.args.get("using") or []:
            check_column(column.name.casefold(), list(enclosing_bindings(join)[0].values()))

    for star in statement.find_all(exp.Star):
        if (
            isinstance(star.parent, exp.Count)
            and star.parent.this is star
            and not any(star.args.values())
        ):
            continue
        if not allow_star or strict:
            raise SQLGuardError("Wildcard SQL column selection is forbidden")
        levels = enclosing_bindings(star)
        qualifier = star.parent.table.casefold() if isinstance(star.parent, exp.Column) else ""
        candidates = (
            next(([level[qualifier]] for level in levels if qualifier in level), [])
            if qualifier
            else list(levels[0].values())
        )
        if any(
            isinstance(rules, dict)
            and any(isinstance(rule, DropTransform) for rule in rules.values())
            for rules in candidates
        ):
            raise SQLGuardError("Wildcard SQL selection includes dropped columns")

    if require_tenant_column is not None:
        if trusted_tenant_id is None or not str(trusted_tenant_id).strip():
            raise SQLGuardError("trusted_tenant_id is required when require_tenant_column is set")
        parts = require_tenant_column.split(".")
        target_column = parts[-1].casefold()
        target_table = parts[0].casefold() if len(parts) > 1 else None
        trusted = str(trusted_tenant_id)

        def flatten_and(node: Any) -> list[Any]:
            if isinstance(node, exp.And):
                return flatten_and(node.left) + flatten_and(node.right)
            if isinstance(node, exp.Paren):
                return flatten_and(node.this)
            return [node]

        def literal_matches(literal: Any) -> bool:
            text = literal.this
            if str(text) == trusted:
                return True
            try:
                return int(text) == int(trusted)
            except (TypeError, ValueError):
                return False

        def placeholder_name(node: Any) -> str | None:
            value = getattr(node, "this", None)
            return str(value) if isinstance(value, str) and value else None

        def classify(conjunct: Any) -> str | None:
            if not isinstance(conjunct, exp.EQ):
                return None
            sides = (conjunct.left, conjunct.right)
            column = next((s for s in sides if isinstance(s, exp.Column)), None)
            if column is None:
                return None
            if column.name.casefold() != target_column:
                return None
            if target_table is not None and column.table.casefold() != target_table:
                return None
            value_node = sides[1] if sides[0] is column else sides[0]
            if isinstance(value_node, exp.Literal):
                return "match" if literal_matches(value_node) else "mismatch"
            if isinstance(value_node, (exp.Placeholder, exp.Parameter)):
                if tenant_param_names:
                    name = placeholder_name(value_node)
                    return "match" if name in tenant_param_names else None
                return "match"
            return None

        selects = list(statement.find_all(exp.Select))
        if not selects:
            raise SQLGuardError("Tenant-bound query must contain a SELECT statement")
        for select in selects:
            where = select.args.get("where")
            if where is None:
                raise SQLGuardError("Tenant-bound query requires a WHERE clause")
            results = [classify(c) for c in flatten_and(where.this)]
            if "mismatch" in results:
                raise SQLGuardError("Cross-tenant SQL query rejected")
            if "match" not in results:
                raise SQLGuardError("Tenant-bound query is missing a tenant filter")
