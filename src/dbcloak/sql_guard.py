"""Optional SQL AST checks for policy-controlled queries."""

from __future__ import annotations

import re
from collections.abc import Collection, Mapping, Sequence
from typing import TYPE_CHECKING, Any, Literal

from dbcloak.exceptions import SQLGuardError
from dbcloak.policy import _aliases
from dbcloak.transforms import DropTransform

if TYPE_CHECKING:
    from dbcloak.policy import Policy

# Variable-length lexemes recognized while scanning outside of quoted/commented regions. Fixed
# two-character lexemes ("::", "@@", "--", "/*", "%%", "%s") are checked with cheap O(1) slices
# instead, so only identifier/number-tailed tokens need a compiled pattern.
_DOLLAR_QUOTE_TAG = re.compile(r"\$([A-Za-z_][A-Za-z0-9_]*)?\$")
_DOLLAR_NUM = re.compile(r"\$([0-9]+)")
_DOLLAR_NAME = re.compile(r"\$([A-Za-z_][A-Za-z0-9_]*)")
_QMARK_NUM = re.compile(r"\?([0-9]+)")
_COLON_NAME = re.compile(r":([A-Za-z_][A-Za-z0-9_]*)")
_AT_NAME = re.compile(r"@([A-Za-z_][A-Za-z0-9_]*)")
_AT_AT_NAME = re.compile(r"@@[A-Za-z_][A-Za-z0-9_]*")
_PYFORMAT_NAMED = re.compile(r"%\(([A-Za-z_][A-Za-z0-9_]*)\)s")

_BACKSLASH_ESCAPE_DIALECTS = frozenset({"mysql", "mariadb", "bigquery", "spark", "hive"})
_NESTED_COMMENT_DIALECTS = frozenset({"postgres", "postgresql", "duckdb", "snowflake"})
_HASH_COMMENT_DIALECTS = frozenset({"mysql", "mariadb"})
_BRACKET_IDENT_DIALECTS = frozenset({"sqlite", "tsql", "mssql"})
_BRACKET_ESCAPE_DIALECTS = frozenset({"tsql", "mssql"})
_AT_SESSION_VAR_DIALECTS = frozenset({"mysql", "mariadb"})
_DIALECT_ALLOWED_STYLES: dict[str, frozenset[str]] = {
    "sqlite": frozenset({"qmark", "qmark_num", "colon_named", "at_named", "dollar_named"}),
    "postgres": frozenset({"dollar_num", "pyformat_pos", "pyformat_named", "colon_named"}),
    "postgresql": frozenset({"dollar_num", "pyformat_pos", "pyformat_named", "colon_named"}),
    "mysql": frozenset({"pyformat_pos", "pyformat_named", "colon_named", "qmark"}),
    "mariadb": frozenset({"pyformat_pos", "pyformat_named", "colon_named", "qmark"}),
    "tsql": frozenset({"qmark", "at_named", "colon_named", "pyformat_pos", "pyformat_named"}),
    "mssql": frozenset({"qmark", "at_named", "colon_named", "pyformat_pos", "pyformat_named"}),
}


def _normalize_placeholders(
    sql: str, *, dialect: str | None = None
) -> tuple[str, dict[str, dict[str, Any]], set[str], bool]:
    """Rewrite every bind-parameter placeholder to a unique named placeholder sqlglot can parse.

    A linear-time character scan skips over quoted string/identifier literals (including
    bracket-quoted identifiers for SQLite/T-SQL), dollar-quoted strings, line/block comments
    (failing closed on an unterminated block comment or bracket identifier), Postgres ``::``
    casts, and ``@@`` system variables (plus MySQL/MariaDB ``@var`` session variables), so
    placeholder-shaped text inside any of those is left untouched.

    Returns ``(rewritten_sql, placeholder_specs, observed_styles, has_ambiguous_brackets)``.
    """
    specs: dict[str, dict[str, Any]] = {}
    styles: set[str] = set()
    has_ambiguous_brackets = False
    counter = 0
    positional = 0
    out: list[str] = []
    i = 0
    n = len(sql)
    dialect_key = dialect.casefold() if dialect else None
    backslash_escapes = dialect_key in _BACKSLASH_ESCAPE_DIALECTS
    nested_comments = dialect_key in _NESTED_COMMENT_DIALECTS
    hash_comments = dialect_key in _HASH_COMMENT_DIALECTS
    bracket_idents = dialect_key in _BRACKET_IDENT_DIALECTS
    bracket_escapes = dialect_key in _BRACKET_ESCAPE_DIALECTS
    at_session_vars = dialect_key in _AT_SESSION_VAR_DIALECTS

    def emit(style: str, spec: dict[str, Any]) -> str:
        nonlocal counter
        name = f"__dbc_ph_{counter}__"
        counter += 1
        specs[name] = spec
        styles.add(style)
        return f":{name}"

    while i < n:
        c = sql[i]

        if c == "'":
            j = i + 1
            while j < n:
                if backslash_escapes and sql[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if sql[j] == "'":
                    if j + 1 < n and sql[j + 1] == "'":
                        j += 2
                        continue
                    j += 1
                    break
                j += 1
            else:
                j = n
            out.append(sql[i:j])
            i = j
            continue

        if c == '"':
            j = i + 1
            while j < n:
                if sql[j] == '"':
                    if j + 1 < n and sql[j + 1] == '"':
                        j += 2
                        continue
                    j += 1
                    break
                j += 1
            else:
                j = n
            out.append(sql[i:j])
            i = j
            continue

        if c == "`":
            j = i + 1
            while j < n:
                if sql[j] == "`":
                    if j + 1 < n and sql[j + 1] == "`":
                        j += 2
                        continue
                    j += 1
                    break
                j += 1
            else:
                j = n
            out.append(sql[i:j])
            i = j
            continue

        if c == "[":
            if bracket_idents:
                j = i + 1
                while j < n:
                    if sql[j] == "]":
                        if bracket_escapes and j + 1 < n and sql[j + 1] == "]":
                            j += 2
                            continue
                        j += 1
                        break
                    j += 1
                else:
                    raise SQLGuardError("Unterminated bracket-quoted identifier")
                out.append(sql[i:j])
                i = j
                continue
            if dialect_key is None:
                has_ambiguous_brackets = True
            out.append(c)
            i += 1
            continue

        if sql[i : i + 2] == "--":
            j = sql.find("\n", i)
            j = n if j == -1 else j
            out.append(sql[i:j])
            i = j
            continue

        if c == "#" and hash_comments:
            j = sql.find("\n", i)
            j = n if j == -1 else j
            out.append(sql[i:j])
            i = j
            continue

        if sql[i : i + 2] == "/*":
            depth = 1
            j = i + 2
            while j < n and depth > 0:
                if nested_comments and sql[j : j + 2] == "/*":
                    depth += 1
                    j += 2
                elif sql[j : j + 2] == "*/":
                    depth -= 1
                    j += 2
                else:
                    j += 1
            if depth > 0:
                raise SQLGuardError("Unterminated SQL comment")
            out.append(sql[i:j])
            i = j
            continue

        if sql[i : i + 2] == "::":
            out.append("::")
            i += 2
            continue

        if sql[i : i + 2] == "@@":
            match = _AT_AT_NAME.match(sql, i)
            if match:
                out.append(match[0])
                i = match.end()
            else:
                out.append("@@")
                i += 2
            continue

        if c == "$":
            tag_match = _DOLLAR_QUOTE_TAG.match(sql, i)
            if tag_match:
                tag = tag_match[0]
                end = sql.find(tag, tag_match.end())
                if end == -1:
                    out.append(sql[i:])
                    i = n
                else:
                    end_full = end + len(tag)
                    out.append(sql[i:end_full])
                    i = end_full
                continue
            num_match = _DOLLAR_NUM.match(sql, i)
            if num_match:
                num = int(num_match[1])
                if num == 0:
                    raise SQLGuardError("Invalid numbered placeholder $0")
                out.append(emit("dollar_num", {"kind": "numbered", "num": num}))
                i = num_match.end()
                continue
            name_match = _DOLLAR_NAME.match(sql, i)
            if name_match:
                out.append(emit("dollar_named", {"kind": "named", "name": name_match[1]}))
                i = name_match.end()
                continue
            out.append(c)
            i += 1
            continue

        if c == "?":
            num_match = _QMARK_NUM.match(sql, i)
            if num_match:
                num = int(num_match[1])
                if num == 0:
                    raise SQLGuardError("Invalid numbered placeholder ?0")
                out.append(emit("qmark_num", {"kind": "numbered", "num": num}))
                i = num_match.end()
                continue
            out.append(emit("qmark", {"kind": "positional", "pos": positional}))
            positional += 1
            i += 1
            continue

        if c == ":":
            name_match = _COLON_NAME.match(sql, i)
            if name_match:
                out.append(emit("colon_named", {"kind": "named", "name": name_match[1]}))
                i = name_match.end()
                continue
            out.append(c)
            i += 1
            continue

        if c == "@":
            name_match = _AT_NAME.match(sql, i)
            if name_match:
                if at_session_vars:
                    out.append(name_match[0])
                else:
                    out.append(emit("at_named", {"kind": "named", "name": name_match[1]}))
                i = name_match.end()
                continue
            out.append(c)
            i += 1
            continue

        if c == "%":
            named_match = _PYFORMAT_NAMED.match(sql, i)
            if named_match:
                out.append(emit("pyformat_named", {"kind": "named", "name": named_match[1]}))
                i = named_match.end()
                continue
            if sql[i : i + 2] == "%%":
                out.append("%%")
                i += 2
                continue
            if sql[i : i + 2] == "%s":
                out.append(emit("pyformat_pos", {"kind": "positional", "pos": positional}))
                positional += 1
                i += 2
                continue
            out.append(c)
            i += 1
            continue

        out.append(c)
        i += 1

    return "".join(out), specs, styles, has_ambiguous_brackets


def check_sql(
    policy: Policy,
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

    When ``require_tenant_column`` is set, every ``SELECT`` in the parsed statement -- including
    branches of a set operation and nested subqueries -- must have a top-level ``WHERE ... AND``
    conjunct that pins the tenant column to ``trusted_tenant_id``, either as an exactly-typed
    literal (``tenant_id_type`` controls whether the literal must be a string or an integer; a
    string literal never matches an integer and vice versa, so e.g. ``"001"`` never matches
    ``1``) or to a trusted bind parameter. When a ``SELECT`` references two or more tables (via
    ``JOIN`` or a comma-join), every one of those tables must carry its own qualified tenant
    predicate; a predicate that filters only one side of a join is rejected.

    When ``params`` is given, a placeholder-based tenant predicate is checked against the actual
    bound runtime value (resolved from ``params`` by name or position) rather than by shape only.
    When ``strict_tenant_binding=True``, a placeholder tenant predicate without ``params`` fails
    closed instead of falling back to a shape-only check.

    This is defense-in-depth AST and bound-parameter validation only: it does NOT replace
    database Row-Level Security (RLS), parameterized queries, or application-level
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

    (
        normalized_sql,
        placeholder_specs,
        observed_styles,
        has_ambiguous_brackets,
    ) = _normalize_placeholders(sql, dialect=dialect)

    try:
        statements = sqlglot.parse(normalized_sql, read=dialect)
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
        if tenant_id_type not in ("str", "int"):
            raise ValueError(f"tenant_id_type must be 'str' or 'int', got {tenant_id_type!r}")
        if tenant_id_type == "str":
            if not isinstance(trusted_tenant_id, str) or not trusted_tenant_id.strip():
                raise SQLGuardError(
                    "trusted_tenant_id is required when require_tenant_column is set"
                )
        else:
            if isinstance(trusted_tenant_id, bool) or not isinstance(trusted_tenant_id, int):
                raise SQLGuardError(
                    "trusted_tenant_id must be a non-bool int when tenant_id_type='int'"
                )
        if strict_tenant_binding or params is not None:
            if has_ambiguous_brackets:
                raise SQLGuardError(
                    "Bracket syntax requires an explicit SQL dialect for strict tenant binding"
                )
            if len(observed_styles) > 1:
                raise SQLGuardError("Ambiguous or mixed SQL parameter styles")
            dialect_key = dialect.casefold() if dialect else None
            if dialect_key in _DIALECT_ALLOWED_STYLES:
                allowed_styles = _DIALECT_ALLOWED_STYLES[dialect_key]
                if not observed_styles.issubset(allowed_styles):
                    raise SQLGuardError(f"Unsupported SQL parameter style for dialect {dialect!r}")
        trusted = trusted_tenant_id
        parts = require_tenant_column.split(".")
        target_column = parts[-1].casefold()
        target_table = parts[0].casefold() if len(parts) > 1 else None

        def flatten_and(node: Any) -> list[Any]:
            if isinstance(node, exp.And):
                return flatten_and(node.left) + flatten_and(node.right)
            if isinstance(node, exp.Paren):
                return flatten_and(node.this)
            return [node]

        def literal_matches(literal: Any) -> bool:
            text = literal.this
            if tenant_id_type == "str":
                return bool(literal.is_string) and str(text) == trusted
            if literal.is_string or not re.fullmatch(r"-?[0-9]+", str(text)):
                return False
            return int(text) == trusted

        def placeholder_name_allowed(spec: dict[str, Any]) -> bool:
            if not tenant_param_names:
                return True
            return spec["kind"] == "named" and spec["name"] in tenant_param_names

        def resolve_bound(spec: dict[str, Any]) -> Any:
            if spec["kind"] == "named":
                if not isinstance(params, Mapping):
                    raise SQLGuardError(
                        "bound params must be a mapping for a named tenant placeholder"
                    )
                if spec["name"] not in params:
                    raise SQLGuardError("missing bound parameter for tenant placeholder")
                return params[spec["name"]]
            if (
                isinstance(params, Mapping)
                or not isinstance(params, Sequence)
                or isinstance(params, (str, bytes, bytearray))
            ):
                raise SQLGuardError(
                    "bound params must be a sequence for a positional tenant placeholder"
                )
            index = spec["pos"] if spec["kind"] == "positional" else spec["num"] - 1
            if index < 0 or index >= len(params):
                raise SQLGuardError("bound parameter index out of range for tenant placeholder")
            return params[index]

        def bound_matches(value: Any) -> bool:
            if tenant_id_type == "str":
                return isinstance(value, str) and value == trusted
            return isinstance(value, int) and not isinstance(value, bool) and value == trusted

        def classify(conjunct: Any, required_table: str | None) -> str | None:
            if not isinstance(conjunct, exp.EQ):
                return None
            sides = (conjunct.left, conjunct.right)
            column = next((s for s in sides if isinstance(s, exp.Column)), None)
            if column is None:
                return None
            if column.name.casefold() != target_column:
                return None
            effective_table = required_table if required_table is not None else target_table
            if effective_table is not None and column.table.casefold() != effective_table:
                return None
            value_node = sides[1] if sides[0] is column else sides[0]
            if isinstance(value_node, exp.Literal):
                return "match" if literal_matches(value_node) else "mismatch"
            if isinstance(value_node, exp.Placeholder):
                spec = placeholder_specs.get(str(value_node.this))
                if spec is None or not placeholder_name_allowed(spec):
                    return None
                if params is not None:
                    bound = resolve_bound(spec)
                    return "match" if bound_matches(bound) else "mismatch"
                if strict_tenant_binding:
                    raise SQLGuardError("bound params are required when strict_tenant_binding=True")
                return "match"
            return None

        selects = list(statement.find_all(exp.Select))
        if not selects:
            raise SQLGuardError("Tenant-bound query must contain a SELECT statement")
        for select in selects:
            where = select.args.get("where")
            if where is None:
                raise SQLGuardError("Tenant-bound query requires a WHERE clause")
            conjuncts = flatten_and(where.this)
            local = bindings.get(id(select), {})
            real_tables = [alias for alias, rules in local.items() if isinstance(rules, dict)]
            if len(real_tables) >= 2:
                for alias in real_tables:
                    results = [classify(c, alias) for c in conjuncts]
                    if "mismatch" in results:
                        raise SQLGuardError("Cross-tenant SQL query rejected")
                    if "match" not in results:
                        raise SQLGuardError(
                            f"Tenant-bound query is missing a tenant filter for table {alias!r}"
                        )
            else:
                results = [classify(c, None) for c in conjuncts]
                if "mismatch" in results:
                    raise SQLGuardError("Cross-tenant SQL query rejected")
                if "match" not in results:
                    raise SQLGuardError("Tenant-bound query is missing a tenant filter")
