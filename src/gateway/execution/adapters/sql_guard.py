from __future__ import annotations

from collections.abc import Collection

import sqlglot
from sqlglot import exp
from sqlglot.errors import ParseError

_FORBIDDEN_AST_KEYS = frozenset({
    "alter",
    "attach",
    "command",
    "copy",
    "create",
    "delete",
    "detach",
    "drop",
    "execute",
    "grant",
    "insert",
    "into",
    "lock",
    "merge",
    "pragma",
    "revoke",
    "set",
    "transaction",
    "update",
})

class SqlGuard:
    """Parser-based SQL allowlist guard for read-only SQL queries"""

    @staticmethod
    def check(sql: str, allowed_tables: Collection[str]) -> bool:
        if not isinstance(sql, str) or not sql.strip():
            return False

        if isinstance(allowed_tables, str):
            return False
        if not all(
            isinstance(table, str) and table.strip()
            for table in allowed_tables
            ):
            return False

        allowed_tables = {table.lower() for table in allowed_tables}

        try:
            statements = sqlglot.parse(sql, read="sqlite")
        except ParseError:
            return False

        # parse() returns one expression per statement. Reject stacked statements (e.g. "SELECT 1; SELECT 2;")
        if len(statements) != 1 or statements[0] is None:
            return False

        statement = statements[0]

        # Only Select query trees are accepted, this alos reject command and DML roots
        if not isinstance(statement, exp.Query):
            return False

        node = list(statement.walk())
        if any(node.key.casefold() in _FORBIDDEN_AST_KEYS for node in node):
            return False

        cte_names = {
            cte.alias_or_name.casefold()
            for cte in statement.find_all(exp.CTE)
            if cte.alias_or_name
        }

        for table in statement.find_all(exp.Table):
            # Reject table-valued functions, only named tables are eligible.
            if not isinstance(table.this, exp.Identifier):
                return False

            table_name = table.name.casefold()
            if table_name in cte_names:
                continue

            database = table.db
            catalog = table.catalog

            # This adapter only connects to one SQLite database file.
            if catalog or (database and database.casefold() != "main"):
                return False

            if table_name not in allowed_tables:
                return False

        return True
