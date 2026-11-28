from gateway.execution.adapters.sql_guard import SqlGuard


def test_select_from_allowed_table_is_accepted() -> None:
    assert SqlGuard.check(
        "SELECT id, name FROM sales_summary",
        {"sales_summary"},
    )


def test_quoted_allowlisted_table_is_accepted() -> None:
    assert SqlGuard.check(
        'SELECT id FROM "sales_summary"',
        {"sales_summary"},
    )


def test_cte_with_allowed_table_is_accepted() -> None:
    assert SqlGuard.check(
        """
        WITH totals AS (
            SELECT department, COUNT(*) AS count
            FROM sales_summary
            GROUP BY department
        )
        SELECT department, count FROM totals
        """,
        {"sales_summary"},
    )


def test_forbidden_table_is_rejected() -> None:
    assert not SqlGuard.check(
        "SELECT * FROM hr_salaries",
        {"sales_summary"},
    )


def test_forbidden_table_inside_cte_is_rejected() -> None:
    assert not SqlGuard.check(
        """
        WITH hidden AS (SELECT * FROM hr_salaries)
        SELECT * FROM hidden
        """,
        {"sales_summary"},
    )


def test_destructive_statement_is_rejected() -> None:
    assert not SqlGuard.check(
        "DELETE FROM sales_summary",
        {"sales_summary"},
    )


def test_stacked_statements_are_rejected() -> None:
    assert not SqlGuard.check(
        "SELECT * FROM sales_summary; DELETE FROM sales_summary",
        {"sales_summary"},
    )


def test_empty_or_invalid_sql_is_rejected() -> None:
    assert not SqlGuard.check("", {"sales_summary"})
    assert not SqlGuard.check("SELECT FROM", {"sales_summary"})


def test_table_valued_function_is_rejected() -> None:
    assert not SqlGuard.check(
        "SELECT * FROM read_csv('secret.csv')",
        {"sales_summary"},
    )
