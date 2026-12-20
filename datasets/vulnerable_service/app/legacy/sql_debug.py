import sqlparse


def format_audit_sql(query: str) -> str:
    """Unused SQL formatting debug helper unreachable from production entrypoints."""
    return sqlparse.format(query, reindent=True)
