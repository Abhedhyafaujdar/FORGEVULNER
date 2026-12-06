from __future__ import annotations

import re

from scanner.models import Confidence, Finding, Severity

_SQL_ERROR_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("MySQL/MariaDB", re.compile(r"you have an error in your sql syntax|mysql_fetch", re.I)),
    ("PostgreSQL", re.compile(r"pg_query\(|unterminated quoted string at or near", re.I)),
    ("SQLite", re.compile(r"sqlite3\.OperationalError|SQLite/JDBCDriver", re.I)),
    ("MSSQL", re.compile(r"Unclosed quotation mark after the character string", re.I)),
    ("Oracle", re.compile(r"ORA-\d{4,5}:", re.I)),
]


def detect_sql_error_signatures(url: str, body: str) -> list[Finding]:
    """Passively detect database error messages in HTTP responses."""
    findings: list[Finding] = []
    for db_name, pattern in _SQL_ERROR_PATTERNS:
        match = pattern.search(body)
        if match:
            findings.append(
                Finding(
                    module="vulnerabilities",
                    category="SQL Injection (Indicator)",
                    title=f"Database Error Signature Exposed ({db_name})",
                    severity=Severity.HIGH,
                    confidence=Confidence.NEEDS_MANUAL_VALIDATION,
                    requires_manual_validation=True,
                    evidence=f"Response from {url} contained {db_name} error: '{match.group(0)}'.",
                    remediation=(
                        "Use parameterized queries (prepared statements) for all database "
                        "operations and suppress raw database error messages in HTTP responses."
                    ),
                )
            )
    return findings
