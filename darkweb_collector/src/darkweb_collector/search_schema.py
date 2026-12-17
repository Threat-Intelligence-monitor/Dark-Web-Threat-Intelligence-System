from __future__ import annotations

import json
from datetime import datetime, timezone


def normalize_event_time(value: object) -> str:
    if not value:
        return ""
    raw = str(value).strip().replace(" UTC", "+00:00").replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError:
        for fmt in ("%d/%m/%Y", "%d %B %Y", "%d %b %Y"):
            try:
                parsed = datetime.strptime(raw, fmt)
                break
            except ValueError:
                continue
        else:
            return ""
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    try:
        return parsed.astimezone(timezone.utc).isoformat(timespec="microseconds")
    except OverflowError:
        return ""


def event_report_time(row: dict) -> str:
    """Use the displayed source update time, in a sortable UTC representation."""
    metadata = row.get("metadata")
    if not isinstance(metadata, dict):
        try:
            metadata = json.loads(row.get("event_metadata_json") or "{}")
        except (ValueError, TypeError):
            metadata = {}
    if not isinstance(metadata, dict):
        metadata = {}
    candidates = [metadata.get("updated_time"), row.get("disclosure_time")]
    if row.get("event_type") == "vulnerability":
        candidates.append(row.get("updated_at"))
    for value in candidates:
        timestamp = normalize_event_time(value)
        if timestamp:
            return timestamp
    return ""


REPORT_TIME = "report_time"
DISCLOSURE_TIME = "disclosure_sort_time"
SEVERITY_RANK = (
    "CASE LOWER(severity) WHEN 'critical' THEN 4 WHEN 'high' THEN 3 "
    "WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END"
)


def missing_time_sql(column: str) -> str:
    return f"CASE WHEN {column} IS NULL OR {column} = '' THEN 1 ELSE 0 END"


def event_order(time_column: str, missing_time: str, severity_rank: str = SEVERITY_RANK) -> dict[str, str]:
    newest = f"{missing_time} ASC, {time_column} DESC, event_id DESC"
    return {
        "latest": newest,
        "oldest": f"{missing_time} ASC, {time_column} ASC, event_id ASC",
        "severity": f"{severity_rank} DESC, risk_score DESC, {newest}",
        "risk": f"risk_score DESC, {newest}",
    }


MISSING_TIME = missing_time_sql(REPORT_TIME)
MISSING_DISCLOSURE_TIME = missing_time_sql(DISCLOSURE_TIME)
SEARCH_ORDER = event_order(REPORT_TIME, MISSING_TIME)
DISCLOSURE_ORDER = event_order(DISCLOSURE_TIME, MISSING_DISCLOSURE_TIME)


def ensure_search_indexes(connection) -> None:
    """Keep the column, backfill and indexes atomic, including SQLite DDL."""
    connection.execute("SAVEPOINT intelligence_report_time_migration")
    try:
        _ensure_search_indexes(connection)
    except Exception:
        connection.execute("ROLLBACK TO SAVEPOINT intelligence_report_time_migration")
        connection.execute("RELEASE SAVEPOINT intelligence_report_time_migration")
        raise
    connection.execute("RELEASE SAVEPOINT intelligence_report_time_migration")


def _ensure_search_indexes(connection) -> None:
    """Migrate the time sort keys once, then ensure their indexes."""
    # PostgreSQL initialization passes a raw psycopg cursor; SQLite a connection.
    postgres = type(connection).__module__.startswith("psycopg")
    if postgres:
        connection.execute("SELECT column_name FROM information_schema.columns "
                           "WHERE table_schema=current_schema() "
                           "AND table_name='normalized_intelligence_events'")
        columns = {row[0] for row in connection.fetchall()}
    else:
        columns = {row[1] for row in connection.execute(
            "PRAGMA table_info(normalized_intelligence_events)").fetchall()}
    if {REPORT_TIME, DISCLOSURE_TIME} - columns:
        if postgres:
            connection.execute("SELECT 1 FROM information_schema.tables WHERE table_schema=current_schema() "
                               "AND table_name='intelligence_search_documents'")
            has_documents = connection.fetchone() is not None
        else:
            has_documents = connection.execute("SELECT 1 FROM sqlite_master WHERE type='table' "
                                               "AND name='intelligence_search_documents'").fetchone() is not None
    if REPORT_TIME not in columns:
        connection.execute("ALTER TABLE normalized_intelligence_events "
                           "ADD COLUMN report_time TEXT NOT NULL DEFAULT ''")
        # Existing keyword postings keep their text; update their time keys as well.
        placeholder = "%s" if postgres else "?"
        names = ("event_id", "event_type", "disclosure_time", "updated_at", "event_metadata_json")
        after = None
        while True:
            where = "" if after is None else f" WHERE event_id > {placeholder}"
            result = connection.execute("SELECT event_id, event_type, disclosure_time, "
                                        "updated_at, event_metadata_json FROM normalized_intelligence_events"
                                        + where + " ORDER BY event_id LIMIT 500",
                                        () if after is None else (after,))
            records = connection.fetchall() if postgres else result.fetchall()
            if not records:
                break
            updates = [(event_report_time(dict(zip(names, row))), row[0]) for row in records]
            connection.executemany(f"UPDATE normalized_intelligence_events SET report_time={placeholder} "
                                   f"WHERE event_id={placeholder}", updates)
            if has_documents:
                connection.executemany(f"UPDATE intelligence_search_documents SET report_time={placeholder} "
                                       f"WHERE event_id={placeholder}", updates)
            after = records[-1][0]
        if postgres:
            from psycopg2 import sql

            connection.execute("SELECT current_schema()")
            index_schema = connection.fetchone()[0]
        for suffix in ("", "_type"):
            for name in (f"idx_intelligence_report_order{suffix}", f"idx_intelligence_severity_order{suffix}"):
                statement = f"DROP INDEX IF EXISTS {name}"
                if postgres:
                    statement = sql.SQL("DROP INDEX IF EXISTS {}").format(sql.Identifier(index_schema, name))
                connection.execute(statement)
    if DISCLOSURE_TIME not in columns:
        _add_disclosure_sort_time(connection, postgres, has_documents)
    for suffix, prefix in (("", ""), ("_type", "event_type, ")):
        connection.execute(
            f"CREATE INDEX IF NOT EXISTS idx_intelligence_report_order{suffix} "
            f"ON normalized_intelligence_events ({prefix}({MISSING_TIME}) ASC, ({REPORT_TIME}) DESC, event_id DESC)"
        )
        connection.execute(
            f"CREATE INDEX IF NOT EXISTS idx_intelligence_severity_order{suffix} "
            f"ON normalized_intelligence_events ({prefix}({SEVERITY_RANK}) DESC, "
            f"risk_score DESC, ({MISSING_TIME}) ASC, ({REPORT_TIME}) DESC, event_id DESC)"
        )
        connection.execute(
            f"CREATE INDEX IF NOT EXISTS idx_intelligence_disclosure_order{suffix} "
            f"ON normalized_intelligence_events ({prefix}({MISSING_DISCLOSURE_TIME}) ASC, {DISCLOSURE_TIME} DESC, event_id DESC)"
        )


def _add_disclosure_sort_time(connection, postgres: bool, has_documents: bool) -> None:
    tables = ["normalized_intelligence_events"]
    if has_documents:
        tables.append("intelligence_search_documents")
    for table in tables:
        connection.execute(f"ALTER TABLE {table} ADD COLUMN {DISCLOSURE_TIME} TEXT NOT NULL DEFAULT ''")

    placeholder = "%s" if postgres else "?"
    after = None
    while True:
        where = "" if after is None else f" WHERE event_id > {placeholder}"
        result = connection.execute("SELECT event_id, disclosure_time FROM normalized_intelligence_events"
                                    + where + " ORDER BY event_id LIMIT 500", () if after is None else (after,))
        records = connection.fetchall() if postgres else result.fetchall()
        if not records:
            return
        updates = [(timestamp, event_id) for event_id, value in records if (timestamp := normalize_event_time(value))]
        if updates:
            if postgres:
                from psycopg2.extras import execute_values

                for table in tables:
                    execute_values(connection, f"UPDATE {table} AS target SET {DISCLOSURE_TIME} = source.value "
                                   "FROM (VALUES %s) AS source(value, event_id) WHERE target.event_id = source.event_id",
                                   updates, page_size=500)
            else:
                for table in tables:
                    connection.executemany(f"UPDATE {table} SET {DISCLOSURE_TIME} = ? WHERE event_id = ?", updates)
        after = records[-1][0]
