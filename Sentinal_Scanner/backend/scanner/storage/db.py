"""SQLite database bootstrap for the local SecProbe corpus."""
from __future__ import annotations

import os
import json
import re
import sqlite3
from pathlib import Path
from typing import Any, Optional
from scanner.core.config import get_product_env


DEFAULT_DB_PATH = (
    get_product_env("SECPROBE_DB_PATH")
    or os.path.join("reports", "secprobe.sqlite3")
)


def _migrate_legacy_database(db_path: str) -> None:
    destination = Path(db_path).expanduser()
    if destination.name != "secprobe.sqlite3":
        return

    legacy = destination.with_name("secprobe.sqlite3")
    if not legacy.is_file():
        return
    if legacy.resolve() == destination.resolve():
        return

    _checkpoint_database(legacy)
    if destination.exists():
        if _database_has_rows(destination):
            raise sqlite3.OperationalError(
                f"Both legacy and SecProbe databases contain data; refusing to "
                f"overwrite either: {legacy}, {destination}"
            )
        destination.unlink()
        _remove_sqlite_sidecars(destination)

    legacy.replace(destination)
    _remove_sqlite_sidecars(legacy)


def _checkpoint_database(path: Path) -> None:
    connection = sqlite3.connect(str(path), timeout=5)
    try:
        checkpoint = connection.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
        if checkpoint and checkpoint[0]:
            raise sqlite3.OperationalError(
                f"Could not safely migrate active legacy database: {path}"
            )
    finally:
        connection.close()


def _database_has_rows(path: Path) -> bool:
    connection = sqlite3.connect(str(path), timeout=5)
    try:
        tables = connection.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' "
            "AND name NOT LIKE 'sqlite_%'"
        ).fetchall()
        for (table_name,) in tables:
            quoted_name = '"' + table_name.replace('"', '""') + '"'
            if connection.execute(
                f"SELECT 1 FROM {quoted_name} LIMIT 1"
            ).fetchone():
                return True
        return False
    finally:
        connection.close()


def _remove_sqlite_sidecars(path: Path) -> None:
    for suffix in ("-wal", "-shm"):
        sidecar = Path(f"{path}{suffix}")
        if sidecar.exists():
            sidecar.unlink()


def init_db(path: Optional[str] = None) -> Any:
    """Open and migrate a local SQLite or PostgreSQL database."""
    database_url = os.environ.get("DATABASE_URL")
    postgres_enabled = os.environ.get("SECPROBE_A_ENABLE_POSTGRES", "").strip().lower() in {"1", "true", "yes", "on"}
    if database_url and not postgres_enabled:
        print("[storage] DATABASE_URL ignored because SECPROBE_A_ENABLE_POSTGRES is not enabled; using SQLite.")
        database_url = ""
    if database_url:
        import psycopg2
        from urllib.parse import urlparse
        url = urlparse(database_url)
        conn = psycopg2.connect(
            dbname=url.path[1:],
            user=url.username,
            password=url.password,
            host=url.hostname,
            port=url.port
        )
        print("[storage] Connected to PostgreSQL.")
        try:
            with conn.cursor() as cur:
                cur.execute("ALTER TABLE findings ADD COLUMN IF NOT EXISTS status TEXT DEFAULT 'open'")
                cur.execute("ALTER TABLE findings ALTER COLUMN cvss_score DROP NOT NULL")
                cur.execute("ALTER TABLE findings ALTER COLUMN cvss_score DROP DEFAULT")
                cur.execute(
                    """
                    CREATE TABLE IF NOT EXISTS workflow_definitions (
                        workflow_id TEXT PRIMARY KEY,
                        tenant_id TEXT NOT NULL,
                        name TEXT NOT NULL,
                        definition_json TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    )
                    """
                )
                cur.execute(
                    """
                    CREATE INDEX IF NOT EXISTS idx_workflow_definitions_tenant
                    ON workflow_definitions(tenant_id, updated_at)
                    """
                )
                conn.commit()
        except Exception as e:
            try:
                conn.rollback()
            except Exception:
                pass
            print(f"[storage] Postgres schema migration failed: {e}")
        return conn
    else:
        db_path = path or DEFAULT_DB_PATH
        if path is None or Path(path).expanduser().name == "secprobe.sqlite3":
            _migrate_legacy_database(db_path)
        parent = Path(db_path).expanduser().resolve().parent
        parent.mkdir(parents=True, exist_ok=True)

        conn = sqlite3.connect(db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA journal_mode = WAL")
        _create_schema(conn)
        try:
            conn.execute("ALTER TABLE findings ADD COLUMN status TEXT DEFAULT 'open'")
            conn.commit()
        except Exception:
            pass
        _migrate_nullable_finding_cvss(conn)
        return conn


def _migrate_nullable_finding_cvss(conn: sqlite3.Connection) -> None:
    """Make the indexed CVSS column nullable and restore nulls from canonical JSON."""
    columns = conn.execute("PRAGMA table_info(findings)").fetchall()
    cvss_column = next(
        (column for column in columns if column["name"] == "cvss_score"),
        None,
    )
    if cvss_column is None or (
        not cvss_column["notnull"] and cvss_column["dflt_value"] is None
    ):
        return

    table_row = conn.execute(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'findings'"
    ).fetchone()
    if not table_row or not table_row["sql"]:
        raise sqlite3.OperationalError("Could not read findings table definition.")

    table_sql = re.sub(
        r"(?i)(CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?)findings\b",
        r"\g<1>findings__nullable_cvss",
        table_row["sql"],
        count=1,
    )
    table_sql, replacements = re.subn(
        r"(?i)\bcvss_score\s+REAL(?:\s+NOT\s+NULL)?(?:\s+DEFAULT\s+0(?:\.0+)?)?",
        "cvss_score REAL",
        table_sql,
        count=1,
    )
    if replacements != 1:
        raise sqlite3.OperationalError(
            "Unsupported findings schema; cannot safely make cvss_score nullable."
        )

    referencing_tables = []
    for (table_name,) in conn.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table' "
        "AND name NOT LIKE 'sqlite_%'"
    ):
        if table_name == "findings":
            continue
        foreign_keys = conn.execute(
            f"PRAGMA foreign_key_list(\"{table_name.replace(chr(34), chr(34) * 2)}\")"
        ).fetchall()
        if any(foreign_key["table"] == "findings" for foreign_key in foreign_keys):
            referencing_tables.append(table_name)
    if referencing_tables:
        raise sqlite3.OperationalError(
            "Cannot safely migrate findings while tables reference it: "
            + ", ".join(sorted(referencing_tables))
        )

    indexes = [
        row["sql"]
        for row in conn.execute(
            "SELECT sql FROM sqlite_master WHERE type = 'index' "
            "AND tbl_name = 'findings' AND sql IS NOT NULL"
        )
    ]
    column_names = [column["name"] for column in columns]
    quoted_columns = ", ".join(
        '"' + name.replace('"', '""') + '"' for name in column_names
    )

    conn.execute("SAVEPOINT findings_cvss_nullable")
    try:
        conn.execute(table_sql)
        rows = conn.execute("SELECT * FROM findings").fetchall()
        insert_sql = (
            f"INSERT INTO findings__nullable_cvss ({quoted_columns}) "
            f"VALUES ({', '.join('?' for _ in column_names)})"
        )
        for row in rows:
            values = [row[name] for name in column_names]
            if "raw_json" in column_names:
                try:
                    raw = json.loads(row["raw_json"])
                except (TypeError, json.JSONDecodeError) as exc:
                    raise sqlite3.OperationalError(
                        "Cannot migrate a finding with invalid canonical JSON."
                    ) from exc
                if not isinstance(raw, dict):
                    raise sqlite3.OperationalError(
                        "Cannot migrate a finding with invalid canonical JSON."
                    )
                score = raw.get("cvss_score")
                if score is None:
                    score = raw.get("cvss")
                values[column_names.index("cvss_score")] = score
            conn.execute(insert_sql, values)
        conn.execute("DROP TABLE findings")
        conn.execute(
            "ALTER TABLE findings__nullable_cvss RENAME TO findings"
        )
        for index_sql in indexes:
            conn.execute(index_sql)
        conn.execute("RELEASE SAVEPOINT findings_cvss_nullable")
    except Exception:
        conn.execute("ROLLBACK TO SAVEPOINT findings_cvss_nullable")
        conn.execute("RELEASE SAVEPOINT findings_cvss_nullable")
        raise


def _create_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS scans (
            scan_id TEXT PRIMARY KEY,
            target_base_url TEXT NOT NULL,
            scope_json TEXT NOT NULL DEFAULT '[]',
            excluded_hosts_json TEXT NOT NULL DEFAULT '[]',
            safety_mode TEXT NOT NULL DEFAULT 'safe',
            max_depth INTEGER NOT NULL DEFAULT 0,
            max_requests INTEGER NOT NULL DEFAULT 0,
            rate_limit REAL NOT NULL DEFAULT 0,
            auth_profiles_json TEXT NOT NULL DEFAULT '[]',
            enabled_modules_json TEXT NOT NULL DEFAULT '[]',
            output_dir TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            raw_json TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS requests (
            request_id TEXT PRIMARY KEY,
            scan_id TEXT NOT NULL,
            source TEXT NOT NULL,
            method TEXT NOT NULL,
            url TEXT NOT NULL,
            host TEXT NOT NULL DEFAULT '',
            path TEXT NOT NULL DEFAULT '',
            normalized_endpoint TEXT NOT NULL DEFAULT '',
            headers_json TEXT NOT NULL DEFAULT '{}',
            body TEXT,
            auth_profile_id TEXT NOT NULL DEFAULT '',
            auth_role TEXT NOT NULL DEFAULT 'anonymous',
            timestamp TEXT NOT NULL,
            hash TEXT NOT NULL,
            raw_json TEXT NOT NULL,
            FOREIGN KEY(scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS responses (
            response_id TEXT PRIMARY KEY,
            request_id TEXT NOT NULL,
            status_code INTEGER NOT NULL,
            headers_json TEXT NOT NULL DEFAULT '{}',
            body_excerpt TEXT,
            body_hash TEXT NOT NULL DEFAULT '',
            content_type TEXT NOT NULL DEFAULT '',
            content_length INTEGER NOT NULL DEFAULT 0,
            response_time_ms INTEGER NOT NULL DEFAULT 0,
            title TEXT NOT NULL DEFAULT '',
            json_shape_hash TEXT NOT NULL DEFAULT '',
            dom_hash TEXT NOT NULL DEFAULT '',
            timestamp TEXT NOT NULL,
            raw_json TEXT NOT NULL,
            FOREIGN KEY(request_id) REFERENCES requests(request_id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS findings (
            finding_id TEXT PRIMARY KEY,
            scan_id TEXT NOT NULL DEFAULT '',
            title TEXT NOT NULL,
            vuln_type TEXT NOT NULL,
            severity TEXT NOT NULL,
            confidence INTEGER NOT NULL,
            target_url TEXT NOT NULL DEFAULT '',
            normalized_endpoint TEXT NOT NULL DEFAULT '',
            method TEXT NOT NULL DEFAULT 'GET',
            parameter_name TEXT NOT NULL DEFAULT '',
            parameter_location TEXT NOT NULL DEFAULT 'unknown',
            auth_role TEXT NOT NULL DEFAULT 'anonymous',
            discovery_method TEXT NOT NULL DEFAULT '',
            discovery_evidence TEXT,
            proof_status TEXT NOT NULL DEFAULT 'not_attempted',
            cwe TEXT NOT NULL DEFAULT '',
            owasp_category TEXT NOT NULL DEFAULT '',
            cvss_score REAL,
            cvss_vector TEXT NOT NULL DEFAULT '',
            remediation TEXT,
            references_json TEXT NOT NULL DEFAULT '[]',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            status TEXT DEFAULT 'open',
            raw_json TEXT NOT NULL,
            FOREIGN KEY(scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS evidence_artifacts (
            artifact_id TEXT PRIMARY KEY,
            finding_id TEXT NOT NULL,
            task_id TEXT NOT NULL DEFAULT '',
            artifact_type TEXT NOT NULL,
            path TEXT NOT NULL DEFAULT '',
            inline_excerpt TEXT,
            redactions_applied_json TEXT NOT NULL DEFAULT '[]',
            created_at TEXT NOT NULL,
            raw_json TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS auth_profiles (
            profile_id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            base_url TEXT NOT NULL DEFAULT '',
            role TEXT NOT NULL DEFAULT 'anonymous',
            auth_type TEXT NOT NULL DEFAULT 'anonymous',
            storage_state_path TEXT NOT NULL DEFAULT '',
            headers_json TEXT NOT NULL DEFAULT '{}',
            cookies_json TEXT NOT NULL DEFAULT '{}',
            session_health_check_json TEXT NOT NULL DEFAULT '{}',
            refresh_strategy_json TEXT NOT NULL DEFAULT '{}',
            redaction_rules_json TEXT NOT NULL DEFAULT '{}',
            raw_json TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS oob_events (
            event_id TEXT PRIMARY KEY,
            scan_id TEXT NOT NULL DEFAULT '',
            finding_id TEXT NOT NULL DEFAULT '',
            task_id TEXT NOT NULL DEFAULT '',
            protocol TEXT NOT NULL DEFAULT '',
            callback_host TEXT NOT NULL DEFAULT '',
            remote_address TEXT NOT NULL DEFAULT '',
            url TEXT NOT NULL DEFAULT '',
            parameter_name TEXT NOT NULL DEFAULT '',
            evidence_json TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS proof_tasks (
            task_id TEXT PRIMARY KEY,
            finding_id TEXT NOT NULL,
            safety_mode TEXT NOT NULL DEFAULT 'safe',
            allowed_techniques_json TEXT NOT NULL DEFAULT '[]',
            max_attempts INTEGER NOT NULL DEFAULT 1,
            requires_human_approval INTEGER NOT NULL DEFAULT 0,
            approved_by TEXT,
            approved_at TEXT,
            status TEXT NOT NULL DEFAULT 'pending',
            result TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            raw_json TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS scan_states (
            scan_id TEXT PRIMARY KEY,
            status TEXT NOT NULL DEFAULT 'unknown',
            target TEXT NOT NULL DEFAULT '',
            mode TEXT NOT NULL DEFAULT '',
            updated_at TEXT NOT NULL,
            raw_json TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS workflow_definitions (
            workflow_id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL,
            name TEXT NOT NULL,
            definition_json TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_workflow_definitions_tenant
            ON workflow_definitions(tenant_id, updated_at);

        CREATE INDEX IF NOT EXISTS idx_requests_scan ON requests(scan_id);
        CREATE INDEX IF NOT EXISTS idx_requests_method ON requests(method);
        CREATE INDEX IF NOT EXISTS idx_requests_host ON requests(host);
        CREATE INDEX IF NOT EXISTS idx_requests_path ON requests(path);
        CREATE INDEX IF NOT EXISTS idx_requests_source ON requests(source);
        CREATE INDEX IF NOT EXISTS idx_requests_auth_role ON requests(auth_role);
        CREATE INDEX IF NOT EXISTS idx_responses_request ON responses(request_id);
        CREATE INDEX IF NOT EXISTS idx_responses_status ON responses(status_code);
        CREATE INDEX IF NOT EXISTS idx_responses_content_type ON responses(content_type);
        CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
        CREATE INDEX IF NOT EXISTS idx_findings_endpoint ON findings(normalized_endpoint);
        CREATE INDEX IF NOT EXISTS idx_findings_param ON findings(parameter_name);
        CREATE INDEX IF NOT EXISTS idx_evidence_finding ON evidence_artifacts(finding_id);
        CREATE INDEX IF NOT EXISTS idx_oob_scan ON oob_events(scan_id);
        CREATE INDEX IF NOT EXISTS idx_proof_tasks_finding ON proof_tasks(finding_id);
        CREATE INDEX IF NOT EXISTS idx_scan_states_status ON scan_states(status);
        CREATE INDEX IF NOT EXISTS idx_scan_states_updated_at ON scan_states(updated_at);
        """
    )
    conn.commit()
