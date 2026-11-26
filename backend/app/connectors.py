from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import sqlite3
import time
from pathlib import Path
from typing import Any

from .models import DataSourceInfo, TableColumn, TableSummary
from .seed_data import DATA_DIR, SEED_DB_PATH, SEED_DEPLOYS_PATH, SEED_LOGS_PATH, ensure_seed_data

UPLOADS_DIR = DATA_DIR / "uploads"

FORBIDDEN_SQL_PATTERN = re.compile(
    r"\b(INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|REPLACE|TRUNCATE|ATTACH|DETACH|VACUUM|PRAGMA\s+writable_schema)\b",
    re.IGNORECASE,
)


def canonical_hash(data: Any) -> str:
    payload = json.dumps(data, sort_keys=True, default=str).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


class SQLiteConnector:
    """Strictly read-only SQLite connector with SHA-256 result hashing for verifiable proofs."""

    def __init__(self, db_path: Path, source_id: str, source_name: str, source_type: str):
        self.db_path = db_path
        self.source_id = source_id
        self.source_name = source_name
        self.source_type = source_type

    def _connect_readonly(self) -> sqlite3.Connection:
        uri = f"file:{self.db_path.as_posix()}?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=5.0)
        conn.row_factory = sqlite3.Row
        return conn

    def introspect(self) -> list[TableSummary]:
        conn = self._connect_readonly()
        try:
            tables_cur = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
            )
            table_names = [row["name"] for row in tables_cur.fetchall()]
            summaries: list[TableSummary] = []
            for table in table_names:
                safe_table = table.replace('"', '""')
                cols_cur = conn.execute(f'PRAGMA table_info("{safe_table}")')
                columns = [
                    TableColumn(name=r["name"], type=r["type"] or "TEXT")
                    for r in cols_cur.fetchall()
                ]
                cnt_row = conn.execute(f'SELECT COUNT(*) AS cnt FROM "{safe_table}"').fetchone()
                summaries.append(
                    TableSummary(
                        name=table,
                        row_count=int(cnt_row["cnt"]) if cnt_row else 0,
                        columns=columns,
                    )
                )
            return summaries
        finally:
            conn.close()

    def execute_readonly(self, sql: str, max_preview_rows: int = 25) -> dict[str, Any]:
        cleaned = sql.strip().rstrip(";").strip()
        if ";" in cleaned:
            raise ValueError("Multiple SQL statements are not allowed.")
        if not re.match(r"^(SELECT|WITH)\b", cleaned, re.IGNORECASE):
            raise ValueError("Only read-only SELECT/WITH queries are permitted.")
        if FORBIDDEN_SQL_PATTERN.search(cleaned):
            raise ValueError("Query contains forbidden mutating SQL keywords.")

        t0 = time.perf_counter()
        conn = self._connect_readonly()
        try:
            cur = conn.execute(cleaned)
            all_rows = [dict(r) for r in cur.fetchall()]
            duration_ms = round((time.perf_counter() - t0) * 1000, 2)
            preview = all_rows[:max_preview_rows]
            result_hash = canonical_hash(all_rows)
            return {
                "sql": cleaned,
                "row_count": len(all_rows),
                "rows": all_rows,
                "rows_preview": preview,
                "duration_ms": duration_ms,
                "result_sha256": result_hash,
            }
        finally:
            conn.close()


class LogConnector:
    def __init__(self, logs_path: Path):
        self.logs_path = logs_path

    def count(self) -> int:
        if not self.logs_path.exists():
            return 0
        with self.logs_path.open("r", encoding="utf-8") as f:
            return sum(1 for _ in f)

    def search(
        self,
        service: str | None = None,
        level: str | None = None,
        region: str | None = None,
        error_code: str | None = None,
        keyword: str | None = None,
        limit: int = 20,
    ) -> list[dict[str, Any]]:
        if not self.logs_path.exists():
            return []
        matches: list[dict[str, Any]] = []
        with self.logs_path.open("r", encoding="utf-8") as f:
            for line in f:
                if not line.strip():
                    continue
                entry = json.loads(line)
                if service and entry.get("service") != service:
                    continue
                if level and entry.get("level") != level:
                    continue
                if region and entry.get("region") != region:
                    continue
                if error_code and entry.get("error_code") != error_code:
                    continue
                if keyword and keyword.lower() not in json.dumps(entry).lower():
                    continue
                matches.append(entry)
        # Return most recent entries first
        return list(reversed(matches[-limit:]))

    def aggregate_errors(self) -> list[dict[str, Any]]:
        if not self.logs_path.exists():
            return []
        buckets: dict[tuple[str, str, str], dict[str, Any]] = {}
        with self.logs_path.open("r", encoding="utf-8") as f:
            for line in f:
                if not line.strip():
                    continue
                entry = json.loads(line)
                if entry.get("level") not in ("ERROR", "WARN"):
                    continue
                key = (
                    entry.get("service", "unknown"),
                    entry.get("error_code", "UNKNOWN"),
                    entry.get("region", "GLOBAL"),
                )
                if key not in buckets:
                    buckets[key] = {
                        "service": key[0],
                        "error_code": key[1],
                        "region": key[2],
                        "level": entry.get("level"),
                        "count": 0,
                        "latest_timestamp": entry.get("timestamp"),
                        "sample_message": entry.get("message", ""),
                    }
                buckets[key]["count"] += 1
                buckets[key]["latest_timestamp"] = entry.get("timestamp")
        return sorted(buckets.values(), key=lambda x: x["count"], reverse=True)


class DeployConnector:
    def __init__(self, deploys_path: Path):
        self.deploys_path = deploys_path

    def list_all(self) -> list[dict[str, Any]]:
        if not self.deploys_path.exists():
            return []
        return json.loads(self.deploys_path.read_text(encoding="utf-8"))

    def search(self, service: str | None = None, keyword: str | None = None) -> list[dict[str, Any]]:
        deploys = self.list_all()
        results = []
        for d in deploys:
            if service and d.get("service") != service:
                continue
            if keyword and keyword.lower() not in json.dumps(d).lower():
                continue
            results.append(d)
        return results


def _infer_sqlite_type(values: list[str]) -> str:
    non_empty = [v.strip() for v in values if v is not None and v.strip() != ""]
    if not non_empty:
        return "TEXT"
    is_int = True
    is_real = True
    for val in non_empty[:200]:
        try:
            int(val)
        except ValueError:
            is_int = False
        try:
            float(val)
        except ValueError:
            is_real = False
    if is_int:
        return "INTEGER"
    if is_real:
        return "REAL"
    return "TEXT"


def _sanitize_ident(name: str, fallback: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9_]", "_", name.strip()).strip("_").lower()
    if not cleaned:
        cleaned = fallback
    if cleaned[0].isdigit():
        cleaned = f"col_{cleaned}"
    return cleaned


class SourceRegistry:
    """Manages the active data source (seeded ops DB or uploaded CSV/SQLite)."""

    def __init__(self) -> None:
        ensure_seed_data()
        UPLOADS_DIR.mkdir(parents=True, exist_ok=True)
        self._sources: dict[str, SQLiteConnector] = {
            "seeded_ops": SQLiteConnector(
                db_path=SEED_DB_PATH,
                source_id="seeded_ops",
                source_name="Payments & Orders Ops (Seeded Demo)",
                source_type="seeded_ops",
            )
        }
        self.active_source_id: str = "seeded_ops"
        self.log_connector = LogConnector(SEED_LOGS_PATH)
        self.deploy_connector = DeployConnector(SEED_DEPLOYS_PATH)

    def get_connector(self, source_id: str | None = None) -> SQLiteConnector:
        sid = source_id or self.active_source_id
        if sid not in self._sources:
            raise KeyError(f"Unknown data source: {sid}")
        return self._sources[sid]

    def get_source_info(self, source_id: str | None = None) -> DataSourceInfo:
        conn = self.get_connector(source_id)
        is_seeded = conn.source_id == "seeded_ops"
        return DataSourceInfo(
            source_id=conn.source_id,
            source_name=conn.source_name,
            source_type=conn.source_type,  # type: ignore[arg-type]
            tables=conn.introspect(),
            log_entries_count=self.log_connector.count() if is_seeded else 0,
            deploy_events_count=len(self.deploy_connector.list_all()) if is_seeded else 0,
        )

    def reset_to_demo(self) -> DataSourceInfo:
        ensure_seed_data(force=False)
        self.active_source_id = "seeded_ops"
        return self.get_source_info("seeded_ops")

    def import_csv(self, filename: str, raw_bytes: bytes) -> DataSourceInfo:
        text = raw_bytes.decode("utf-8-sig", errors="replace")
        reader = csv.reader(io.StringIO(text))
        rows = list(reader)
        if len(rows) < 2:
            raise ValueError("CSV must contain a header row and at least one data row.")

        raw_headers = rows[0]
        headers: list[str] = []
        seen: set[str] = set()
        for idx, h in enumerate(raw_headers):
            col = _sanitize_ident(h, f"col_{idx}")
            while col in seen:
                col = f"{col}_{idx}"
            seen.add(col)
            headers.append(col)

        data_rows = [r for r in rows[1:] if any(cell.strip() for cell in r)]
        col_types: list[str] = []
        for i in range(len(headers)):
            sample_vals = [r[i] if i < len(r) else "" for r in data_rows]
            col_types.append(_infer_sqlite_type(sample_vals))

        safe_stem = _sanitize_ident(Path(filename).stem, "uploaded_data")
        source_id = f"csv_{safe_stem}_{int(time.time())}"
        db_path = UPLOADS_DIR / f"{source_id}.db"

        conn = sqlite3.connect(db_path)
        cols_ddl = ", ".join(f'"{h}" {t}' for h, t in zip(headers, col_types))
        conn.execute(f'CREATE TABLE "uploaded_dataset" ({cols_ddl})')

        placeholders = ", ".join("?" for _ in headers)
        casted_rows = []
        for r in data_rows:
            row_vals: list[Any] = []
            for idx, ctype in enumerate(col_types):
                raw_val = r[idx].strip() if idx < len(r) else ""
                if raw_val == "":
                    row_vals.append(None)
                elif ctype == "INTEGER":
                    row_vals.append(int(raw_val))
                elif ctype == "REAL":
                    row_vals.append(float(raw_val))
                else:
                    row_vals.append(raw_val)
            casted_rows.append(tuple(row_vals))

        conn.executemany(f'INSERT INTO "uploaded_dataset" VALUES ({placeholders})', casted_rows)
        conn.commit()
        conn.close()

        connector = SQLiteConnector(
            db_path=db_path,
            source_id=source_id,
            source_name=f"CSV: {filename}",
            source_type="uploaded_csv",
        )
        self._sources[source_id] = connector
        self.active_source_id = source_id
        return self.get_source_info(source_id)

    def import_sqlite(self, filename: str, raw_bytes: bytes) -> DataSourceInfo:
        if not raw_bytes.startswith(b"SQLite format 3"):
            raise ValueError("Uploaded file is not a valid SQLite 3 database.")
        safe_stem = _sanitize_ident(Path(filename).stem, "uploaded_db")
        source_id = f"db_{safe_stem}_{int(time.time())}"
        db_path = UPLOADS_DIR / f"{source_id}.db"
        db_path.write_bytes(raw_bytes)

        connector = SQLiteConnector(
            db_path=db_path,
            source_id=source_id,
            source_name=f"SQLite: {filename}",
            source_type="uploaded_sqlite",
        )
        tables = connector.introspect()
        if not tables:
            db_path.unlink(missing_ok=True)
            raise ValueError("Uploaded SQLite database contains no user tables.")

        self._sources[source_id] = connector
        self.active_source_id = source_id
        return self.get_source_info(source_id)


registry = SourceRegistry()
