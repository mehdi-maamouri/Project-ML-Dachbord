import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path


def _now():
    return datetime.now(timezone.utc).isoformat()


def _elapsed_seconds(started_at, finished_at):
    try:
        started = datetime.fromisoformat(started_at.replace("Z", "+00:00"))
        finished = datetime.fromisoformat(finished_at.replace("Z", "+00:00"))
    except (AttributeError, TypeError, ValueError):
        return None
    return round(max(0.0, (finished - started).total_seconds()), 3)


def _decode(value, fallback):
    try:
        return json.loads(value)
    except (TypeError, json.JSONDecodeError):
        return fallback


class CsvAnalysisStore:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connection() as connection:
            connection.execute("PRAGMA journal_mode = WAL")
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS csv_analysis_sessions (
                    analysis_id TEXT PRIMARY KEY,
                    filename TEXT NOT NULL,
                    input_format TEXT,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    total_records INTEGER NOT NULL DEFAULT 0,
                    attack_count INTEGER NOT NULL DEFAULT 0,
                    normal_count INTEGER NOT NULL DEFAULT 0,
                    summary_json TEXT NOT NULL DEFAULT '{}',
                    metadata_json TEXT NOT NULL DEFAULT '{}',
                    errors_json TEXT NOT NULL DEFAULT '[]'
                );
                CREATE TABLE IF NOT EXISTS csv_analysis_detections (
                    record_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    analysis_id TEXT NOT NULL REFERENCES csv_analysis_sessions(analysis_id) ON DELETE CASCADE,
                    source_row INTEGER,
                    timestamp TEXT,
                    source_ip TEXT,
                    destination_ip TEXT,
                    protocol TEXT,
                    classification TEXT,
                    attack_family TEXT,
                    confidence REAL,
                    anomaly_status TEXT,
                    record_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_csv_detections_session_time
                    ON csv_analysis_detections(analysis_id, timestamp DESC, record_id DESC);
                CREATE INDEX IF NOT EXISTS idx_csv_detections_session_class_family
                    ON csv_analysis_detections(analysis_id, classification, attack_family);
                """
            )
            detection_columns = {
                row["name"] for row in connection.execute(
                    "PRAGMA table_info(csv_analysis_detections)"
                )
            }
            session_columns = {
                row["name"] for row in connection.execute(
                    "PRAGMA table_info(csv_analysis_sessions)"
                )
            }
            if "completed_at" not in session_columns:
                connection.execute(
                    "ALTER TABLE csv_analysis_sessions ADD COLUMN completed_at TEXT"
                )
            if "processing_duration_seconds" not in session_columns:
                connection.execute(
                    """
                    ALTER TABLE csv_analysis_sessions
                    ADD COLUMN processing_duration_seconds REAL
                    """
                )
            if "anomaly_status" not in detection_columns:
                connection.execute(
                    "ALTER TABLE csv_analysis_detections ADD COLUMN anomaly_status TEXT"
                )
            interrupted = connection.execute(
                """
                SELECT analysis_id, errors_json, created_at
                FROM csv_analysis_sessions
                WHERE status IN ('queued', 'running')
                """
            ).fetchall()
            interrupted_at = _now()
            for row in interrupted:
                errors = _decode(row["errors_json"], [])
                errors.append("Processing was interrupted by a backend restart.")
                connection.execute(
                    """
                    UPDATE csv_analysis_sessions
                    SET status = 'failed', updated_at = ?, errors_json = ?,
                        processing_duration_seconds = ?
                    WHERE analysis_id = ?
                    """,
                    (
                        interrupted_at,
                        json.dumps(errors),
                        _elapsed_seconds(row["created_at"], interrupted_at),
                        row["analysis_id"],
                    ),
                )
            terminal = connection.execute(
                """
                SELECT analysis_id, status, created_at, updated_at,
                    completed_at, processing_duration_seconds, metadata_json
                FROM csv_analysis_sessions
                WHERE status IN ('completed', 'failed')
                    AND (completed_at IS NULL OR processing_duration_seconds IS NULL)
                """
            ).fetchall()
            for row in terminal:
                completed_at = row["completed_at"]
                if row["status"] == "completed" and completed_at is None:
                    completed_at = row["updated_at"]
                duration = row["processing_duration_seconds"]
                if duration is None:
                    metadata = _decode(row["metadata_json"], {})
                    duration = metadata.get("processing_seconds")
                    try:
                        duration = max(0.0, float(duration))
                    except (TypeError, ValueError):
                        duration = _elapsed_seconds(
                            row["created_at"], row["updated_at"]
                        )
                connection.execute(
                    """
                    UPDATE csv_analysis_sessions
                    SET completed_at = ?, processing_duration_seconds = ?
                    WHERE analysis_id = ?
                    """,
                    (completed_at, duration, row["analysis_id"]),
                )

    def _connect(self):
        connection = sqlite3.connect(self.path, timeout=30)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        return connection

    @contextmanager
    def _connection(self):
        connection = self._connect()
        try:
            with connection:
                yield connection
        finally:
            connection.close()

    @staticmethod
    def _session_payload(row):
        if row is None:
            return None
        summary = _decode(row["summary_json"], {})
        summary.pop("map_candidates_cache", None)
        return {
            "analysis_id": row["analysis_id"],
            "filename": row["filename"],
            "format": row["input_format"],
            "status": row["status"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "completed_at": row["completed_at"],
            "processing_duration_seconds": row["processing_duration_seconds"],
            "total_records": row["total_records"],
            "attack_count": row["attack_count"],
            "normal_count": row["normal_count"],
            "attack_family_distribution": summary.get(
                "attack_family_distribution", {}
            ),
            "errors": _decode(row["errors_json"], []),
            "metadata": _decode(row["metadata_json"], {}),
            **summary,
        }

    def create(self, analysis_id, filename):
        now = _now()
        with self._connection() as connection:
            connection.execute(
                """
                INSERT INTO csv_analysis_sessions
                    (analysis_id, filename, status, created_at, updated_at)
                VALUES (?, ?, 'queued', ?, ?)
                """,
                (analysis_id, filename, now, now),
            )

    def update_progress(self, analysis_id, progress):
        with self._connection() as connection:
            row = connection.execute(
                "SELECT metadata_json FROM csv_analysis_sessions WHERE analysis_id = ?",
                (analysis_id,),
            ).fetchone()
            if row is None:
                return
            metadata = _decode(row["metadata_json"], {})
            metadata["progress"] = progress
            connection.execute(
                """
                UPDATE csv_analysis_sessions
                SET status = ?, input_format = COALESCE(?, input_format),
                    updated_at = ?, metadata_json = ?
                WHERE analysis_id = ?
                """,
                (
                    progress.get("status", "running"),
                    progress.get("detected_format"),
                    _now(),
                    json.dumps(metadata),
                    analysis_id,
                ),
            )

    def insert_detections(self, analysis_id, records):
        if not records:
            return
        rows = [
            (
                analysis_id,
                item.get("row"),
                item.get("timestamp"),
                item.get("source_ip"),
                item.get("destination_ip"),
                item.get("protocol"),
                item.get("classification"),
                item.get("attack_family"),
                item.get("confidence"),
                item.get("anomaly_status"),
                json.dumps(item, default=str),
            )
            for item in records
        ]
        with self._connection() as connection:
            connection.executemany(
                """
                INSERT INTO csv_analysis_detections
                    (analysis_id, source_row, timestamp, source_ip,
                     destination_ip, protocol, classification, attack_family,
                     confidence, anomaly_status, record_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                rows,
            )

    def complete(self, analysis_id, result):
        metadata = {
            key: value
            for key, value in result.items()
            if key not in {
                "sample_predictions",
                "attack_family_distribution",
                "attack_count",
                "normal_count",
                "total_rows",
                "anomaly_summary",
                "filename",
                "format",
                "status",
            }
        }
        summary = {
            "attack_family_distribution": result.get(
                "attack_family_distribution", {}
            ),
            "actual_class_distribution": result.get(
                "actual_class_distribution", {}
            ),
            "actual_attack_type_distribution": result.get(
                "actual_attack_type_distribution", {}
            ),
            "attack_percentage": result.get("attack_percentage", 0),
            "normal_percentage": result.get("normal_percentage", 0),
            "anomaly_summary": result.get("anomaly_summary", {}),
            "sample_predictions": result.get("sample_predictions", []),
        }
        completed_at = _now()
        with self._connection() as connection:
            row = connection.execute(
                """
                SELECT created_at FROM csv_analysis_sessions
                WHERE analysis_id = ?
                """,
                (analysis_id,),
            ).fetchone()
            if row is None:
                return
            duration = result.get("processing_seconds")
            try:
                duration = max(0.0, float(duration))
            except (TypeError, ValueError):
                duration = _elapsed_seconds(row["created_at"], completed_at)
            connection.execute(
                """
                UPDATE csv_analysis_sessions
                SET input_format = ?, status = 'completed', updated_at = ?,
                    completed_at = ?, processing_duration_seconds = ?,
                    total_records = ?, attack_count = ?, normal_count = ?,
                    summary_json = ?, metadata_json = ?, errors_json = ?
                WHERE analysis_id = ?
                """,
                (
                    result.get("format"),
                    completed_at,
                    completed_at,
                    duration,
                    result.get("total_rows", 0),
                    result.get("attack_count", 0),
                    result.get("normal_count", 0),
                    json.dumps(summary, default=str),
                    json.dumps(metadata, default=str),
                    json.dumps([]),
                    analysis_id,
                ),
            )

    def fail(self, analysis_id, error):
        failed_at = _now()
        with self._connection() as connection:
            row = connection.execute(
                """
                SELECT errors_json, created_at
                FROM csv_analysis_sessions WHERE analysis_id = ?
                """,
                (analysis_id,),
            ).fetchone()
            if row is None:
                return
            errors = _decode(row["errors_json"], [])
            errors.append(str(error))
            connection.execute(
                """
                UPDATE csv_analysis_sessions
                SET status = 'failed', updated_at = ?,
                    processing_duration_seconds = ?, errors_json = ?
                WHERE analysis_id = ?
                """,
                (
                    failed_at,
                    _elapsed_seconds(row["created_at"], failed_at),
                    json.dumps(errors),
                    analysis_id,
                ),
            )

    def get(self, analysis_id):
        with self._connection() as connection:
            row = connection.execute(
                "SELECT * FROM csv_analysis_sessions WHERE analysis_id = ?",
                (analysis_id,),
            ).fetchone()
        return self._session_payload(row)

    def anomaly_summary(self, analysis_id):
        with self._connection() as connection:
            session = connection.execute(
                """
                SELECT status, total_records, summary_json
                FROM csv_analysis_sessions WHERE analysis_id = ?
                """,
                (analysis_id,),
            ).fetchone()
            if session is None:
                return None

            summary = _decode(session["summary_json"], {})
            cached = summary.get("anomaly_summary")
            if (
                session["status"] == "completed"
                and cached
                and cached.get("total_records") == session["total_records"]
            ):
                return {"analysis_id": analysis_id, **cached}

            row = connection.execute(
                """
                SELECT COUNT(*) AS total,
                    SUM(CASE WHEN anomaly_status = 'Anomalous' THEN 1 ELSE 0 END)
                        AS anomalous,
                    SUM(CASE WHEN anomaly_status = 'Normal' THEN 1 ELSE 0 END)
                        AS normal,
                    AVG(CAST(
                        json_extract(record_json, '$.anomaly_score_normalized')
                        AS REAL
                    )) AS average_score
                FROM csv_analysis_detections WHERE analysis_id = ?
                """,
                (analysis_id,),
            ).fetchone()

            total = row["total"] or 0
            anomalous = row["anomalous"] or 0
            normal = row["normal"] or 0
            result = {
                "total_records": total,
                "anomalous_count": anomalous,
                "normal_count": normal,
                "unscored_count": max(0, total - anomalous - normal),
                "anomaly_percentage": (
                    round(anomalous / total * 100, 2) if total else 0
                ),
                "average_score": (
                    round(row["average_score"], 6)
                    if row["average_score"] is not None
                    else None
                ),
            }
            if session["status"] == "completed":
                summary["anomaly_summary"] = result
                connection.execute(
                    """
                    UPDATE csv_analysis_sessions SET summary_json = ?
                    WHERE analysis_id = ?
                    """,
                    (json.dumps(summary), analysis_id),
                )
        return {"analysis_id": analysis_id, **result}

    def list(self, limit=100):
        with self._connection() as connection:
            rows = connection.execute(
                """
                SELECT * FROM csv_analysis_sessions
                ORDER BY created_at DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [self._session_payload(row) for row in rows]

    def history(
        self,
        page=1,
        page_size=100,
        search=None,
        start_date=None,
        end_date=None,
        status=None,
    ):
        clauses = []
        values = []
        if search:
            clauses.append(
                "(filename LIKE ? COLLATE NOCASE OR analysis_id LIKE ?)"
            )
            values.extend((f"%{search}%", f"%{search}%"))
        if start_date:
            clauses.append("date(created_at) >= ?")
            values.append(start_date)
        if end_date:
            clauses.append("date(created_at) <= ?")
            values.append(end_date)
        if status == "processing":
            clauses.append("status IN ('queued', 'running')")
        elif status and status != "All":
            clauses.append("status = ?")
            values.append(status)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        offset = (page - 1) * page_size

        with self._connection() as connection:
            total = connection.execute(
                f"SELECT COUNT(*) FROM csv_analysis_sessions {where}",
                values,
            ).fetchone()[0]
            rows = connection.execute(
                f"""
                SELECT * FROM csv_analysis_sessions
                {where}
                ORDER BY created_at DESC, analysis_id DESC
                LIMIT ? OFFSET ?
                """,
                [*values, page_size, offset],
            ).fetchall()
            summary_row = connection.execute(
                """
                SELECT COUNT(*) AS analysis_count,
                    SUM(CASE WHEN status = 'completed' THEN 1 ELSE 0 END) AS completed_count,
                    SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END) AS failed_count,
                    SUM(CASE WHEN status IN ('queued', 'running') THEN 1 ELSE 0 END) AS processing_count,
                    SUM(total_records) AS total_records,
                    SUM(attack_count) AS attack_count,
                    SUM(normal_count) AS normal_count
                FROM csv_analysis_sessions
                """
            ).fetchone()

        summary = {
            key: summary_row[key] or 0
            for key in (
                "analysis_count",
                "completed_count",
                "failed_count",
                "processing_count",
                "total_records",
                "attack_count",
                "normal_count",
            )
        }
        return {
            "count": total,
            "page": page,
            "page_size": page_size,
            "summary": summary,
            "analyses": [self._session_payload(row) for row in rows],
        }

    def delete(self, analysis_id):
        with self._connection() as connection:
            cursor = connection.execute(
                """
                DELETE FROM csv_analysis_sessions
                WHERE analysis_id = ? AND status NOT IN ('queued', 'running')
                """,
                (analysis_id,),
            )
            if cursor.rowcount:
                return "deleted"
            row = connection.execute(
                "SELECT status FROM csv_analysis_sessions WHERE analysis_id = ?",
                (analysis_id,),
            ).fetchone()
        if row is None:
            return "not_found"
        return "processing"

    def job_snapshot(self, analysis_id):
        session = self.get(analysis_id)
        if session is None:
            return None
        metadata = session["metadata"]
        progress = metadata.get("progress", {})
        if session["status"] == "completed":
            result = {
                **metadata,
                **session,
                "status": "success",
                "filename": session["filename"],
                "format": session["format"],
                "total_rows": session["total_records"],
                "attack_count": session["attack_count"],
                "normal_count": session["normal_count"],
                "attack_family_distribution": session[
                    "attack_family_distribution"
                ],
            }
            return {**progress, "analysis_id": analysis_id,
                    "status": "completed", "result": result}
        return {
            **progress,
            "job_id": analysis_id,
            "analysis_id": analysis_id,
            "status": session["status"],
            "error": session["errors"][-1] if session["errors"] else None,
        }

    def _where(self, analysis_id, classification=None, attack_family=None,
               protocol=None, search=None, start_time=None, end_time=None,
               anomaly_status=None):
        clauses = ["analysis_id = ?"]
        values = [analysis_id]
        for field, value in (
            ("classification", classification),
            ("attack_family", attack_family),
            ("protocol", protocol),
            ("anomaly_status", anomaly_status),
        ):
            if value and value != "All":
                clauses.append(f"{field} = ?")
                values.append(value)
        if search:
            clauses.append(
                "(source_ip LIKE ? OR destination_ip LIKE ? "
                "OR protocol LIKE ? OR record_json LIKE ?)"
            )
            values.extend([f"%{search}%"] * 4)
        if start_time:
            clauses.append("timestamp >= ?")
            values.append(start_time)
        if end_time:
            clauses.append("timestamp <= ?")
            values.append(end_time)
        return " AND ".join(clauses), values

    def detections(
        self,
        analysis_id,
        page=1,
        page_size=100,
        total=None,
        **filters,
    ):
        where, values = self._where(analysis_id, **filters)
        offset = (page - 1) * page_size
        with self._connection() as connection:
            if total is None:
                total = connection.execute(
                    f"SELECT COUNT(*) FROM csv_analysis_detections WHERE {where}",
                    values,
                ).fetchone()[0]
            rows = connection.execute(
                f"""
                SELECT record_json FROM csv_analysis_detections
                WHERE {where}
                ORDER BY timestamp DESC, record_id DESC
                LIMIT ? OFFSET ?
                """,
                [*values, page_size, offset],
            ).fetchall()
        return {
            "analysis_id": analysis_id,
            "page": page,
            "page_size": page_size,
            "total": total,
            "detections": [
                _decode(row["record_json"], {}) for row in rows
            ],
        }

    def aggregates(self, analysis_id, **filters):
        where, values = self._where(analysis_id, **filters)
        with self._connection() as connection:
            counts = connection.execute(
                f"""
                SELECT COUNT(*) AS total,
                    SUM(CASE WHEN classification = 'Attack' THEN 1 ELSE 0 END) AS attacks,
                    SUM(CASE WHEN classification = 'Normal' THEN 1 ELSE 0 END) AS normals,
                    SUM(CASE WHEN anomaly_status = 'Anomalous' THEN 1 ELSE 0 END) AS anomalous,
                    AVG(confidence) AS average_confidence
                FROM csv_analysis_detections WHERE {where}
                """,
                values,
            ).fetchone()

            def grouped(field, extra_where="", extra_values=None, limit=100):
                rows = connection.execute(
                    f"""
                    SELECT {field} AS name, COUNT(*) AS count
                    FROM csv_analysis_detections
                    WHERE {where} AND {field} IS NOT NULL AND {field} != ''
                        {extra_where}
                    GROUP BY {field} ORDER BY count DESC, name LIMIT ?
                    """,
                    [*values, *(extra_values or []), limit],
                ).fetchall()
                return [{"name": row["name"], "count": row["count"]} for row in rows]

            families = grouped(
                "attack_family",
                " AND classification = 'Attack'",
                limit=100,
            )
            protocols = grouped(
                "protocol",
                " AND classification = 'Attack'",
                limit=100,
            )
            sources = grouped(
                "source_ip",
                " AND classification = 'Attack'",
                limit=10,
            )
            destinations = grouped(
                "destination_ip",
                " AND classification = 'Attack'",
                limit=10,
            )
            hours = connection.execute(
                f"""
                SELECT substr(timestamp, 1, 13) AS hour, COUNT(*) AS count
                FROM csv_analysis_detections WHERE {where}
                    AND timestamp IS NOT NULL AND timestamp != ''
                GROUP BY hour ORDER BY hour LIMIT 1000
                """,
                values,
            ).fetchall()
            unique_attack_source_ips = self._distinct_count(
                connection,
                where,
                values,
                "source_ip",
                "Attack",
            )
            unique_attack_destination_ips = self._distinct_count(
                connection,
                where,
                values,
                "destination_ip",
                "Attack",
            )
        total = counts["total"] or 0
        attacks = counts["attacks"] or 0
        normals = counts["normals"] or 0
        return {
            "analysis_id": analysis_id,
            "total_records": total,
            "attack_count": attacks,
            "normal_count": normals,
            "anomalous_count": counts["anomalous"] or 0,
            "attack_percentage": round(attacks / total * 100, 2) if total else 0,
            "attack_family_distribution": {
                item["name"]: item["count"] for item in families
            },
            "families": families,
            "protocols": protocols,
            "top_source_ips": sources,
            "top_destination_ips": destinations,
            "unique_attack_source_ips": unique_attack_source_ips,
            "unique_attack_destination_ips": unique_attack_destination_ips,
            "hourly_activity": [
                {"hour": row["hour"], "count": row["count"]} for row in hours
            ],
            "average_confidence": counts["average_confidence"],
        }

    @staticmethod
    def _distinct_count(connection, where, values, field, classification):
        return connection.execute(
            f"""
            SELECT COUNT(DISTINCT {field})
            FROM csv_analysis_detections
            WHERE {where} AND classification = ?
                AND {field} IS NOT NULL AND {field} != ''
            """,
            [*values, classification],
        ).fetchone()[0]

    def map_candidates(
        self,
        analysis_id,
        classification="All",
        attack_family="All",
        start_time=None,
        end_time=None,
        limit=200,
    ):
        has_filters = (
            classification != "All"
            or attack_family != "All"
            or start_time is not None
            or end_time is not None
        )
        cacheable = not has_filters and limit == 200
        if cacheable:
            with self._connection() as connection:
                session = connection.execute(
                    """
                    SELECT status, summary_json FROM csv_analysis_sessions
                    WHERE analysis_id = ?
                    """,
                    (analysis_id,),
                ).fetchone()
            if session is not None and session["status"] == "completed":
                cached = _decode(session["summary_json"], {}).get(
                    "map_candidates_cache"
                )
                if cached is not None:
                    return cached

        where, values = self._where(
            analysis_id,
            classification=classification,
            attack_family=attack_family,
            start_time=start_time,
            end_time=end_time,
        )
        candidates = {}
        with self._connection() as connection:
            if has_filters:
                total = connection.execute(
                    f"SELECT COUNT(*) FROM csv_analysis_detections WHERE {where}",
                    values,
                ).fetchone()[0]
            else:
                total = connection.execute(
                    """
                    SELECT total_records FROM csv_analysis_sessions
                    WHERE analysis_id = ?
                    """,
                    (analysis_id,),
                ).fetchone()["total_records"]
            rows = connection.execute(
                f"""
                WITH endpoints AS (
                    SELECT source_ip AS ip, classification,
                        1 AS source_role,
                        CASE WHEN source_ip = destination_ip THEN 1 ELSE 0 END
                            AS destination_role
                    FROM csv_analysis_detections
                    WHERE {where} AND source_ip IS NOT NULL AND source_ip != ''
                    UNION ALL
                    SELECT destination_ip AS ip, classification,
                        0 AS source_role, 1 AS destination_role
                    FROM csv_analysis_detections
                    WHERE {where} AND destination_ip IS NOT NULL
                        AND destination_ip != '' AND destination_ip != source_ip
                )
                SELECT ip, COUNT(*) AS count,
                    SUM(CASE WHEN classification = 'Attack' THEN 1 ELSE 0 END) AS attacks,
                    SUM(CASE WHEN classification = 'Normal' THEN 1 ELSE 0 END) AS normals,
                    MAX(source_role) AS source_ip_count,
                    MAX(destination_role) AS destination_ip_count
                FROM endpoints
                GROUP BY ip ORDER BY count DESC, ip LIMIT ?
                """,
                [*values, *values, limit],
            ).fetchall()
            candidate_ips = [row["ip"] for row in rows]
            family_rows = []
            if candidate_ips:
                placeholders = ",".join("?" for _ in candidate_ips)
                family_rows = connection.execute(
                    f"""
                    SELECT ip, attack_family AS family, COUNT(*) AS count
                    FROM (
                        SELECT source_ip AS ip, attack_family
                        FROM csv_analysis_detections
                        WHERE {where} AND classification = 'Attack'
                            AND source_ip IN ({placeholders})
                        UNION ALL
                        SELECT destination_ip AS ip, attack_family
                        FROM csv_analysis_detections
                        WHERE {where} AND classification = 'Attack'
                            AND destination_ip IN ({placeholders})
                    )
                    WHERE attack_family IS NOT NULL AND attack_family != ''
                    GROUP BY ip, attack_family
                    """,
                    [
                        *values,
                        *candidate_ips,
                        *values,
                        *candidate_ips,
                    ],
                ).fetchall()
            families_by_ip = {}
            for row in family_rows:
                families_by_ip.setdefault(row["ip"], {})[row["family"]] = row["count"]
            for row in rows:
                candidates[row["ip"]] = {
                    "ip": row["ip"],
                    "count": row["count"],
                    "attack_count": row["attacks"] or 0,
                    "normal_count": row["normals"] or 0,
                    "source_ip_count": row["source_ip_count"],
                    "destination_ip_count": row["destination_ip_count"],
                    "attack_families": families_by_ip.get(row["ip"], {}),
                }
        result = {
            "filtered_record_count": total,
            "candidates": sorted(
                candidates.values(),
                key=lambda item: (-item["count"], item["ip"]),
            )[:limit],
        }
        if cacheable:
            with self._connection() as connection:
                session = connection.execute(
                    """
                    SELECT status, summary_json FROM csv_analysis_sessions
                    WHERE analysis_id = ?
                    """,
                    (analysis_id,),
                ).fetchone()
                if session is not None and session["status"] == "completed":
                    summary = _decode(session["summary_json"], {})
                    summary["map_candidates_cache"] = result
                    connection.execute(
                        """
                        UPDATE csv_analysis_sessions SET summary_json = ?
                        WHERE analysis_id = ?
                        """,
                        (json.dumps(summary), analysis_id),
                    )
        return result

    def ip_detections(
        self,
        analysis_id,
        address,
        classification="All",
        attack_family="All",
        start_time=None,
        end_time=None,
        limit=10,
    ):
        where, values = self._where(
            analysis_id,
            classification=classification,
            attack_family=attack_family,
            start_time=start_time,
            end_time=end_time,
        )
        with self._connection() as connection:
            rows = connection.execute(
                f"""
                SELECT record_json FROM csv_analysis_detections
                WHERE {where} AND (source_ip = ? OR destination_ip = ?)
                ORDER BY timestamp DESC, record_id DESC LIMIT ?
                """,
                [*values, address, address, limit],
            ).fetchall()
        return [_decode(row["record_json"], {}) for row in rows]
