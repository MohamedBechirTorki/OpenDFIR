"""Database layer for OpenDFIR with SQLite WAL mode and Cryptographic Hash-Chained Audit Trail."""

import hashlib
import json
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Generator, List, Optional

from opendfir.config import DB_PATH, ensure_directories
from opendfir.security import hash_password


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class ForensicDatabase:
    """Production SQLite database engine with WAL concurrency and tamper-evident audit logging."""

    def __init__(self, db_path: Optional[Path] = None) -> None:
        ensure_directories()
        self.db_path = Path(db_path) if db_path else DB_PATH
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def connect(self) -> Generator[sqlite3.Connection, None, None]:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self.connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id TEXT PRIMARY KEY,
                    username TEXT UNIQUE NOT NULL,
                    full_name TEXT NOT NULL,
                    email TEXT NOT NULL,
                    role TEXT NOT NULL,
                    password_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS cases (
                    id TEXT PRIMARY KEY,
                    case_number TEXT UNIQUE NOT NULL,
                    title TEXT NOT NULL,
                    description TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'OPEN',
                    severity TEXT NOT NULL DEFAULT 'HIGH',
                    assigned_investigator TEXT NOT NULL,
                    tags_json TEXT NOT NULL DEFAULT '[]',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS case_notes (
                    id TEXT PRIMARY KEY,
                    case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
                    author TEXT NOT NULL,
                    note_type TEXT NOT NULL DEFAULT 'INVESTIGATION',
                    content TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS evidence (
                    id TEXT PRIMARY KEY,
                    case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
                    filename TEXT NOT NULL,
                    evidence_type TEXT NOT NULL,
                    source_host TEXT NOT NULL DEFAULT 'WORKSTATION-01',
                    sha256 TEXT NOT NULL,
                    sha1 TEXT NOT NULL,
                    md5 TEXT NOT NULL,
                    size_bytes INTEGER NOT NULL,
                    mime_type TEXT NOT NULL,
                    storage_path TEXT NOT NULL,
                    vault_encrypted_path TEXT,
                    is_encrypted INTEGER NOT NULL DEFAULT 1,
                    integrity_status TEXT NOT NULL DEFAULT 'VERIFIED',
                    analysis_status TEXT NOT NULL DEFAULT 'PENDING',
                    metadata_json TEXT NOT NULL DEFAULT '{}',
                    acquired_by TEXT NOT NULL,
                    acquired_at TEXT NOT NULL,
                    last_verified_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS artifacts (
                    id TEXT PRIMARY KEY,
                    case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
                    evidence_id TEXT NOT NULL REFERENCES evidence(id) ON DELETE CASCADE,
                    module TEXT NOT NULL,
                    artifact_type TEXT NOT NULL,
                    category TEXT NOT NULL,
                    title TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    timestamp TEXT,
                    severity TEXT NOT NULL DEFAULT 'INFO',
                    mitre_tactic TEXT,
                    mitre_technique TEXT,
                    is_suspicious INTEGER NOT NULL DEFAULT 0,
                    attributes_json TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS memory_findings (
                    id TEXT PRIMARY KEY,
                    case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
                    evidence_id TEXT NOT NULL REFERENCES evidence(id) ON DELETE CASCADE,
                    plugin_name TEXT NOT NULL,
                    finding_type TEXT NOT NULL,
                    pid INTEGER,
                    ppid INTEGER,
                    process_name TEXT,
                    severity TEXT NOT NULL DEFAULT 'INFO',
                    summary TEXT NOT NULL,
                    details_json TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS timeline_events (
                    id TEXT PRIMARY KEY,
                    case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
                    evidence_id TEXT REFERENCES evidence(id) ON DELETE CASCADE,
                    artifact_id TEXT,
                    timestamp TEXT NOT NULL,
                    source_module TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    host TEXT NOT NULL DEFAULT 'WORKSTATION-01',
                    user_account TEXT,
                    process_or_object TEXT,
                    description TEXT NOT NULL,
                    severity TEXT NOT NULL DEFAULT 'INFO',
                    mitre_technique TEXT,
                    kill_chain_phase TEXT,
                    raw_json TEXT NOT NULL DEFAULT '{}'
                );

                CREATE TABLE IF NOT EXISTS threat_detections (
                    id TEXT PRIMARY KEY,
                    case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
                    evidence_id TEXT REFERENCES evidence(id) ON DELETE CASCADE,
                    artifact_id TEXT,
                    engine_type TEXT NOT NULL,
                    rule_name TEXT NOT NULL,
                    rule_id TEXT,
                    severity TEXT NOT NULL DEFAULT 'HIGH',
                    indicator_value TEXT NOT NULL,
                    mitre_technique TEXT,
                    description TEXT NOT NULL,
                    matched_context_json TEXT NOT NULL DEFAULT '{}',
                    detected_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_logs (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    id TEXT UNIQUE NOT NULL,
                    timestamp TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    role TEXT NOT NULL,
                    action TEXT NOT NULL,
                    case_id TEXT,
                    evidence_id TEXT,
                    details_json TEXT NOT NULL DEFAULT '{}',
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_artifacts_case ON artifacts(case_id, module);
                CREATE INDEX IF NOT EXISTS idx_timeline_case_ts ON timeline_events(case_id, timestamp);
                CREATE INDEX IF NOT EXISTS idx_detections_case ON threat_detections(case_id, severity);
                CREATE INDEX IF NOT EXISTS idx_memory_case ON memory_findings(case_id, finding_type);
                """
            )
        self._ensure_default_users()

    def _ensure_default_users(self) -> None:
        with self.connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()
            if row and row["cnt"] > 0:
                return
            now = utc_now_iso()
            default_users = [
                (
                    "usr-lefi-01",
                    "med",
                    "Med",
                    "thisishama@gmail.com",
                    "ADMIN",
                    hash_password("OpenDFIR#2026!"),
                    now,
                ),
                (
                    "usr-analyst-02",
                    "elena.vance",
                    "Elena Vance (Senior SOC Analyst)",
                    "elena.vance@opendfir.org",
                    "LEAD_INVESTIGATOR",
                    hash_password("Analyst#2026!"),
                    now,
                ),
                (
                    "usr-responder-03",
                    "marcus.cole",
                    "Marcus Cole (Incident Responder)",
                    "marcus.cole@opendfir.org",
                    "ANALYST",
                    hash_password("Responder#2026!"),
                    now,
                ),
            ]
            conn.executemany(
                """
                INSERT INTO users (id, username, full_name, email, role, password_hash, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                default_users,
            )

    # -------------------------------------------------------------------------
    # Tamper-Evident Cryptographic Hash-Chained Audit Trail (Chapter 11)
    # -------------------------------------------------------------------------
    def log_audit(
        self,
        actor: str,
        action: str,
        details: Optional[Dict[str, Any]] = None,
        role: str = "ADMIN",
        case_id: Optional[str] = None,
        evidence_id: Optional[str] = None,
        conn: Optional[sqlite3.Connection] = None,
    ) -> Dict[str, Any]:
        """Append a cryptographically hash-chained audit record."""
        if conn is not None:
            return self._insert_audit_with_conn(conn, actor, action, details, role, case_id, evidence_id)
        with self.connect() as c:
            return self._insert_audit_with_conn(c, actor, action, details, role, case_id, evidence_id)

    def _insert_audit_with_conn(
        self,
        conn: sqlite3.Connection,
        actor: str,
        action: str,
        details: Optional[Dict[str, Any]],
        role: str,
        case_id: Optional[str],
        evidence_id: Optional[str],
    ) -> Dict[str, Any]:
        last = conn.execute("SELECT entry_hash FROM audit_logs ORDER BY seq DESC LIMIT 1").fetchone()
        prev_hash = last["entry_hash"] if last else "0" * 64
        audit_id = f"aud-{uuid.uuid4().hex[:12]}"
        ts = utc_now_iso()
        details_str = json.dumps(details or {}, sort_keys=True)
        canonical = f"{prev_hash}|{ts}|{actor}|{role}|{action}|{case_id or ''}|{evidence_id or ''}|{details_str}"
        entry_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        conn.execute(
            """
            INSERT INTO audit_logs (id, timestamp, actor, role, action, case_id, evidence_id, details_json, prev_hash, entry_hash)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (audit_id, ts, actor, role, action, case_id, evidence_id, details_str, prev_hash, entry_hash),
        )
        return {
            "id": audit_id,
            "timestamp": ts,
            "actor": actor,
            "role": role,
            "action": action,
            "case_id": case_id,
            "evidence_id": evidence_id,
            "prev_hash": prev_hash,
            "entry_hash": entry_hash,
        }

    def verify_audit_chain(self) -> Dict[str, Any]:
        """Verify mathematical integrity of the entire chain-of-custody audit log."""
        with self.connect() as conn:
            rows = conn.execute("SELECT * FROM audit_logs ORDER BY seq ASC").fetchall()
        expected_prev = "0" * 64
        tampered = []
        for r in rows:
            canonical = (
                f"{r['prev_hash']}|{r['timestamp']}|{r['actor']}|{r['role']}|"
                f"{r['action']}|{r['case_id'] or ''}|{r['evidence_id'] or ''}|{r['details_json']}"
            )
            recomputed = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            if r["prev_hash"] != expected_prev or r["entry_hash"] != recomputed:
                tampered.append({"seq": r["seq"], "id": r["id"], "action": r["action"]})
            expected_prev = r["entry_hash"]
        return {
            "valid": len(tampered) == 0,
            "total_records": len(rows),
            "head_hash": expected_prev,
            "tampered_records": tampered,
            "verified_at": utc_now_iso(),
        }

    def list_audit_logs(self, case_id: Optional[str] = None, limit: int = 100) -> List[Dict[str, Any]]:
        with self.connect() as conn:
            if case_id:
                rows = conn.execute(
                    "SELECT * FROM audit_logs WHERE case_id = ? ORDER BY seq DESC LIMIT ?",
                    (case_id, limit),
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM audit_logs ORDER BY seq DESC LIMIT ?", (limit,)).fetchall()
        result = []
        for r in rows:
            d = dict(r)
            d["details"] = json.loads(d.pop("details_json", "{}"))
            result.append(d)
        return result

    # -------------------------------------------------------------------------
    # User & Auth queries
    # -------------------------------------------------------------------------
    def get_user_by_username(self, username: str) -> Optional[Dict[str, Any]]:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
            return dict(row) if row else None

    def list_users(self) -> List[Dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT id, username, full_name, email, role, created_at FROM users ORDER BY created_at ASC"
            ).fetchall()
            return [dict(r) for r in rows]

    # -------------------------------------------------------------------------
    # Case Management (Chapter 5.1)
    # -------------------------------------------------------------------------
    def create_case(
        self,
        title: str,
        description: str,
        assigned_investigator: str = "Med",
        severity: str = "CRITICAL",
        tags: Optional[List[str]] = None,
        case_id: Optional[str] = None,
        case_number: Optional[str] = None,
        actor: str = "Med",
    ) -> Dict[str, Any]:
        cid = case_id or f"case-{uuid.uuid4().hex[:10]}"
        now = utc_now_iso()
        with self.connect() as conn:
            if not case_number:
                cnt = conn.execute("SELECT COUNT(*) AS c FROM cases").fetchone()["c"]
                case_number = f"DFIR-2026-{cnt + 101:04d}"
            tags_str = json.dumps(tags or ["IR", "Forensics"])
            conn.execute(
                """
                INSERT INTO cases (id, case_number, title, description, status, severity, assigned_investigator, tags_json, created_at, updated_at)
                VALUES (?, ?, ?, ?, 'IN_PROGRESS', ?, ?, ?, ?, ?)
                """,
                (cid, case_number, title, description, severity.upper(), assigned_investigator, tags_str, now, now),
            )
            self._insert_audit_with_conn(
                conn,
                actor=actor,
                action="CASE_CREATED",
                details={"case_number": case_number, "title": title, "severity": severity},
                role="ADMIN",
                case_id=cid,
                evidence_id=None,
            )
        return self.get_case(cid)  # type: ignore

    def update_case(
        self,
        case_id: str,
        status: Optional[str] = None,
        assigned_investigator: Optional[str] = None,
        severity: Optional[str] = None,
        description: Optional[str] = None,
        title: Optional[str] = None,
        tags: Optional[List[str]] = None,
        actor: str = "Med",
    ) -> Optional[Dict[str, Any]]:
        current = self.get_case(case_id)
        if not current:
            return None
        real_id = current["id"]
        new_title = title.strip() if title and title.strip() else current["title"]
        new_status = status or current["status"]
        new_inv = assigned_investigator or current["assigned_investigator"]
        new_sev = severity or current["severity"]
        new_desc = description if description is not None else current["description"]
        new_tags = tags if tags is not None else current["tags"]
        now = utc_now_iso()
        with self.connect() as conn:
            conn.execute(
                """
                UPDATE cases
                SET title = ?, status = ?, assigned_investigator = ?, severity = ?, description = ?, tags_json = ?, updated_at = ?
                WHERE id = ?
                """,
                (new_title, new_status, new_inv, new_sev, new_desc, json.dumps(new_tags), now, real_id),
            )
            self._insert_audit_with_conn(
                conn,
                actor=actor,
                action="CASE_UPDATED",
                details={
                    "title": new_title,
                    "status": new_status,
                    "assigned_investigator": new_inv,
                    "severity": new_sev,
                },
                role="LEAD_INVESTIGATOR",
                case_id=real_id,
                evidence_id=None,
            )
        return self.get_case(real_id)

    def delete_case(self, case_id: str, actor: str = "Med") -> Optional[Dict[str, Any]]:
        current = self.get_case(case_id)
        if not current:
            return None
        real_id = current["id"]
        with self.connect() as conn:
            conn.execute("DELETE FROM cases WHERE id = ?", (real_id,))
            self._insert_audit_with_conn(
                conn,
                actor=actor,
                action="CASE_DELETED",
                details={"case_number": current["case_number"], "title": current["title"]},
                role="ADMIN",
                case_id=real_id,
                evidence_id=None,
            )
        return current

    def delete_case_note(self, case_id: str, note_id: str, actor: str = "Med") -> bool:
        current = self.get_case(case_id)
        if not current:
            return False
        real_id = current["id"]
        now = utc_now_iso()
        with self.connect() as conn:
            cur = conn.execute(
                "DELETE FROM case_notes WHERE id = ? AND case_id = ?",
                (note_id, real_id),
            )
            if cur.rowcount == 0:
                return False
            conn.execute("UPDATE cases SET updated_at = ? WHERE id = ?", (now, real_id))
            self._insert_audit_with_conn(
                conn,
                actor=actor,
                action="CASE_NOTE_DELETED",
                details={"note_id": note_id},
                role="ANALYST",
                case_id=real_id,
                evidence_id=None,
            )
        return True

    def add_case_note(
        self,
        case_id: str,
        author: str,
        content: str,
        note_type: str = "FINDING",
    ) -> Dict[str, Any]:
        note_id = f"note-{uuid.uuid4().hex[:10]}"
        now = utc_now_iso()
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO case_notes (id, case_id, author, note_type, content, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (note_id, case_id, author, note_type, content, now),
            )
            conn.execute("UPDATE cases SET updated_at = ? WHERE id = ?", (now, case_id))
            self._insert_audit_with_conn(
                conn,
                actor=author,
                action="CASE_NOTE_ADDED",
                details={"note_id": note_id, "note_type": note_type},
                role="ANALYST",
                case_id=case_id,
                evidence_id=None,
            )
        return {
            "id": note_id,
            "case_id": case_id,
            "author": author,
            "note_type": note_type,
            "content": content,
            "created_at": now,
        }

    def get_case(self, case_id: str) -> Optional[Dict[str, Any]]:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM cases WHERE id = ? OR case_number = ?", (case_id, case_id)).fetchone()
            if not row:
                return None
            c = dict(row)
            real_id = c["id"]
            c["tags"] = json.loads(c.pop("tags_json", "[]"))
            c["evidence_count"] = conn.execute(
                "SELECT COUNT(*) AS cnt FROM evidence WHERE case_id = ?", (real_id,)
            ).fetchone()["cnt"]
            c["artifact_count"] = conn.execute(
                "SELECT COUNT(*) AS cnt FROM artifacts WHERE case_id = ?", (real_id,)
            ).fetchone()["cnt"]
            c["suspicious_artifact_count"] = conn.execute(
                "SELECT COUNT(*) AS cnt FROM artifacts WHERE case_id = ? AND is_suspicious = 1", (real_id,)
            ).fetchone()["cnt"]
            c["timeline_count"] = conn.execute(
                "SELECT COUNT(*) AS cnt FROM timeline_events WHERE case_id = ?", (real_id,)
            ).fetchone()["cnt"]
            c["detection_count"] = conn.execute(
                "SELECT COUNT(*) AS cnt FROM threat_detections WHERE case_id = ?", (real_id,)
            ).fetchone()["cnt"]
            c["memory_finding_count"] = conn.execute(
                "SELECT COUNT(*) AS cnt FROM memory_findings WHERE case_id = ?", (real_id,)
            ).fetchone()["cnt"]
            notes = conn.execute(
                "SELECT * FROM case_notes WHERE case_id = ? ORDER BY created_at DESC", (real_id,)
            ).fetchall()
            c["notes"] = [dict(n) for n in notes]
            return c

    def list_cases(self) -> List[Dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute("SELECT id FROM cases ORDER BY created_at DESC").fetchall()
        return [self.get_case(r["id"]) for r in rows if r["id"]]  # type: ignore

    # -------------------------------------------------------------------------
    # Evidence Management (Chapter 5.2)
    # -------------------------------------------------------------------------
    def register_evidence(
        self,
        case_id: str,
        filename: str,
        evidence_type: str,
        source_host: str,
        sha256: str,
        sha1: str,
        md5: str,
        size_bytes: int,
        mime_type: str,
        storage_path: str,
        vault_encrypted_path: Optional[str],
        is_encrypted: bool,
        metadata: Dict[str, Any],
        acquired_by: str = "Med",
        evidence_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        ev_id = evidence_id or f"ev-{uuid.uuid4().hex[:10]}"
        now = utc_now_iso()
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO evidence (
                    id, case_id, filename, evidence_type, source_host,
                    sha256, sha1, md5, size_bytes, mime_type,
                    storage_path, vault_encrypted_path, is_encrypted,
                    integrity_status, analysis_status, metadata_json,
                    acquired_by, acquired_at, last_verified_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'VERIFIED', 'PENDING', ?, ?, ?, ?)
                """,
                (
                    ev_id,
                    case_id,
                    filename,
                    evidence_type,
                    source_host,
                    sha256,
                    sha1,
                    md5,
                    size_bytes,
                    mime_type,
                    storage_path,
                    vault_encrypted_path,
                    1 if is_encrypted else 0,
                    json.dumps(metadata),
                    acquired_by,
                    now,
                    now,
                ),
            )
            self._insert_audit_with_conn(
                conn,
                actor=acquired_by,
                action="EVIDENCE_ACQUIRED",
                details={
                    "filename": filename,
                    "evidence_type": evidence_type,
                    "sha256": sha256,
                    "size_bytes": size_bytes,
                    "encrypted_in_vault": is_encrypted,
                },
                role="LEAD_INVESTIGATOR",
                case_id=case_id,
                evidence_id=ev_id,
            )
        return self.get_evidence(ev_id)  # type: ignore

    def get_evidence(self, evidence_id: str) -> Optional[Dict[str, Any]]:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM evidence WHERE id = ?", (evidence_id,)).fetchone()
            if not row:
                return None
            d = dict(row)
            d["is_encrypted"] = bool(d["is_encrypted"])
            d["metadata"] = json.loads(d.pop("metadata_json", "{}"))
            return d

    def list_evidence(self, case_id: str) -> List[Dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM evidence WHERE case_id = ? ORDER BY acquired_at ASC", (case_id,)
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["is_encrypted"] = bool(d["is_encrypted"])
            d["metadata"] = json.loads(d.pop("metadata_json", "{}"))
            out.append(d)
        return out

    def update_evidence_status(
        self,
        evidence_id: str,
        analysis_status: Optional[str] = None,
        integrity_status: Optional[str] = None,
        metadata_updates: Optional[Dict[str, Any]] = None,
    ) -> None:
        ev = self.get_evidence(evidence_id)
        if not ev:
            return
        meta = ev["metadata"]
        if metadata_updates:
            meta.update(metadata_updates)
        now = utc_now_iso()
        with self.connect() as conn:
            conn.execute(
                """
                UPDATE evidence
                SET analysis_status = ?, integrity_status = ?, metadata_json = ?, last_verified_at = ?
                WHERE id = ?
                """,
                (
                    analysis_status or ev["analysis_status"],
                    integrity_status or ev["integrity_status"],
                    json.dumps(meta),
                    now,
                    evidence_id,
                ),
            )

    def delete_evidence(self, evidence_id: str, actor: str = "Med") -> Optional[Dict[str, Any]]:
        ev = self.get_evidence(evidence_id)
        if not ev:
            return None
        with self.connect() as conn:
            conn.execute("DELETE FROM evidence WHERE id = ?", (evidence_id,))
            self._insert_audit_with_conn(
                conn,
                actor=actor,
                action="EVIDENCE_DELETED",
                details={
                    "filename": ev["filename"],
                    "sha256": ev["sha256"],
                    "vault_preserved": True,
                },
                role="ADMIN",
                case_id=ev["case_id"],
                evidence_id=evidence_id,
            )
        return ev

    # -------------------------------------------------------------------------
    # Artifacts, Memory Findings, Timeline Events & Threat Detections
    # -------------------------------------------------------------------------
    def clear_evidence_derived_data(self, evidence_id: str) -> None:
        """Remove previous extraction records for idempotent re-analysis of an evidence item."""
        with self.connect() as conn:
            conn.execute("DELETE FROM artifacts WHERE evidence_id = ?", (evidence_id,))
            conn.execute("DELETE FROM memory_findings WHERE evidence_id = ?", (evidence_id,))
            conn.execute("DELETE FROM timeline_events WHERE evidence_id = ?", (evidence_id,))
            conn.execute("DELETE FROM threat_detections WHERE evidence_id = ?", (evidence_id,))

    def insert_artifact(
        self,
        case_id: str,
        evidence_id: str,
        module: str,
        artifact_type: str,
        category: str,
        title: str,
        summary: str,
        timestamp: Optional[str] = None,
        severity: str = "INFO",
        mitre_tactic: Optional[str] = None,
        mitre_technique: Optional[str] = None,
        is_suspicious: bool = False,
        attributes: Optional[Dict[str, Any]] = None,
    ) -> str:
        art_id = f"art-{uuid.uuid4().hex[:10]}"
        now = utc_now_iso()
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO artifacts (
                    id, case_id, evidence_id, module, artifact_type, category,
                    title, summary, timestamp, severity, mitre_tactic, mitre_technique,
                    is_suspicious, attributes_json, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    art_id,
                    case_id,
                    evidence_id,
                    module,
                    artifact_type,
                    category,
                    title,
                    summary,
                    timestamp,
                    severity,
                    mitre_tactic,
                    mitre_technique,
                    1 if is_suspicious else 0,
                    json.dumps(attributes or {}),
                    now,
                ),
            )
        return art_id

    def list_artifacts(
        self,
        case_id: str,
        module: Optional[str] = None,
        suspicious_only: bool = False,
        search: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        query = "SELECT * FROM artifacts WHERE case_id = ?"
        params: List[Any] = [case_id]
        if module and module != "all":
            query += " AND module = ?"
            params.append(module)
        if suspicious_only:
            query += " AND is_suspicious = 1"
        if search:
            query += " AND (title LIKE ? OR summary LIKE ? OR attributes_json LIKE ?)"
            q = f"%{search}%"
            params.extend([q, q, q])
        query += " ORDER BY is_suspicious DESC, COALESCE(timestamp, created_at) ASC"
        with self.connect() as conn:
            rows = conn.execute(query, params).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["is_suspicious"] = bool(d["is_suspicious"])
            d["attributes"] = json.loads(d.pop("attributes_json", "{}"))
            out.append(d)
        return out

    def insert_memory_finding(
        self,
        case_id: str,
        evidence_id: str,
        plugin_name: str,
        finding_type: str,
        summary: str,
        pid: Optional[int] = None,
        ppid: Optional[int] = None,
        process_name: Optional[str] = None,
        severity: str = "INFO",
        details: Optional[Dict[str, Any]] = None,
    ) -> str:
        fid = f"mem-{uuid.uuid4().hex[:10]}"
        now = utc_now_iso()
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO memory_findings (
                    id, case_id, evidence_id, plugin_name, finding_type,
                    pid, ppid, process_name, severity, summary, details_json, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    fid,
                    case_id,
                    evidence_id,
                    plugin_name,
                    finding_type,
                    pid,
                    ppid,
                    process_name,
                    severity,
                    summary,
                    json.dumps(details or {}),
                    now,
                ),
            )
        return fid

    def list_memory_findings(self, case_id: str, finding_type: Optional[str] = None) -> List[Dict[str, Any]]:
        query = "SELECT * FROM memory_findings WHERE case_id = ?"
        params: List[Any] = [case_id]
        if finding_type:
            query += " AND finding_type = ?"
            params.append(finding_type)
        query += " ORDER BY CASE severity WHEN 'CRITICAL' THEN 1 WHEN 'HIGH' THEN 2 WHEN 'MEDIUM' THEN 3 ELSE 4 END, pid ASC"
        with self.connect() as conn:
            rows = conn.execute(query, params).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["details"] = json.loads(d.pop("details_json", "{}"))
            out.append(d)
        return out

    def insert_timeline_event(
        self,
        case_id: str,
        timestamp: str,
        source_module: str,
        event_type: str,
        description: str,
        evidence_id: Optional[str] = None,
        artifact_id: Optional[str] = None,
        host: str = "WORKSTATION-01",
        user_account: Optional[str] = None,
        process_or_object: Optional[str] = None,
        severity: str = "INFO",
        mitre_technique: Optional[str] = None,
        kill_chain_phase: Optional[str] = None,
        raw_data: Optional[Dict[str, Any]] = None,
    ) -> str:
        tid = f"tl-{uuid.uuid4().hex[:10]}"
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO timeline_events (
                    id, case_id, evidence_id, artifact_id, timestamp,
                    source_module, event_type, host, user_account, process_or_object,
                    description, severity, mitre_technique, kill_chain_phase, raw_json
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    tid,
                    case_id,
                    evidence_id,
                    artifact_id,
                    timestamp,
                    source_module,
                    event_type,
                    host,
                    user_account,
                    process_or_object,
                    description,
                    severity,
                    mitre_technique,
                    kill_chain_phase,
                    json.dumps(raw_data or {}),
                ),
            )
        return tid

    def list_timeline_events(
        self,
        case_id: str,
        source_module: Optional[str] = None,
        min_severity: Optional[str] = None,
        search: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        query = "SELECT * FROM timeline_events WHERE case_id = ?"
        params: List[Any] = [case_id]
        if source_module and source_module != "all":
            query += " AND source_module = ?"
            params.append(source_module)
        if min_severity == "SUSPICIOUS":
            query += " AND severity IN ('MEDIUM', 'HIGH', 'CRITICAL')"
        elif min_severity in ("CRITICAL", "HIGH", "MEDIUM", "INFO"):
            query += " AND severity = ?"
            params.append(min_severity)
        if search:
            query += " AND (description LIKE ? OR process_or_object LIKE ? OR event_type LIKE ?)"
            q = f"%{search}%"
            params.extend([q, q, q])
        query += " ORDER BY timestamp ASC"
        with self.connect() as conn:
            rows = conn.execute(query, params).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["raw"] = json.loads(d.pop("raw_json", "{}"))
            out.append(d)
        return out

    def insert_threat_detection(
        self,
        case_id: str,
        engine_type: str,
        rule_name: str,
        indicator_value: str,
        description: str,
        severity: str = "HIGH",
        rule_id: Optional[str] = None,
        mitre_technique: Optional[str] = None,
        evidence_id: Optional[str] = None,
        artifact_id: Optional[str] = None,
        matched_context: Optional[Dict[str, Any]] = None,
    ) -> str:
        did = f"det-{uuid.uuid4().hex[:10]}"
        now = utc_now_iso()
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO threat_detections (
                    id, case_id, evidence_id, artifact_id, engine_type,
                    rule_name, rule_id, severity, indicator_value, mitre_technique,
                    description, matched_context_json, detected_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    did,
                    case_id,
                    evidence_id,
                    artifact_id,
                    engine_type,
                    rule_name,
                    rule_id,
                    severity,
                    indicator_value,
                    mitre_technique,
                    description,
                    json.dumps(matched_context or {}),
                    now,
                ),
            )
        return did

    def list_threat_detections(self, case_id: str, engine_type: Optional[str] = None) -> List[Dict[str, Any]]:
        query = "SELECT * FROM threat_detections WHERE case_id = ?"
        params: List[Any] = [case_id]
        if engine_type and engine_type != "all":
            query += " AND engine_type = ?"
            params.append(engine_type)
        query += " ORDER BY CASE severity WHEN 'CRITICAL' THEN 1 WHEN 'HIGH' THEN 2 WHEN 'MEDIUM' THEN 3 ELSE 4 END, detected_at DESC"
        with self.connect() as conn:
            rows = conn.execute(query, params).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["matched_context"] = json.loads(d.pop("matched_context_json", "{}"))
            out.append(d)
        return out
