from __future__ import annotations

from pathlib import Path
import json
import sqlite3
import time
from contextlib import contextmanager

from .shaping import canonical, digest, redact


class AuditStore:
    def __init__(self, path: Path, roots=()):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path, self.roots = path, roots
        with self.connect() as db:
            db.executescript("""
            CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, at REAL, run_id TEXT, tool TEXT, arguments TEXT, result_hash TEXT, status TEXT, code TEXT);
            CREATE TABLE IF NOT EXISTS evidence(id TEXT PRIMARY KEY, run_id TEXT NOT NULL, record TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS iocs(run_id TEXT PRIMARY KEY, record TEXT NOT NULL);
            """)
            columns = {row[1] for row in db.execute("PRAGMA table_info(audit)")}
            if "elapsed_ms" not in columns:  # databases created before durations were kept
                db.execute("ALTER TABLE audit ADD COLUMN elapsed_ms INTEGER")
        try:
            path.chmod(0o600)
        except OSError:
            pass

    @contextmanager
    def connect(self):
        connection=sqlite3.connect(self.path,timeout=30)
        try:
            with connection:
                yield connection
        finally:
            connection.close()

    def record(self, tool: str, arguments: dict, result, *, status="ok", code=None, elapsed_ms=None):
        elapsed = elapsed_ms if type(elapsed_ms) is int and elapsed_ms >= 0 else None
        with self.connect() as db:
            db.execute("INSERT INTO audit(at,run_id,tool,arguments,result_hash,status,code,elapsed_ms) VALUES(?,?,?,?,?,?,?,?)",(time.time(), arguments.get("run_id"), tool, canonical(redact(arguments,self.roots)).decode(),digest(result),status,redact(code,self.roots) if code else None,elapsed))

    def save_evidence(self, evidence: dict):
        with self.connect() as db:
            db.execute("INSERT OR REPLACE INTO evidence VALUES(?,?,?)",(evidence["id"],evidence["run_id"],canonical(evidence).decode()))

    def evidence(self, run_id: str):
        with self.connect() as db:
            return [json.loads(row[0]) for row in db.execute("SELECT record FROM evidence WHERE run_id=? ORDER BY id",(run_id,))]

    def list(self, run_id=None, limit=100):
        with self.connect() as db:
            db.row_factory = sqlite3.Row
            rows = db.execute("SELECT * FROM audit WHERE (? IS NULL OR run_id=?) ORDER BY id DESC LIMIT ?",(run_id,run_id,limit)).fetchall()
            return [dict(r) for r in rows]

    def save_iocs(self,run_id,record):
        with self.connect() as db:
            db.execute("INSERT OR REPLACE INTO iocs VALUES(?,?)",(run_id,canonical(record).decode()))

    def iocs(self,run_id):
        with self.connect() as db:
            row=db.execute("SELECT record FROM iocs WHERE run_id=?",(run_id,)).fetchone()
            return json.loads(row[0]) if row else []

