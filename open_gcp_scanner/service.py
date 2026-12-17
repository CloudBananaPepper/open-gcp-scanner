"""SQLite-backed findings API with scheduled read-only scans."""
from __future__ import annotations

import json
import os
import sqlite3
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

VALID_STATUSES = {"open", "fixed", "dismissed", "in_progress"}


def serve(scan, host="127.0.0.1", port=8000):
    database = os.getenv("SCANNER_DATABASE", "./scanner.db")
    lock = threading.Lock()

    def connect():
        db = sqlite3.connect(database, timeout=30)
        db.row_factory = sqlite3.Row
        return db

    with connect() as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS scan_runs(id INTEGER PRIMARY KEY, status TEXT, findings_count INTEGER DEFAULT 0, errors TEXT, started_at TEXT, completed_at TEXT);
        CREATE TABLE IF NOT EXISTS findings(finding_key TEXT PRIMARY KEY, resource_id TEXT, resource_name TEXT, resource_type TEXT, reason TEXT, location TEXT, estimated_monthly_savings REAL, evidence TEXT, scope TEXT, status TEXT DEFAULT 'open', first_seen_at TEXT, last_seen_at TEXT, last_scan_id INTEGER);
        """)

    def run_scan():
        with lock:
            started = datetime.now(timezone.utc).isoformat()
            with connect() as db:
                scan_id = db.execute("INSERT INTO scan_runs(status,started_at) VALUES('running',?)", (started,)).lastrowid
            try:
                findings = scan()
                stamp = datetime.now(timezone.utc).isoformat()
                with connect() as db:
                    for item in findings:
                        values = (item.get("finding_key", item.get("resource_id", "unknown")), item.get("resource_id"), item.get("resource_name"), item.get("resource_type"), item.get("reason"), item.get("location"), item.get("estimated_monthly_savings"), json.dumps(item.get("evidence", {})), json.dumps(item.get("scope", {})), stamp, stamp, scan_id)
                        db.execute("""INSERT INTO findings(finding_key,resource_id,resource_name,resource_type,reason,location,estimated_monthly_savings,evidence,scope,first_seen_at,last_seen_at,last_scan_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(finding_key) DO UPDATE SET resource_id=excluded.resource_id,resource_name=excluded.resource_name,resource_type=excluded.resource_type,reason=excluded.reason,location=excluded.location,estimated_monthly_savings=excluded.estimated_monthly_savings,evidence=excluded.evidence,scope=excluded.scope,last_seen_at=excluded.last_seen_at,last_scan_id=excluded.last_scan_id""", values)
                    db.execute("UPDATE scan_runs SET status='completed',findings_count=?,completed_at=? WHERE id=?", (len(findings), stamp, scan_id))
                return {"scan_id": scan_id, "status": "completed", "findings_count": len(findings)}
            except Exception as exc:
                with connect() as db:
                    db.execute("UPDATE scan_runs SET status='failed',errors=?,completed_at=? WHERE id=?", (str(exc), datetime.now(timezone.utc).isoformat(), scan_id))
                return {"scan_id": scan_id, "status": "failed", "error": str(exc)}

    stop = threading.Event()

    def schedule():
        interval = max(1, int(os.getenv("SCAN_INTERVAL_HOURS", "6"))) * 3600
        while not stop.wait(interval):
            run_scan()

    threading.Thread(target=schedule, daemon=True).start()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def send_json(self, value, code=200):
            body = json.dumps(value, default=str).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            parsed = urlparse(self.path)
            with connect() as db:
                if parsed.path in ("/health", "/healthz"):
                    return self.send_json({"status": "ok"})
                if parsed.path in ("/", "/status"):
                    row = db.execute("SELECT * FROM scan_runs ORDER BY id DESC LIMIT 1").fetchone()
                    return self.send_json({"status": "ready", "latest_scan": dict(row) if row else None})
                if parsed.path == "/findings":
                    query = parse_qs(parsed.query)
                    filters, args = [], []
                    for key in ("status", "resource_type"):
                        if query.get(key):
                            filters.append(key + "=?")
                            args.append(query[key][0])
                    sql = "SELECT * FROM findings" + ((" WHERE " + " AND ".join(filters)) if filters else "") + " ORDER BY last_seen_at DESC"
                    results = []
                    for row in db.execute(sql, args):
                        item = dict(row)
                        item["evidence"] = json.loads(item["evidence"] or "{}")
                        item["scope"] = json.loads(item["scope"] or "{}")
                        results.append(item)
                    return self.send_json(results)
                if parsed.path == "/summary":
                    counts = db.execute("SELECT status,COUNT(*) AS count FROM findings GROUP BY status")
                    return self.send_json({"findings": {row["status"]: row["count"] for row in counts}, "scans": db.execute("SELECT COUNT(*) FROM scan_runs").fetchone()[0]})
                if parsed.path == "/scans":
                    return self.send_json([dict(row) for row in db.execute("SELECT * FROM scan_runs ORDER BY id DESC LIMIT 100")])
            return self.send_json({"error": "not found"}, 404)

        def do_POST(self):
            if urlparse(self.path).path != "/scan":
                return self.send_json({"error": "not found"}, 404)
            result = run_scan()
            return self.send_json(result, 200 if result["status"] == "completed" else 500)

        def do_PUT(self):
            parts = urlparse(self.path).path.strip("/").split("/")
            if len(parts) != 3 or parts[0] != "findings" or parts[2] != "status":
                return self.send_json({"error": "not found"}, 404)
            try:
                status = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0")))).get("status")
            except (ValueError, json.JSONDecodeError):
                return self.send_json({"error": "invalid JSON"}, 400)
            if status not in VALID_STATUSES:
                return self.send_json({"error": "invalid status"}, 400)
            with connect() as db:
                result = db.execute("UPDATE findings SET status=? WHERE finding_key=?", (status, unquote(parts[1])))
            if not result.rowcount:
                return self.send_json({"error": "finding not found"}, 404)
            return self.send_json({"status": status})

    server = ThreadingHTTPServer((host, port), Handler)
    try:
        server.serve_forever()
    finally:
        stop.set()
        server.server_close()
