"""
GRC Exception & Policy Waiver Management System - Backend
Flask REST API with SQLite, risk scoring, and analytics
"""
import os
import csv
import json
import sqlite3
from datetime import datetime, timedelta
from flask import Flask, request, jsonify, g
from flask_cors import CORS

app = Flask(__name__)
CORS(app)

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH = os.path.join(BASE_DIR, "grc_exceptions.db")
REGISTRY_CSV = os.path.join(BASE_DIR, "sample_data", "exception_registry.csv")
LABELS_CSV = os.path.join(BASE_DIR, "sample_data", "exception_labels.csv")


# ──────────────────────────────────────────────
# Database helpers
# ──────────────────────────────────────────────

def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH, detect_types=sqlite3.PARSE_DECLTYPES)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(e=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()

    cur.executescript("""
        CREATE TABLE IF NOT EXISTS exceptions (
            id              TEXT PRIMARY KEY,
            exception_type  TEXT NOT NULL,
            department      TEXT,
            requester       TEXT,
            approver        TEXT,
            system_affected TEXT,
            justification   TEXT,
            risk_level      TEXT,
            status          TEXT,
            created_date    TEXT,
            expiry_date     TEXT,
            last_reviewed   TEXT,
            renewal_count   INTEGER DEFAULT 0,
            days_active     INTEGER DEFAULT 0,
            days_since_last_review INTEGER DEFAULT 0,
            approval_date   TEXT,
            is_recurring    INTEGER DEFAULT 0,
            requires_mfa    INTEGER DEFAULT 0,
            ticket_reference TEXT,
            risk_score      REAL DEFAULT 0,
            is_anomaly      INTEGER DEFAULT 0,
            anomaly_type    TEXT DEFAULT 'NORMAL',
            severity        TEXT DEFAULT 'low',
            anomaly_explanation TEXT,
            created_at      TEXT DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS audit_log (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            exception_id TEXT,
            action      TEXT,
            performed_by TEXT,
            details     TEXT,
            timestamp   TEXT DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS alerts (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            exception_id TEXT,
            alert_type  TEXT,
            message     TEXT,
            severity    TEXT,
            is_read     INTEGER DEFAULT 0,
            created_at  TEXT DEFAULT CURRENT_TIMESTAMP
        );
    """)
    conn.commit()
    return conn


def compute_risk_score(row: dict) -> float:
    """
    Risk score 0–100.
    Factors: risk_level, exception_type, days_active, renewal_count,
             days_since_last_review, status vs expiry
    """
    score = 0.0

    # Base score from risk level
    level_scores = {"Critical": 40, "High": 28, "Medium": 16, "Low": 6}
    score += level_scores.get(row.get("risk_level", "Low"), 6)

    # Exception type weight
    type_weights = {
        "Admin/Root Access": 20,
        "Encryption/Compliance Waiver": 18,
        "Privileged Account Exception": 17,
        "Network Segmentation Bypass": 15,
        "Data Access Exception": 13,
        "Firewall Rule Exception": 12,
        "Third-Party Vendor Access": 10,
        "Development Environment Exception": 5,
    }
    score += type_weights.get(row.get("exception_type", ""), 8)

    # Duration penalty
    days = int(row.get("days_active", 0))
    if days > 365:
        score += 20
    elif days > 180:
        score += 12
    elif days > 90:
        score += 6
    elif days > 30:
        score += 3

    # No renewal penalty
    renewals = int(row.get("renewal_count", 0))
    if renewals == 0 and days > 60:
        score += 8
    elif renewals == 0 and days > 30:
        score += 4

    # Stale review penalty
    stale = int(row.get("days_since_last_review", 0))
    if stale > 180:
        score += 10
    elif stale > 90:
        score += 6
    elif stale > 30:
        score += 3

    # Expired but active
    try:
        expiry = datetime.strptime(row.get("expiry_date", "2099-01-01"), "%Y-%m-%d")
        today = datetime.now()
        if row.get("status") == "Active" and expiry < today:
            score += 15
    except Exception:
        pass

    return min(round(score, 2), 100.0)


def load_csv_data(conn):
    """Load CSVs into the database."""
    cur = conn.cursor()
    cur.execute("SELECT COUNT(*) as cnt FROM exceptions")
    if cur.fetchone()["cnt"] > 0:
        return  # Already loaded

    labels = {}
    if os.path.exists(LABELS_CSV):
        with open(LABELS_CSV) as f:
            for row in csv.DictReader(f):
                labels[row["exception_id"]] = row

    if not os.path.exists(REGISTRY_CSV):
        return

    rows = []
    with open(REGISTRY_CSV) as f:
        for row in csv.DictReader(f):
            eid = row["exception_id"]
            label = labels.get(eid, {})
            risk_score = compute_risk_score(row)
            rows.append((
                eid,
                row.get("exception_type"),
                row.get("department"),
                row.get("requester"),
                row.get("approver"),
                row.get("system_affected"),
                row.get("justification"),
                row.get("risk_level"),
                row.get("status"),
                row.get("created_date"),
                row.get("expiry_date"),
                row.get("last_reviewed"),
                int(row.get("renewal_count", 0)),
                int(row.get("days_active", 0)),
                int(row.get("days_since_last_review", 0)),
                row.get("approval_date"),
                1 if row.get("is_recurring", "").lower() == "true" else 0,
                1 if row.get("requires_mfa", "").lower() == "true" else 0,
                row.get("ticket_reference"),
                risk_score,
                1 if label.get("is_anomaly", "").lower() == "true" else 0,
                label.get("anomaly_type", "NORMAL"),
                label.get("severity", "low"),
                label.get("explanation", ""),
            ))

    cur.executemany("""
        INSERT OR IGNORE INTO exceptions
        (id, exception_type, department, requester, approver, system_affected,
         justification, risk_level, status, created_date, expiry_date,
         last_reviewed, renewal_count, days_active, days_since_last_review,
         approval_date, is_recurring, requires_mfa, ticket_reference,
         risk_score, is_anomaly, anomaly_type, severity, anomaly_explanation)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
    """, rows)

    # Generate alerts for expiring / anomalous exceptions
    today = datetime.now()
    alerts = []
    for exc_id, *_, risk_score, is_anomaly, anomaly_type, severity, explanation in rows:
        # Need the full row for expiry check
        pass

    # Better: re-query after insert
    conn.commit()
    _generate_alerts(conn)


def _generate_alerts(conn):
    cur = conn.cursor()
    today = datetime.now()

    cur.execute("SELECT * FROM exceptions WHERE status = 'Active'")
    active = cur.fetchall()

    alerts_to_insert = []
    for exc in active:
        exc = dict(exc)
        try:
            expiry = datetime.strptime(exc["expiry_date"], "%Y-%m-%d")
            days_until_expiry = (expiry - today).days

            if exc["is_anomaly"] and exc["anomaly_type"] == "EXPIRED_ACTIVE_EXCEPTION":
                alerts_to_insert.append((
                    exc["id"], "EXPIRED_ACTIVE",
                    f"Exception {exc['id']} has EXPIRED but remains Active. Immediate action required.",
                    "critical"
                ))
            elif 0 < days_until_expiry <= 7:
                alerts_to_insert.append((
                    exc["id"], "EXPIRING_SOON",
                    f"Exception {exc['id']} expires in {days_until_expiry} days ({exc['expiry_date']}). Renew or revoke.",
                    "high"
                ))
            elif 7 < days_until_expiry <= 30:
                alerts_to_insert.append((
                    exc["id"], "EXPIRING_30_DAYS",
                    f"Exception {exc['id']} expires in {days_until_expiry} days. Plan renewal.",
                    "medium"
                ))

            if exc["is_anomaly"] and exc["anomaly_type"] == "LONG_RUNNING_EXCEPTION":
                alerts_to_insert.append((
                    exc["id"], "LONG_RUNNING",
                    f"Exception {exc['id']} has been active for {exc['days_active']} days with no renewal.",
                    "high"
                ))

            if exc["is_anomaly"] and exc["anomaly_type"] == "CRITICAL_RISK_EXCEPTION":
                alerts_to_insert.append((
                    exc["id"], "CRITICAL_RISK",
                    f"Critical-risk exception {exc['id']} requires re-evaluation by CISO.",
                    "critical"
                ))

        except Exception:
            pass

    cur.executemany("""
        INSERT OR IGNORE INTO alerts (exception_id, alert_type, message, severity)
        VALUES (?,?,?,?)
    """, alerts_to_insert)
    conn.commit()


# ──────────────────────────────────────────────
# REST API Endpoints
# ──────────────────────────────────────────────

def row_to_dict(row):
    return dict(row) if row else None


@app.route("/api/health", methods=["GET"])
def health():
    return jsonify({
        "status": "ok",
        "service": "GRC Exception Manager",
        "version": "1.0.0",
        "timestamp": datetime.now().isoformat()
    })


@app.route("/api/exceptions", methods=["GET"])
def get_exceptions():
    """
    List exceptions with filtering, sorting, pagination.
    Query params: status, risk_level, department, exception_type,
                  anomaly_only, search, sort_by, sort_order, page, per_page
    """
    db = get_db()
    cur = db.cursor()

    status_filter = request.args.get("status")
    risk_filter = request.args.get("risk_level")
    dept_filter = request.args.get("department")
    type_filter = request.args.get("exception_type")
    anomaly_only = request.args.get("anomaly_only", "false").lower() == "true"
    search = request.args.get("search", "").strip()
    sort_by = request.args.get("sort_by", "risk_score")
    sort_order = request.args.get("sort_order", "desc").upper()
    page = int(request.args.get("page", 1))
    per_page = int(request.args.get("per_page", 50))

    # Whitelist sort columns
    allowed_sort = {"risk_score", "days_active", "expiry_date", "created_date",
                    "risk_level", "status", "department", "exception_type"}
    if sort_by not in allowed_sort:
        sort_by = "risk_score"
    if sort_order not in ("ASC", "DESC"):
        sort_order = "DESC"

    conditions = []
    params = []

    if status_filter:
        conditions.append("status = ?")
        params.append(status_filter)
    if risk_filter:
        conditions.append("risk_level = ?")
        params.append(risk_filter)
    if dept_filter:
        conditions.append("department = ?")
        params.append(dept_filter)
    if type_filter:
        conditions.append("exception_type = ?")
        params.append(type_filter)
    if anomaly_only:
        conditions.append("is_anomaly = 1")
    if search:
        conditions.append("(id LIKE ? OR requester LIKE ? OR system_affected LIKE ? OR justification LIKE ?)")
        like = f"%{search}%"
        params.extend([like, like, like, like])

    where = "WHERE " + " AND ".join(conditions) if conditions else ""
    offset = (page - 1) * per_page

    cur.execute(f"SELECT COUNT(*) as cnt FROM exceptions {where}", params)
    total = cur.fetchone()["cnt"]

    cur.execute(
        f"SELECT * FROM exceptions {where} ORDER BY {sort_by} {sort_order} LIMIT ? OFFSET ?",
        params + [per_page, offset]
    )
    rows = [dict(r) for r in cur.fetchall()]

    return jsonify({
        "status": "success",
        "total": total,
        "page": page,
        "per_page": per_page,
        "pages": (total + per_page - 1) // per_page,
        "exceptions": rows
    })


@app.route("/api/exceptions/<exception_id>", methods=["GET"])
def get_exception(exception_id):
    db = get_db()
    cur = db.cursor()
    cur.execute("SELECT * FROM exceptions WHERE id = ?", (exception_id,))
    exc = cur.fetchone()
    if not exc:
        return jsonify({"status": "error", "message": "Not found"}), 404

    cur.execute("SELECT * FROM audit_log WHERE exception_id = ? ORDER BY timestamp DESC", (exception_id,))
    audit = [dict(r) for r in cur.fetchall()]

    return jsonify({
        "status": "success",
        "exception": dict(exc),
        "audit_trail": audit
    })


@app.route("/api/exceptions", methods=["POST"])
def create_exception():
    """Create a new exception request."""
    db = get_db()
    cur = db.cursor()
    data = request.get_json()

    required = ["exception_type", "requester", "justification", "risk_level", "expiry_date"]
    for field in required:
        if not data.get(field):
            return jsonify({"status": "error", "message": f"Missing field: {field}"}), 400

    today = datetime.now()
    try:
        expiry = datetime.strptime(data["expiry_date"], "%Y-%m-%d")
    except ValueError:
        return jsonify({"status": "error", "message": "Invalid expiry_date format (YYYY-MM-DD)"}), 400

    # Auto-generate ID
    cur.execute("SELECT COUNT(*) as cnt FROM exceptions")
    n = cur.fetchone()["cnt"] + 1
    exc_id = f"EXC-{n:04d}"

    risk_row = {
        "risk_level": data.get("risk_level", "Medium"),
        "exception_type": data.get("exception_type", ""),
        "days_active": 0,
        "days_since_last_review": 0,
        "renewal_count": 0,
        "status": "Pending Review",
        "expiry_date": data["expiry_date"],
    }
    risk_score = compute_risk_score(risk_row)

    cur.execute("""
        INSERT INTO exceptions
        (id, exception_type, department, requester, approver, system_affected,
         justification, risk_level, status, created_date, expiry_date,
         last_reviewed, renewal_count, days_active, days_since_last_review,
         ticket_reference, risk_score, is_anomaly, anomaly_type, severity)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
    """, (
        exc_id,
        data.get("exception_type"),
        data.get("department"),
        data.get("requester"),
        data.get("approver"),
        data.get("system_affected"),
        data.get("justification"),
        data.get("risk_level"),
        "Pending Review",
        today.strftime("%Y-%m-%d"),
        data["expiry_date"],
        today.strftime("%Y-%m-%d"),
        0, 0, 0,
        data.get("ticket_reference"),
        risk_score,
        0, "NORMAL", "low"
    ))

    cur.execute("""
        INSERT INTO audit_log (exception_id, action, performed_by, details)
        VALUES (?, ?, ?, ?)
    """, (exc_id, "CREATED", data.get("requester", "Unknown"), json.dumps(data)))
    db.commit()

    return jsonify({"status": "success", "exception_id": exc_id, "risk_score": risk_score}), 201


@app.route("/api/exceptions/<exception_id>/approve", methods=["POST"])
def approve_exception(exception_id):
    db = get_db()
    cur = db.cursor()
    data = request.get_json() or {}
    approver = data.get("approver", "System")

    cur.execute("SELECT * FROM exceptions WHERE id = ?", (exception_id,))
    exc = cur.fetchone()
    if not exc:
        return jsonify({"status": "error", "message": "Not found"}), 404

    cur.execute("""
        UPDATE exceptions SET status = 'Active', approver = ?, approval_date = ?
        WHERE id = ?
    """, (approver, datetime.now().strftime("%Y-%m-%d"), exception_id))

    cur.execute("""
        INSERT INTO audit_log (exception_id, action, performed_by, details)
        VALUES (?, ?, ?, ?)
    """, (exception_id, "APPROVED", approver, json.dumps({"notes": data.get("notes", "")})))
    db.commit()

    return jsonify({"status": "success", "message": f"{exception_id} approved"})


@app.route("/api/exceptions/<exception_id>/revoke", methods=["POST"])
def revoke_exception(exception_id):
    db = get_db()
    cur = db.cursor()
    data = request.get_json() or {}

    cur.execute("UPDATE exceptions SET status = 'Revoked' WHERE id = ?", (exception_id,))
    cur.execute("""
        INSERT INTO audit_log (exception_id, action, performed_by, details)
        VALUES (?, ?, ?, ?)
    """, (exception_id, "REVOKED", data.get("performed_by", "System"),
          json.dumps({"reason": data.get("reason", "Manual revocation")})))
    db.commit()

    return jsonify({"status": "success", "message": f"{exception_id} revoked"})


@app.route("/api/exceptions/<exception_id>/renew", methods=["POST"])
def renew_exception(exception_id):
    db = get_db()
    cur = db.cursor()
    data = request.get_json() or {}

    cur.execute("SELECT * FROM exceptions WHERE id = ?", (exception_id,))
    exc = dict(cur.fetchone())
    if not exc:
        return jsonify({"status": "error", "message": "Not found"}), 404

    new_expiry = data.get("new_expiry_date")
    if not new_expiry:
        new_expiry = (datetime.now() + timedelta(days=90)).strftime("%Y-%m-%d")

    new_renewal_count = exc["renewal_count"] + 1

    cur.execute("""
        UPDATE exceptions
        SET expiry_date = ?, renewal_count = ?, last_reviewed = ?, status = 'Active', is_anomaly = 0
        WHERE id = ?
    """, (new_expiry, new_renewal_count, datetime.now().strftime("%Y-%m-%d"), exception_id))

    cur.execute("""
        INSERT INTO audit_log (exception_id, action, performed_by, details)
        VALUES (?, ?, ?, ?)
    """, (exception_id, "RENEWED", data.get("performed_by", "System"),
          json.dumps({"new_expiry": new_expiry, "renewal_count": new_renewal_count})))
    db.commit()

    return jsonify({"status": "success", "new_expiry": new_expiry, "renewal_count": new_renewal_count})


@app.route("/api/analytics/summary", methods=["GET"])
def analytics_summary():
    db = get_db()
    cur = db.cursor()
    today = datetime.now().strftime("%Y-%m-%d")
    next_7 = (datetime.now() + timedelta(days=7)).strftime("%Y-%m-%d")
    next_30 = (datetime.now() + timedelta(days=30)).strftime("%Y-%m-%d")

    def q(sql, params=()):
        cur.execute(sql, params)
        return cur.fetchone()[0]

    def qall(sql, params=()):
        cur.execute(sql, params)
        return [dict(r) for r in cur.fetchall()]

    total = q("SELECT COUNT(*) FROM exceptions")
    active = q("SELECT COUNT(*) FROM exceptions WHERE status = 'Active'")
    expired = q("SELECT COUNT(*) FROM exceptions WHERE status = 'Expired'")
    pending = q("SELECT COUNT(*) FROM exceptions WHERE status = 'Pending Review'")
    revoked = q("SELECT COUNT(*) FROM exceptions WHERE status = 'Revoked'")
    anomalous = q("SELECT COUNT(*) FROM exceptions WHERE is_anomaly = 1")
    expired_active = q("""
        SELECT COUNT(*) FROM exceptions
        WHERE status = 'Active' AND expiry_date < ?
    """, (today,))
    expiring_7 = q("""
        SELECT COUNT(*) FROM exceptions
        WHERE status = 'Active' AND expiry_date BETWEEN ? AND ?
    """, (today, next_7))
    expiring_30 = q("""
        SELECT COUNT(*) FROM exceptions
        WHERE status = 'Active' AND expiry_date BETWEEN ? AND ?
    """, (today, next_30))

    avg_risk = q("SELECT AVG(risk_score) FROM exceptions WHERE status = 'Active'") or 0
    avg_days = q("SELECT AVG(days_active) FROM exceptions WHERE status = 'Active'") or 0

    # By risk level
    by_risk = qall("""
        SELECT risk_level, COUNT(*) as count FROM exceptions
        WHERE status = 'Active' GROUP BY risk_level ORDER BY count DESC
    """)

    # By department
    by_dept = qall("""
        SELECT department, COUNT(*) as count, AVG(risk_score) as avg_risk
        FROM exceptions WHERE status = 'Active'
        GROUP BY department ORDER BY count DESC LIMIT 10
    """)

    # By type
    by_type = qall("""
        SELECT exception_type, COUNT(*) as count FROM exceptions
        WHERE status = 'Active' GROUP BY exception_type ORDER BY count DESC
    """)

    # Anomaly breakdown
    by_anomaly = qall("""
        SELECT anomaly_type, severity, COUNT(*) as count
        FROM exceptions WHERE is_anomaly = 1
        GROUP BY anomaly_type ORDER BY count DESC
    """)

    # Top 10 riskiest active exceptions
    top_risk = qall("""
        SELECT id, exception_type, department, requester, risk_level, risk_score,
               status, expiry_date, days_active, anomaly_type
        FROM exceptions WHERE status = 'Active'
        ORDER BY risk_score DESC LIMIT 10
    """)

    # Monthly trend (created per month)
    monthly = qall("""
        SELECT substr(created_date, 1, 7) as month, COUNT(*) as count
        FROM exceptions
        GROUP BY month ORDER BY month
    """)

    return jsonify({
        "status": "success",
        "timestamp": datetime.now().isoformat(),
        "summary": {
            "total_exceptions": total,
            "active": active,
            "expired": expired,
            "pending_review": pending,
            "revoked": revoked,
            "anomalous": anomalous,
            "expired_but_active": expired_active,
            "expiring_within_7_days": expiring_7,
            "expiring_within_30_days": expiring_30,
            "average_risk_score": round(avg_risk, 2),
            "average_days_active": round(avg_days, 1),
        },
        "by_risk_level": by_risk,
        "by_department": by_dept,
        "by_exception_type": by_type,
        "anomaly_breakdown": by_anomaly,
        "top_risky_exceptions": top_risk,
        "monthly_trend": monthly,
    })


@app.route("/api/analytics/risk-heatmap", methods=["GET"])
def risk_heatmap():
    """Department × RiskLevel matrix for heatmap visualization."""
    db = get_db()
    cur = db.cursor()
    cur.execute("""
        SELECT department, risk_level, COUNT(*) as count
        FROM exceptions WHERE status = 'Active'
        GROUP BY department, risk_level
    """)
    rows = [dict(r) for r in cur.fetchall()]
    return jsonify({"status": "success", "heatmap_data": rows})


@app.route("/api/alerts", methods=["GET"])
def get_alerts():
    db = get_db()
    cur = db.cursor()
    severity_filter = request.args.get("severity")
    read_filter = request.args.get("is_read")
    limit = int(request.args.get("limit", 50))

    conditions = []
    params = []
    if severity_filter:
        conditions.append("a.severity = ?")
        params.append(severity_filter)
    if read_filter is not None:
        conditions.append("a.is_read = ?")
        params.append(0 if read_filter == "false" else 1)

    where = "WHERE " + " AND ".join(conditions) if conditions else ""
    cur.execute(f"""
        SELECT a.*, e.exception_type, e.department, e.requester
        FROM alerts a
        LEFT JOIN exceptions e ON a.exception_id = e.id
        {where}
        ORDER BY a.severity DESC, a.created_at DESC
        LIMIT ?
    """, params + [limit])

    alerts = [dict(r) for r in cur.fetchall()]
    unread = sum(1 for a in alerts if not a["is_read"])

    return jsonify({
        "status": "success",
        "total": len(alerts),
        "unread": unread,
        "alerts": alerts
    })


@app.route("/api/alerts/<int:alert_id>/read", methods=["POST"])
def mark_alert_read(alert_id):
    db = get_db()
    db.execute("UPDATE alerts SET is_read = 1 WHERE id = ?", (alert_id,))
    db.commit()
    return jsonify({"status": "success"})


@app.route("/api/report/audit", methods=["GET"])
def audit_report():
    """Generate audit report — exceptions expiring, anomalous, or high-risk."""
    db = get_db()
    cur = db.cursor()
    today = datetime.now()
    next_30 = (today + timedelta(days=30)).strftime("%Y-%m-%d")

    cur.execute("""
        SELECT * FROM exceptions
        WHERE is_anomaly = 1 OR
              (status = 'Active' AND expiry_date <= ?) OR
              (risk_level IN ('Critical','High') AND status = 'Active')
        ORDER BY risk_score DESC
    """, (next_30,))
    flagged = [dict(r) for r in cur.fetchall()]

    cur.execute("""
        SELECT * FROM exceptions WHERE status = 'Pending Review'
        ORDER BY days_since_last_review DESC
    """)
    pending = [dict(r) for r in cur.fetchall()]

    return jsonify({
        "status": "success",
        "generated_at": today.isoformat(),
        "report_period": f"{(today - timedelta(days=30)).strftime('%Y-%m-%d')} to {today.strftime('%Y-%m-%d')}",
        "flagged_exceptions": flagged,
        "pending_review": pending,
        "total_flagged": len(flagged),
        "total_pending": len(pending),
    })


@app.route("/api/report/export", methods=["GET"])
def export_csv():
    """Export all exceptions as CSV text."""
    from flask import Response
    db = get_db()
    cur = db.cursor()
    cur.execute("SELECT * FROM exceptions ORDER BY risk_score DESC")
    rows = [dict(r) for r in cur.fetchall()]

    if not rows:
        return jsonify({"status": "error", "message": "No data"}), 404

    import io
    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=rows[0].keys())
    writer.writeheader()
    writer.writerows(rows)

    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=grc_exceptions_export.csv"}
    )


@app.route("/api/docs", methods=["GET"])
def api_docs():
    return jsonify({
        "service": "GRC Exception & Policy Waiver Management API",
        "version": "1.0.0",
        "endpoints": [
            {"method": "GET",  "path": "/api/health",                       "desc": "Health check"},
            {"method": "GET",  "path": "/api/exceptions",                   "desc": "List exceptions (filterable, sortable, paginated)"},
            {"method": "POST", "path": "/api/exceptions",                   "desc": "Create new exception request"},
            {"method": "GET",  "path": "/api/exceptions/<id>",              "desc": "Get single exception + audit trail"},
            {"method": "POST", "path": "/api/exceptions/<id>/approve",      "desc": "Approve an exception"},
            {"method": "POST", "path": "/api/exceptions/<id>/revoke",       "desc": "Revoke an exception"},
            {"method": "POST", "path": "/api/exceptions/<id>/renew",        "desc": "Renew an exception"},
            {"method": "GET",  "path": "/api/analytics/summary",            "desc": "Full analytics summary"},
            {"method": "GET",  "path": "/api/analytics/risk-heatmap",       "desc": "Dept × Risk heatmap data"},
            {"method": "GET",  "path": "/api/alerts",                       "desc": "Active alerts (filterable)"},
            {"method": "POST", "path": "/api/alerts/<id>/read",             "desc": "Mark alert as read"},
            {"method": "GET",  "path": "/api/report/audit",                 "desc": "Audit-ready exception report"},
            {"method": "GET",  "path": "/api/report/export",                "desc": "Export all exceptions as CSV"},
        ]
    })


if __name__ == "__main__":
    print("Initializing GRC Exception Manager...")
    conn = init_db()
    load_csv_data(conn)
    conn.close()
    print(f"Database ready: {DB_PATH}")
    print("Starting server on http://localhost:5050")
    app.run(debug=True, host="0.0.0.0", port=5050, threaded=True)
