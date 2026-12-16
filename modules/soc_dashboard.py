import csv
from datetime import datetime, timezone
import io

PLAYBOOKS = {
    "Password Checker": "Enforce minimum 12-character passphrase policy and enable MFA.",
    "File Integrity Monitor": "Compare diff against last known-good backup; restore baseline if unauthorized.",
    "Login Monitor": "Block offending source IP at firewall, enforce rate-limiting, and reset demo credentials.",
    "Traffic Analyzer": "Inspect anomalous top talkers and restrict unnecessary egress/ingress ports.",
    "Phishing Detector": "Block domain on DNS sinkhole/proxy and warn users against credential submission.",
    "Network Scanner": "Close unused listening services and restrict firewall rules to trusted subnets.",
    "Web/Log Audit": "Patch missing HTTP security headers and investigate repeated 401/404/SQLi probes.",
}


def get_dashboard_data(conn, severity: str = "", module: str = "", status: str = "", search: str = "") -> dict:
    query = "SELECT * FROM events WHERE 1=1"
    params = []

    if severity:
        query += " AND severity = ?"
        params.append(severity)
    if module:
        query += " AND module = ?"
        params.append(module)
    if status:
        query += " AND status = ?"
        params.append(status)
    if search:
        query += " AND (title LIKE ? OR description LIKE ?)"
        params.extend([f"%{search}%", f"%{search}%"])

    query += " ORDER BY id DESC LIMIT 150"
    events = conn.execute(query, params).fetchall()

    total_events = conn.execute("SELECT COUNT(*) AS c FROM events").fetchone()["c"]
    open_alerts = conn.execute(
        "SELECT COUNT(*) AS c FROM events WHERE status != 'Resolved'"
    ).fetchone()["c"]

    sev_rows = conn.execute(
        "SELECT severity, COUNT(*) AS c FROM events GROUP BY severity"
    ).fetchall()
    severity_counts = {"High": 0, "Medium": 0, "Low": 0}
    for r in sev_rows:
        severity_counts[r["severity"]] = r["c"]

    mod_rows = conn.execute(
        "SELECT module, COUNT(*) AS c FROM events GROUP BY module ORDER BY c DESC"
    ).fetchall()
    module_counts = {r["module"]: r["c"] for r in mod_rows}

    return {
        "events": events,
        "total_events": total_events,
        "open_alerts": open_alerts,
        "severity_counts": severity_counts,
        "module_counts": module_counts,
        "playbooks": PLAYBOOKS,
    }


def update_alert_status(conn, event_id: int, new_status: str, actor: str = "admin"):
    if new_status in {"New", "Investigating", "Resolved"}:
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        conn.execute(
            "UPDATE events SET status = ?, updated_by = ? WHERE id = ?",
            (new_status, f"{actor} @ {ts}", event_id),
        )
        conn.commit()


def simulate_demo_incidents(conn):
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    samples = [
        ("Login Monitor", "High", "T1110", "Simulated Brute-Force Attack", "7 failed login attempts for 'analyst_demo' from 127.0.0.1."),
        ("Phishing Detector", "High", "T1566", "Simulated Credential Phishing URL", "http://198.51.100.42/secure-bank-kyc/verify flagged (85/100)."),
        ("File Integrity Monitor", "High", "T1565", "Simulated Policy File Tampering", "SHA-256 digest mismatch detected on sample_policy.txt."),
        ("Network Scanner", "Medium", "T1046", "Simulated Lab Port Audit", "Open ports detected on localhost: 22/tcp, 5000/tcp."),
        ("Traffic Analyzer", "Low", "T1040", "Simulated PCAP Summary", "Analyzed 240 packets (TCP: 180, UDP: 45, DNS: 15)."),
    ]
    for mod, sev, mitre, title, desc in samples:
        conn.execute(
            """
            INSERT INTO events (timestamp, module, severity, mitre_id, title, description, status, updated_by)
            VALUES (?, ?, ?, ?, ?, ?, 'New', 'System Simulation')
            """,
            (ts, mod, sev, mitre, title, desc),
        )
    conn.commit()


def export_events_csv(conn) -> str:
    rows = conn.execute(
        "SELECT id, timestamp, module, severity, mitre_id, title, description, status, updated_by FROM events ORDER BY id DESC"
    ).fetchall()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["ID", "Timestamp", "Module", "Severity", "MITRE_ID", "Title", "Description", "Status", "Updated_By"])
    for r in rows:
        writer.writerow([
            r["id"], r["timestamp"], r["module"], r["severity"],
            r["mitre_id"], r["title"], r["description"], r["status"], r["updated_by"]
        ])
    return buf.getvalue()
