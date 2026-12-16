import os
from datetime import datetime, timezone
from functools import wraps
import sqlite3
from flask import (
    Flask, render_template, request, redirect, url_for,
    flash, session, Response
)
from werkzeug.security import check_password_hash, generate_password_hash

from config import DATABASE_PATH, FIM_WATCH_DIR, REPORTS_DIR, SECRET_KEY
from modules.password_checker import evaluate_password
from modules.file_monitor import run_fim_check, get_baselines
from modules.login_monitor import record_login_attempt, get_login_history
from modules.traffic_analyzer import analyze_pcap_summary, analyze_log_text, audit_web_headers_and_ssl
from modules.phishing_detector import inspect_url, check_file_ioc
from modules.network_scanner import run_safe_port_scan, basic_dns_lookup
from modules.soc_dashboard import (
    get_dashboard_data, update_alert_status, export_events_csv, simulate_demo_incidents
)

app = Flask(__name__)
app.secret_key = SECRET_KEY

USERS = {
    "admin": {"hash": generate_password_hash("Admin@360"), "role": "admin"},
    "viewer": {"hash": generate_password_hash("Viewer@360"), "role": "viewer"},
}


def get_db():
    DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    FIM_WATCH_DIR.mkdir(parents=True, exist_ok=True)
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    with get_db() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                module TEXT NOT NULL,
                severity TEXT NOT NULL,
                mitre_id TEXT NOT NULL DEFAULT 'T1000',
                title TEXT NOT NULL,
                description TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'New',
                updated_by TEXT NOT NULL DEFAULT '-'
            );

            CREATE TABLE IF NOT EXISTS fim_baselines (
                file_path TEXT PRIMARY KEY,
                sha256_hash TEXT NOT NULL,
                file_size INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS login_attempts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                username TEXT NOT NULL,
                source_ip TEXT NOT NULL,
                success INTEGER NOT NULL
            );
            """
        )


def log_event(module: str, severity: str, title: str, description: str, mitre_id: str = "T1000"):
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    with get_db() as conn:
        conn.execute(
            """
            INSERT INTO events (timestamp, module, severity, mitre_id, title, description, status, updated_by)
            VALUES (?, ?, ?, ?, ?, ?, 'New', '-')
            """,
            (ts, module, severity, mitre_id, title, description),
        )


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("soc_user"):
            flash("Please sign in to CyberShield 360 SOC.", "warning")
            return redirect(url_for("admin_login", next=request.path))
        return fn(*args, **kwargs)
    return wrapper


def admin_only(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if session.get("soc_role") != "admin":
            flash("Read-Only Viewer role cannot execute scans or modify alert statuses.", "danger")
            return redirect(request.referrer or url_for("dashboard"))
        return fn(*args, **kwargs)
    return wrapper


@app.route("/admin-login", methods=["GET", "POST"])
def admin_login():
    if request.method == "POST":
        user = request.form.get("username", "").strip()
        pwd = request.form.get("password", "")
        record = USERS.get(user)
        if record and check_password_hash(record["hash"], pwd):
            session["soc_user"] = user
            session["soc_role"] = record["role"]
            flash(f"Signed in as {user} ({record['role'].upper()}).", "success")
            return redirect(request.args.get("next") or url_for("dashboard"))
        flash("Invalid SOC credentials.", "danger")
    return render_template("admin_login.html")


@app.route("/logout")
def logout():
    session.clear()
    flash("Signed out of CyberShield 360.", "info")
    return redirect(url_for("admin_login"))


@app.route("/")
@login_required
def dashboard():
    data = get_dashboard_data(get_db())
    return render_template("dashboard.html", **data)


@app.route("/simulate", methods=["POST"])
@login_required
@admin_only
def simulate_incidents():
    simulate_demo_incidents(get_db())
    flash("Simulated 5 multi-module security alerts for live SOC demonstration!", "success")
    return redirect(url_for("dashboard"))


@app.route("/password", methods=["GET", "POST"])
@login_required
def password_page():
    result = None
    if request.method == "POST":
        pwd = request.form.get("password", "")
        result = evaluate_password(pwd)
        if result["rating"] == "Weak":
            log_event(
                "Password Checker",
                "Low",
                "Weak Password Policy Check",
                f"Score {result['score']}/100 | Entropy: {result['entropy']} bits",
                mitre_id="T1110.001",
            )
    return render_template("password.html", result=result)


@app.route("/files", methods=["GET", "POST"])
@login_required
def files_page():
    changes = []
    if request.method == "POST":
        if session.get("soc_role") != "admin":
            flash("Viewer role cannot modify FIM baselines.", "danger")
            return redirect(url_for("files_page"))
        changes = run_fim_check(get_db(), FIM_WATCH_DIR)
        for item in changes:
            log_event(
                "File Integrity Monitor",
                item["severity"],
                item["title"],
                item["detail"],
                mitre_id=item.get("mitre", "T1565"),
            )
        if not changes:
            flash("Integrity check passed: all tracked SHA-256 digests match baseline.", "success")
    baselines = get_baselines(get_db())
    return render_template("files.html", changes=changes, baselines=baselines, watch_dir=str(FIM_WATCH_DIR))


@app.route("/login", methods=["GET", "POST"])
@login_required
def login_page():
    outcome = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        source_ip = request.remote_addr or "127.0.0.1"
        outcome = record_login_attempt(get_db(), username, password, source_ip)
        if outcome["alert"]:
            log_event(
                "Login Monitor",
                "High",
                "Brute-Force Threshold Triggered",
                outcome["alert_detail"],
                mitre_id="T1110",
            )
    history = get_login_history(get_db())
    return render_template("login.html", outcome=outcome, history=history)


@app.route("/network", methods=["GET", "POST"])
@login_required
def network_page():
    summary = None
    log_report = None
    web_audit = None

    if request.method == "POST":
        action = request.form.get("action", "pcap")
        if action == "pcap":
            pcap_file = request.files.get("pcap_file")
            if pcap_file and pcap_file.filename:
                temp_path = REPORTS_DIR / "uploaded_sample.pcap"
                pcap_file.save(temp_path)
                summary = analyze_pcap_summary(temp_path)
                if "error" not in summary:
                    log_event(
                        "Traffic Analyzer",
                        "Low",
                        "PCAP Capture Analyzed",
                        f"Packets: {summary['total_packets']} | Protocols: {summary['protocols']}",
                        mitre_id="T1040",
                    )
        elif action == "log":
            raw_log = request.form.get("log_text", "")
            log_report = analyze_log_text(raw_log)
            if log_report["attack_signatures"] or log_report["top_failed_ips"]:
                log_event(
                    "Web/Log Audit",
                    "High" if log_report["attack_signatures"] else "Medium",
                    "Anomalous Server Log Patterns Detected",
                    f"Attack hits: {len(log_report['attack_signatures'])}, 404s: {log_report['not_found_count']}",
                    mitre_id="T1190",
                )
        elif action == "ssl":
            site = request.form.get("target_site", "").strip()
            if site:
                web_audit = audit_web_headers_and_ssl(site)
                if web_audit.get("missing_headers"):
                    log_event(
                        "Web/Log Audit",
                        "Medium",
                        f"Missing HTTP Security Headers on {web_audit['host']}",
                        f"Missing: {', '.join(web_audit['missing_headers'])}",
                        mitre_id="T1557",
                    )

    return render_template("network.html", summary=summary, log_report=log_report, web_audit=web_audit)


@app.route("/phishing", methods=["GET", "POST"])
@login_required
def phishing_page():
    analysis = None
    ioc_result = None
    if request.method == "POST":
        mode = request.form.get("mode", "url")
        if mode == "url":
            url = request.form.get("url", "").strip()
            if url:
                analysis = inspect_url(url)
                if analysis["risk_level"] in ("Medium", "High"):
                    log_event(
                        "Phishing Detector",
                        analysis["risk_level"],
                        f"Suspicious URL Flagged ({analysis['score']}/100)",
                        f"URL: {url} | Indicators: {', '.join(analysis['indicators'])}",
                        mitre_id="T1566.002",
                    )
        elif mode == "ioc":
            sample_file = request.files.get("ioc_file")
            if sample_file and sample_file.filename:
                ioc_result = check_file_ioc(sample_file.read(), sample_file.filename)
                if ioc_result["malicious"]:
                    log_event(
                        "Phishing Detector",
                        "High",
                        f"Known Malicious Hash Matched: {ioc_result['filename']}",
                        f"Signature: {ioc_result['signature']} | SHA256: {ioc_result['sha256'][:16]}...",
                        mitre_id="T1204.002",
                    )
    return render_template("phishing.html", analysis=analysis, ioc_result=ioc_result)


@app.route("/scanner", methods=["GET", "POST"])
@login_required
def scanner_page():
    scan_output = None
    dns_output = None
    if request.method == "POST":
        mode = request.form.get("mode", "nmap")
        if mode == "nmap":
            if session.get("soc_role") != "admin":
                flash("Only Admin role can execute active Nmap scans.", "danger")
                return redirect(url_for("scanner_page"))
            target = request.form.get("target", "127.0.0.1").strip()
            ports = request.form.get("ports", "22,80,443,5000").strip()
            confirmed = request.form.get("confirm_scope") == "yes"
            scan_output = run_safe_port_scan(target, ports, confirmed)
            if scan_output.get("allowed") and not scan_output.get("error"):
                log_event(
                    "Network Scanner",
                    "Medium",
                    f"Authorized Lab Scan: {target}",
                    f"Ports: {ports} | Open: {scan_output.get('open_ports') or 'None'}",
                    mitre_id="T1046",
                )
        elif mode == "dns":
            domain = request.form.get("domain", "").strip()
            if domain:
                dns_output = basic_dns_lookup(domain)
    return render_template("scanner.html", scan_output=scan_output, dns_output=dns_output)


@app.route("/alerts", methods=["GET", "POST"])
@login_required
def alerts_page():
    if request.method == "POST":
        if session.get("soc_role") != "admin":
            flash("Viewer role cannot modify alert lifecycle statuses.", "danger")
            return redirect(url_for("alerts_page"))
        event_id = int(request.form["event_id"])
        new_status = request.form["status"]
        update_alert_status(get_db(), event_id, new_status, actor=session.get("soc_user", "admin"))
        flash(f"Alert #{event_id} updated to {new_status}.", "info")

    severity = request.args.get("severity", "")
    module = request.args.get("module", "")
    status = request.args.get("status", "")
    search = request.args.get("search", "")
    data = get_dashboard_data(get_db(), severity=severity, module=module, status=status, search=search)
    return render_template(
        "alerts.html",
        **data,
        filters={"severity": severity, "module": module, "status": status, "search": search},
    )


@app.route("/reports/export.csv")
@login_required
def export_csv():
    csv_data = export_events_csv(get_db())
    return Response(
        csv_data,
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=cybershield360_soc_report.csv"},
    )


@app.route("/reports/executive")
@login_required
def executive_report():
    data = get_dashboard_data(get_db())
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    return render_template("executive_report.html", **data, generated_at=generated_at)


if __name__ == "__main__":
    init_db()
    app.run(debug=True)

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)
