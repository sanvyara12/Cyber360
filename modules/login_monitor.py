from datetime import datetime, timedelta, timezone
from werkzeug.security import check_password_hash, generate_password_hash
from config import FAILED_LOGIN_THRESHOLD, FAILED_LOGIN_WINDOW_SEC, LOCKOUT_DURATION_SEC

DEMO_USERS = {
    "analyst_demo": generate_password_hash("LabPass#2026"),
    "soc_intern": generate_password_hash("Intern@2026"),
}


def record_login_attempt(conn, username: str, password: str, source_ip: str) -> dict:
    now_dt = datetime.now(timezone.utc)
    ts = now_dt.strftime("%Y-%m-%d %H:%M:%S UTC")
    target_user = username or "<empty>"

    cutoff = (now_dt - timedelta(seconds=FAILED_LOGIN_WINDOW_SEC)).strftime("%Y-%m-%d %H:%M:%S UTC")
    recent_failures = conn.execute(
        """
        SELECT COUNT(*) AS cnt FROM login_attempts
        WHERE username = ? AND success = 0 AND timestamp >= ?
        """,
        (target_user, cutoff),
    ).fetchone()["cnt"]

    if recent_failures >= FAILED_LOGIN_THRESHOLD:
        last_fail = conn.execute(
            "SELECT timestamp FROM login_attempts WHERE username = ? AND success = 0 ORDER BY id DESC LIMIT 1",
            (target_user,),
        ).fetchone()
        if last_fail:
            last_dt = datetime.strptime(last_fail["timestamp"], "%Y-%m-%d %H:%M:%S UTC").replace(tzinfo=timezone.utc)
            elapsed = (now_dt - last_dt).total_seconds()
            if elapsed < LOCKOUT_DURATION_SEC:
                remaining = int(LOCKOUT_DURATION_SEC - elapsed)
                return {
                    "success": False,
                    "locked": True,
                    "message": f"Account temporarily locked due to brute-force protection. Retry in {remaining}s.",
                    "recent_failures": recent_failures,
                    "alert": False,
                    "alert_detail": "",
                }

    stored_hash = DEMO_USERS.get(username)
    success = 1 if (stored_hash and check_password_hash(stored_hash, password)) else 0

    conn.execute(
        "INSERT INTO login_attempts (timestamp, username, source_ip, success) VALUES (?, ?, ?, ?)",
        (ts, target_user, source_ip, success),
    )
    conn.commit()

    if not success:
        recent_failures += 1

    alert = (not success) and (recent_failures >= FAILED_LOGIN_THRESHOLD)
    return {
        "success": bool(success),
        "locked": False,
        "message": "Demo login succeeded." if success else "Invalid demo credentials.",
        "recent_failures": recent_failures,
        "alert": alert,
        "alert_detail": (
            f"{recent_failures} failed attempts for '{target_user}' from {source_ip} "
            f"within {FAILED_LOGIN_WINDOW_SEC}s (Cooldown active)."
        ),
    }


def get_login_history(conn, limit: int = 30):
    return conn.execute(
        "SELECT * FROM login_attempts ORDER BY id DESC LIMIT ?", (limit,)
    ).fetchall()
