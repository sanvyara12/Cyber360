from datetime import datetime, timezone
import hashlib
from pathlib import Path


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


def get_baselines(conn):
    return conn.execute(
        "SELECT file_path, sha256_hash, file_size, updated_at FROM fim_baselines ORDER BY file_path ASC"
    ).fetchall()


def run_fim_check(conn, watch_dir: Path) -> list[dict]:
    watch_dir.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    current_files = {}
    for p in watch_dir.rglob("*"):
        if p.is_file():
            rel = str(p.relative_to(watch_dir))
            current_files[rel] = {"hash": sha256_file(p), "size": p.stat().st_size}

    rows = conn.execute("SELECT file_path, sha256_hash, file_size FROM fim_baselines").fetchall()
    baseline = {r["file_path"]: {"hash": r["sha256_hash"], "size": r["file_size"]} for r in rows}

    findings = []

    for rel_path, meta in current_files.items():
        curr_hash = meta["hash"]
        curr_size = meta["size"]
        if rel_path not in baseline:
            conn.execute(
                "INSERT OR REPLACE INTO fim_baselines (file_path, sha256_hash, file_size, updated_at) VALUES (?, ?, ?, ?)",
                (rel_path, curr_hash, curr_size, now),
            )
            findings.append({
                "severity": "Low",
                "title": f"New Monitored File: {rel_path}",
                "detail": f"Baseline SHA-256 recorded ({curr_hash[:16]}..., {curr_size} bytes).",
                "mitre": "T1565.001",
            })
        elif baseline[rel_path]["hash"] != curr_hash:
            old_size = baseline[rel_path]["size"]
            conn.execute(
                "UPDATE fim_baselines SET sha256_hash = ?, file_size = ?, updated_at = ? WHERE file_path = ?",
                (curr_hash, curr_size, now, rel_path),
            )
            findings.append({
                "severity": "High",
                "title": f"File Integrity Modified: {rel_path}",
                "detail": f"Hash changed ({baseline[rel_path]['hash'][:12]}... -> {curr_hash[:12]}...), size {old_size}B -> {curr_size}B.",
                "mitre": "T1565.001",
            })

    for old_path in baseline:
        if old_path not in current_files:
            conn.execute("DELETE FROM fim_baselines WHERE file_path = ?", (old_path,))
            findings.append({
                "severity": "Medium",
                "title": f"Monitored File Deleted: {old_path}",
                "detail": "File removed from watched directory.",
                "mitre": "T1485",
            })

    conn.commit()
    return findings
