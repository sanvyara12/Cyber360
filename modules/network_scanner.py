import re
import shutil
import socket
import subprocess
from config import ALLOWED_SCAN_TARGETS

PORT_PATTERN = re.compile(r"^[0-9,\-]+$")

PORT_NOTES = {
    "21": "FTP — Cleartext protocol; prefer SFTP.",
    "22": "SSH — Ensure key-based auth and disable root login.",
    "23": "Telnet — Insecure cleartext remote shell; disable immediately.",
    "80": "HTTP — Unencrypted web traffic; redirect to HTTPS.",
    "443": "HTTPS — Verify TLS 1.2/1.3 and HSTS.",
    "3306": "MySQL — Should not be exposed publicly.",
    "5000": "Flask Dev Server — Bind to localhost only in lab.",
}


def run_safe_port_scan(target: str, ports: str, confirmed: bool) -> dict:
    if not confirmed:
        return {"allowed": False, "error": "Explicit authorized lab confirmation checkbox is required."}

    if target not in ALLOWED_SCAN_TARGETS:
        return {
            "allowed": False,
            "error": f"Target '{target}' blocked. Only lab allowlist targets ({', '.join(sorted(ALLOWED_SCAN_TARGETS))}) are permitted.",
        }

    if not PORT_PATTERN.match(ports) or len(ports) > 40:
        return {"allowed": False, "error": "Invalid port specification. Use digits, commas, or hyphens (e.g., 22,80,443,5000)."}

    if not shutil.which("nmap"):
        return {
            "allowed": True,
            "error": "Nmap binary not detected in system PATH. Install Nmap to execute live lab scans.",
            "open_ports": [],
            "advisories": [],
        }

    cmd = ["nmap", "-sV", "-T3", "-p", ports, target]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    open_ports = [line.strip() for line in proc.stdout.splitlines() if "/tcp" in line and "open" in line]
    advisories = []
    for line in open_ports:
        p_num = line.split("/")[0]
        if p_num in PORT_NOTES:
            advisories.append(f"Port {p_num}: {PORT_NOTES[p_num]}")

    return {
        "allowed": True,
        "command": " ".join(cmd),
        "stdout": proc.stdout,
        "stderr": proc.stderr,
        "open_ports": open_ports,
        "advisories": advisories,
    }


def basic_dns_lookup(domain: str) -> dict:
    clean = domain.strip().lower().replace("https://", "").replace("http://", "").split("/")[0]
    try:
        ip = socket.gethostbyname(clean)
        aliases = socket.gethostbyname_ex(clean)
        return {"domain": clean, "resolved_ip": ip, "aliases": aliases[1], "addresses": aliases[2]}
    except Exception as exc:
        return {"domain": clean, "error": str(exc)}
