from collections import Counter
from pathlib import Path
import re
import socket
import ssl
from urllib.parse import urlparse
import urllib.request


def analyze_pcap_summary(pcap_path: Path) -> dict:
    try:
        from scapy.all import IP, IPv6, TCP, UDP, ICMP, DNS, rdpcap
    except ImportError:
        return {"error": "Scapy is not installed. Run `pip install scapy` to parse PCAP files."}

    try:
        packets = rdpcap(str(pcap_path))
    except Exception as exc:
        return {"error": f"Unable to parse PCAP file: {exc}"}

    proto_counts = Counter()
    src_counts = Counter()
    dst_counts = Counter()
    dst_ports = Counter()

    for pkt in packets:
        if IP in pkt:
            src_counts[pkt[IP].src] += 1
            dst_counts[pkt[IP].dst] += 1
        elif IPv6 in pkt:
            src_counts[pkt[IPv6].src] += 1
            dst_counts[pkt[IPv6].dst] += 1

        if DNS in pkt:
            proto_counts["DNS"] += 1
        if TCP in pkt:
            proto_counts["TCP"] += 1
            dst_ports[f"TCP/{pkt[TCP].dport}"] += 1
        elif UDP in pkt:
            proto_counts["UDP"] += 1
            dst_ports[f"UDP/{pkt[UDP].dport}"] += 1
        elif ICMP in pkt:
            proto_counts["ICMP"] += 1
        else:
            proto_counts["Other"] += 1

    return {
        "total_packets": len(packets),
        "protocols": dict(proto_counts),
        "top_sources": src_counts.most_common(5),
        "top_destinations": dst_counts.most_common(5),
        "top_ports": dst_ports.most_common(6),
    }


def analyze_log_text(log_content: str) -> dict:
    lines = [ln.strip() for ln in log_content.splitlines() if ln.strip()]
    ip_pattern = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
    failed_ips = Counter()
    status_404 = 0
    suspicious_hits = []

    for ln in lines:
        lower = ln.lower()
        ips = ip_pattern.findall(ln)
        if any(k in lower for k in ("failed password", "authentication failure", "401", "403", "invalid user")):
            for ip in ips:
                failed_ips[ip] += 1
        if " 404 " in ln:
            status_404 += 1
        if any(sig in lower for sig in ("union select", "../", "<script>", "sqlmap", "nikto")):
            suspicious_hits.append(ln[:120])

    return {
        "total_lines": len(lines),
        "top_failed_ips": failed_ips.most_common(5),
        "not_found_count": status_404,
        "attack_signatures": suspicious_hits[:8],
    }


def audit_web_headers_and_ssl(target_url: str) -> dict:
    normalized = target_url if "://" in target_url else f"https://{target_url}"
    parsed = urlparse(normalized)
    host = parsed.hostname
    if not host:
        return {"error": "Invalid hostname provided."}

    result = {"host": host, "tls_version": "N/A", "cert_expires": "N/A", "missing_headers": [], "present_headers": []}
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                result["tls_version"] = ssock.version()
                cert = ssock.getpeercert()
                result["cert_expires"] = cert.get("notAfter", "Unknown")
    except Exception as exc:
        result["tls_version"] = f"TLS check skipped ({exc})"

    required_headers = [
        "Strict-Transport-Security",
        "Content-Security-Policy",
        "X-Frame-Options",
        "X-Content-Type-Options",
        "Referrer-Policy",
    ]
    try:
        req = urllib.request.Request(normalized, method="HEAD", headers={"User-Agent": "CyberShield360-Audit/1.0"})
        with urllib.request.urlopen(req, timeout=5) as resp:
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            for h in required_headers:
                if h.lower() in hdrs:
                    result["present_headers"].append(h)
                else:
                    result["missing_headers"].append(h)
    except Exception as exc:
        result["error"] = f"HTTP header fetch failed: {exc}"

    return result
