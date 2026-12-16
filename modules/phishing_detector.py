import hashlib
import re
from urllib.parse import urlparse

SUSPICIOUS_WORDS = {
    "login", "verify", "update", "secure", "account", "bank",
    "free", "bonus", "kyc", "otp", "signin", "confirm", "wallet", "urgent"
}
SUSPICIOUS_TLDS = {".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".zip"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd"}

# Sample EICAR / known test IOC SHA-256 digests
KNOWN_MALICIOUS_HASHES = {
    "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f": "EICAR-Test-Signature",
    "44d88612fea8a8f36de82e1278abb02f": "EICAR-MD5-Test",
}


def inspect_url(url: str) -> dict:
    indicators = []
    score = 0

    normalized = url if "://" in url else f"http://{url}"
    parsed = urlparse(normalized)
    host = (parsed.hostname or "").lower()
    path_and_query = f"{parsed.path}?{parsed.query}".lower()

    if len(url) > 75:
        score += 20
        indicators.append("Unusually long URL (> 75 characters)")

    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
        score += 30
        indicators.append("Uses raw IPv4 host instead of registered domain")

    if host in SHORTENERS:
        score += 20
        indicators.append("Uses URL shortener service (hides final destination)")

    if "xn--" in host:
        score += 25
        indicators.append("Punycode / IDN homograph domain detected (xn--)")

    if host.count(".") >= 3:
        score += 15
        indicators.append("Deep subdomain nesting (3+ dots in hostname)")

    if "@" in url:
        score += 25
        indicators.append("Contains '@' symbol (possible credential/host obfuscation)")

    if "-" in host:
        score += 10
        indicators.append("Hyphenated domain name (common in lookalike domains)")

    if any(host.endswith(tld) for tld in SUSPICIOUS_TLDS):
        score += 15
        indicators.append("Uses high-abuse free/disposable TLD")

    if parsed.scheme != "https":
        score += 10
        indicators.append("Connection scheme is not HTTPS")

    matched_words = sorted([w for w in SUSPICIOUS_WORDS if w in path_and_query or w in host])
    if matched_words:
        score += min(30, 10 * len(matched_words))
        indicators.append(f"Phishing-associated keywords: {', '.join(matched_words)}")

    score = min(score, 100)
    risk_level = "High" if score >= 55 else ("Medium" if score >= 25 else "Low")

    return {
        "url": url,
        "host": host or "(invalid host)",
        "score": score,
        "risk_level": risk_level,
        "indicators": indicators or ["No common heuristic phishing indicators detected."],
    }


def check_file_ioc(data_bytes: bytes, filename: str) -> dict:
    sha256 = hashlib.sha256(data_bytes).hexdigest()
    md5 = hashlib.md5(data_bytes).hexdigest()
    match = KNOWN_MALICIOUS_HASHES.get(sha256) or KNOWN_MALICIOUS_HASHES.get(md5)
    return {
        "filename": filename,
        "sha256": sha256,
        "md5": md5,
        "malicious": bool(match),
        "signature": match or "Clean (No match in local IOC database)",
    }
