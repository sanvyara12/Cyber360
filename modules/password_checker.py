import math
import re

COMMON_WEAK = {
    "password", "123456", "12345678", "admin", "qwerty", "letmein",
    "welcome", "password123", "india123", "abc12345", "admin123", "111111"
}


def estimate_crack_time(entropy_bits: float) -> str:
    if entropy_bits < 28:
        return "Instant (< 1 second)"
    if entropy_bits < 36:
        return "A few minutes"
    if entropy_bits < 50:
        return "Several hours to days"
    if entropy_bits < 65:
        return "Several years"
    return "Centuries (Offline resistant)"


def evaluate_password(password: str) -> dict:
    tips = []
    score = 0
    pool = 0

    if len(password) >= 14:
        score += 35
    elif len(password) >= 12:
        score += 30
    elif len(password) >= 8:
        score += 15
        tips.append("Use 12–14+ characters for stronger brute-force resistance.")
    else:
        tips.append("Password is too short; aim for at least 12 characters.")

    if re.search(r"[A-Z]", password):
        score += 15
        pool += 26
    else:
        tips.append("Add uppercase letters (A-Z).")

    if re.search(r"[a-z]", password):
        score += 15
        pool += 26
    else:
        tips.append("Add lowercase letters (a-z).")

    if re.search(r"\d", password):
        score += 15
        pool += 10
    else:
        tips.append("Include digits (0-9).")

    if re.search(r"[^A-Za-z0-9]", password):
        score += 20
        pool += 32
    else:
        tips.append("Include special symbols (e.g., !, @, #, $, %).")

    if password.lower() in COMMON_WEAK:
        score = min(score, 10)
        tips.append("Avoid commonly leaked or predictable dictionary passwords.")

    if re.search(r"(.)\1{2,}", password):
        score = max(0, score - 10)
        tips.append("Avoid repeating the same character three or more times.")

    entropy_bits = round(len(password) * math.log2(pool), 1) if pool > 0 else 0.0
    score = min(score, 100)
    if score >= 75:
        rating = "Strong"
    elif score >= 45:
        rating = "Medium"
    else:
        rating = "Weak"

    return {
        "score": score,
        "rating": rating,
        "tips": tips,
        "length": len(password),
        "entropy": entropy_bits,
        "crack_time": estimate_crack_time(entropy_bits),
    }
