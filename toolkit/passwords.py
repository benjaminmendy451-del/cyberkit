"""Password strength + privacy-preserving breach check (k-anonymity)."""
import hashlib
import math
import re
import urllib.request

COMMON = {
    "password", "123456", "12345678", "qwerty", "abc123", "letmein", "admin",
    "welcome", "iloveyou", "monkey", "dragon", "football", "111111", "password1",
    "qwerty123", "1q2w3e4r", "zetech", "kenya", "nairobi",
}


def pool_size(pw: str) -> int:
    pool = 0
    if re.search(r"[a-z]", pw): pool += 26
    if re.search(r"[A-Z]", pw): pool += 26
    if re.search(r"\d", pw): pool += 10
    if re.search(r"[^A-Za-z0-9]", pw): pool += 33
    return pool


def strength(pw: str) -> dict:
    """Estimate strength from entropy, minus penalties for lazy patterns."""
    tips = []
    if not pw:
        return {"score": 0, "label": "Empty", "entropy_bits": 0.0, "tips": ["Enter a password."]}
    bits = len(pw) * math.log2(pool_size(pw) or 1)
    if pw.lower() in COMMON:
        bits = min(bits, 10)
        tips.append("This is one of the most common passwords.")
    if re.search(r"(.)\1{2,}", pw):
        bits *= 0.8; tips.append("Avoid repeating the same character.")
    if re.search(r"(?:0123|1234|2345|3456|4567|5678|6789|abcd|qwer)", pw.lower()):
        bits *= 0.8; tips.append("Avoid keyboard or number sequences.")
    if len(pw) < 12: tips.append("Use at least 12 characters (a passphrase works well).")
    if not re.search(r"[A-Z]", pw) or not re.search(r"[a-z]", pw): tips.append("Mix upper and lower case.")
    if not re.search(r"\d", pw): tips.append("Add a number.")
    if not re.search(r"[^A-Za-z0-9]", pw): tips.append("Add a symbol.")
    bits = round(bits, 1)
    score = 0 if bits < 28 else 1 if bits < 36 else 2 if bits < 60 else 3 if bits < 80 else 4
    labels = ["Very weak", "Weak", "Fair", "Strong", "Very strong"]
    return {"score": score, "label": labels[score], "entropy_bits": bits, "tips": tips}


def sha1_prefix_suffix(pw: str):
    h = hashlib.sha1(pw.encode()).hexdigest().upper()
    return h[:5], h[5:]


def fetch_range(prefix: str) -> str:
    """Ask Have I Been Pwned for hashes sharing a 5-char prefix. Only the
    prefix leaves this machine, never the password or its full hash."""
    req = urllib.request.Request(
        f"https://api.pwnedpasswords.com/range/{prefix}",
        headers={"User-Agent": "CyberKit-student-project", "Add-Padding": "true"},
    )
    with urllib.request.urlopen(req, timeout=8) as r:
        return r.read().decode()


def breach_count(pw: str, fetch=fetch_range):
    """Return times seen in breaches, or None if the lookup failed."""
    prefix, suffix = sha1_prefix_suffix(pw)
    try:
        body = fetch(prefix)
    except Exception:
        return None
    for line in body.splitlines():
        h, _, n = line.partition(":")
        if h.strip() == suffix:
            return int(n)
    return 0
