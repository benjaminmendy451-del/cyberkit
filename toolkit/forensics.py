"""Pure-Python forensic helpers (no Django needed, so they are easy to test)."""
import hashlib
import math
import os
from collections import Counter

# (signature bytes, type name, expected extensions)
SIGNATURES = [
    (b"\x89PNG\r\n\x1a\n", "PNG image", {".png"}),
    (b"\xff\xd8\xff", "JPEG image", {".jpg", ".jpeg"}),
    (b"GIF87a", "GIF image", {".gif"}),
    (b"GIF89a", "GIF image", {".gif"}),
    (b"%PDF-", "PDF document", {".pdf"}),
    (b"PK\x03\x04", "ZIP / Office document", {".zip", ".docx", ".xlsx", ".pptx", ".jar", ".apk"}),
    (b"MZ", "Windows executable", {".exe", ".dll", ".sys"}),
    (b"\x7fELF", "Linux executable", {"", ".so", ".elf", ".bin"}),
    (b"Rar!\x1a\x07", "RAR archive", {".rar"}),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip archive", {".7z"}),
    (b"SQLite format 3\x00", "SQLite database", {".db", ".sqlite", ".sqlite3"}),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "Legacy Office document", {".doc", ".xls", ".ppt", ".msi"}),
]


def detect_type(header: bytes):
    """Return (type_name, expected_extensions) from the file's first bytes."""
    for sig, name, exts in SIGNATURES:
        if header.startswith(sig):
            return name, exts
    return "Unknown / plain data", None


def extension_mismatch(filename: str, expected) -> bool:
    """True when a known file type is wearing the wrong extension."""
    if expected is None:
        return False
    return os.path.splitext(filename)[1].lower() not in expected


def shannon_entropy(counts: Counter, total: int) -> float:
    """0 = all identical bytes, 8 = perfectly random (encrypted/compressed)."""
    if total == 0:
        return 0.0
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def analyse_stream(chunks, filename: str) -> dict:
    """Read an iterable of byte chunks ONCE and return all forensic facts."""
    md5, sha1, sha256 = hashlib.md5(), hashlib.sha1(), hashlib.sha256()
    counts, size, header = Counter(), 0, b""
    for chunk in chunks:
        if not header:
            header = chunk[:16]
        md5.update(chunk)
        sha1.update(chunk)
        sha256.update(chunk)
        counts.update(chunk)
        size += len(chunk)
    type_name, expected = detect_type(header)
    entropy = round(shannon_entropy(counts, size), 3)
    return {
        "size": size,
        "md5": md5.hexdigest(),
        "sha1": sha1.hexdigest(),
        "sha256": sha256.hexdigest(),
        "file_type": type_name,
        "extension_mismatch": extension_mismatch(filename, expected),
        "entropy": entropy,
        "high_entropy": entropy > 7.5 and size > 1024,
    }


def chain_hash(prev_hash: str, payload: str) -> str:
    """Tamper-evident link: each log entry's hash covers the previous one."""
    return hashlib.sha256((prev_hash + "|" + payload).encode()).hexdigest()
