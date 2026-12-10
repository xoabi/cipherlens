"""Dependency-free file triage. Signature matches are hints, not proof of stego."""

from collections import Counter
from datetime import datetime, timezone
import hashlib
import math
import os
from pathlib import Path
import re
import struct
import zlib

from . import __version__

CHUNK_SIZE = 1024 * 1024
SIGNATURES = (
    ("PNG", b"\x89PNG\r\n\x1a\n"),
    ("JPEG", b"\xff\xd8\xff"),
    ("GIF87a", b"GIF87a"),
    ("GIF89a", b"GIF89a"),
    ("BMP", b"BM"),
    ("TIFF (little endian)", b"II*\x00"),
    ("TIFF (big endian)", b"MM\x00*"),
    ("PDF", b"%PDF-"),
    ("ZIP", b"PK\x03\x04"),
    ("GZIP", b"\x1f\x8b\x08"),
    ("7-Zip", b"7z\xbc\xaf\x27\x1c"),
    ("RAR", b"Rar!\x1a\x07"),
    ("ELF", b"\x7fELF"),
)


def entropy(counts, size):
    """Shannon entropy in bits per byte (0 through 8)."""
    if not size:
        return 0.0
    return -sum((n / size) * math.log2(n / size) for n in counts.values())


def signature_hints(data, limit=100):
    matches = []
    for name, signature in SIGNATURES:
        start = 0
        for _ in range(limit + 1):
            offset = data.find(signature, start)
            if offset < 0:
                break
            matches.append({"type": name, "offset": offset, "embedded": offset > 0})
            start = offset + 1
    matches.sort(key=lambda item: (item["offset"], item["type"]))
    return matches[:limit], len(matches) > limit


def printable_strings(data, minimum=6, limit=100):
    """Keep offsets and bounded previews, including whether previews were cut."""
    pattern = re.compile(rb"[\x20-\x7e]{%d,}" % minimum)
    results = []
    for match in pattern.finditer(data):
        if len(results) == limit:
            return results, True
        results.append({
            "offset": match.start(),
            "length": len(match.group()),
            "text": match.group()[:300].decode("ascii"),
            "preview_truncated": len(match.group()) > 300,
        })
    return results, False


def png_trailer(data):
    """Walk PNG chunk lengths; never confuse IEND inside a chunk with EOF.

    Only the IEND CRC is checked. This is not a complete PNG validator.
    """
    if not data.startswith(SIGNATURES[0][1]):
        return {"status": "not_png"}
    position = 8
    while position + 12 <= len(data):
        length = struct.unpack_from(">I", data, position)[0]
        kind = data[position + 4:position + 8]
        end = position + 12 + length
        if end > len(data):
            return {"status": "incomplete_or_malformed"}
        if kind == b"IEND":
            crc = struct.unpack_from(">I", data, position + 8 + length)[0]
            if length != 0 or crc != zlib.crc32(b"IEND"):
                return {"status": "invalid_iend"}
            return {"status": "iend_found", "offset": end, "size_bytes": len(data) - end}
        position = end
    return {"status": "incomplete_or_malformed"}


def analyze_file(path, scan_bytes=16 * CHUNK_SIZE, minimum_string=6, max_findings=100):
    if scan_bytes < 1 or minimum_string < 1 or max_findings < 1:
        raise ValueError("Scan size, minimum string length and finding limit must be positive")
    path = Path(path).resolve()
    digest = hashlib.sha256()
    counts = Counter()
    sample = bytearray()
    size = 0
    with path.open("rb") as source:
        before = os.fstat(source.fileno())
        while True:
            block = source.read(CHUNK_SIZE)
            if not block:
                break
            digest.update(block)
            counts.update(block)
            size += len(block)
            if len(sample) < scan_bytes:
                sample.extend(block[:scan_bytes - len(sample)])
        after = os.fstat(source.fileno())
    data = bytes(sample)
    hints, hints_limited = signature_hints(data, max_findings)
    strings, strings_limited = printable_strings(data, minimum_string, max_findings)
    trailer = png_trailer(data)
    if trailer["status"] == "iend_found":
        trailer["size_bytes"] = size - trailer["offset"]
    warnings = []
    if size > len(data):
        warnings.append("Strings, signatures and PNG structure were scanned only within the byte limit.")
    if before.st_mtime_ns != after.st_mtime_ns or before.st_size != after.st_size or size != after.st_size:
        warnings.append("Input changed during scanning; rerun before relying on the hash or findings.")
    if hints_limited or strings_limited:
        warnings.append("Some findings were omitted because the per-category finding limit was reached.")
    return {
        "path": str(path),
        "size_bytes": size,
        "sha256": digest.hexdigest(),
        "entropy_bits_per_byte": round(entropy(counts, size), 6),
        "header_type": next((item["type"] for item in hints if item["offset"] == 0), "unknown"),
        "scanned_bytes": len(data),
        "scan_truncated": size > len(data),
        "signature_hints": hints,
        "signatures_limited": hints_limited,
        "strings": strings,
        "strings_limited": strings_limited,
        "png_trailing": trailer,
        "warnings": warnings,
    }


def new_report():
    return {
        "schema_version": 1,
        "tool": "CipherLens",
        "version": __version__,
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "attribution": "Original analysis engine by Michael Bann and contributors. See UPSTREAM.md for provenance.",
        "interpretation": "Signatures and entropy are triage hints, not proof of hidden data. Compressed files can have high entropy.",
        "files": [],
        "errors": [],
    }
