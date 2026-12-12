import hashlib
import math
import os
import struct
from collections import Counter
from typing import Dict, Any, List

SUSPICIOUS_EXTENSIONS = {
    ".locked", ".enc", ".encrypted", ".crypt", ".crypto", ".wnry", ".wcry",
    ".lockbit", ".ryuk", ".conti", ".blackcat", ".alphv", ".revil", ".sodinokibi",
    ".cerber", ".zepto", ".odin", ".thor", ".aesir", ".zzzzz",
}

EXECUTABLE_EXTENSIONS = {
    ".exe", ".dll", ".sys", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta", ".msi"
}

RANSOM_STRINGS = [
    b"vssadmin", b"delete shadows", b"wbadmin", b"bcdedit", b"recoveryenabled",
    b"readme_to_decrypt", b"your files have been encrypted", b"bitcoin", b"tor2web",
    b"cryptencrypt", b"bcryptencrypt", b"chacha20", b"salsa20", b"rsa-2048",
]


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 4)


def safe_filename(filename: str) -> str:
    base = os.path.basename(filename or "unnamed_file")
    cleaned = "".join(c for c in base if c.isalnum() or c in "._- ")
    return cleaned[:180] or "unnamed_file"


def parse_pe_safely(data: bytes) -> Dict[str, Any]:
    """Static, non-executing PE header parser using struct."""
    result: Dict[str, Any] = {
        "is_pe": False,
        "pe_machine": "",
        "pe_timestamp": "",
        "pe_sections": [],
        "pe_imports_count": 0,
    }
    if len(data) < 64 or data[:2] != b"MZ":
        return result
    try:
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        if e_lfanew + 24 > len(data):
            return result
        if data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
            return result

        result["is_pe"] = True
        machine, num_sections, timestamp, _, _, opt_header_size, _ = struct.unpack_from(
            "<HHIIIHH", data, e_lfanew + 4
        )
        machine_map = {0x014C: "x86 (i386)", 0x8664: "x64 (AMD64)", 0xAA64: "ARM64"}
        result["pe_machine"] = machine_map.get(machine, f"0x{machine:04X}")
        result["pe_timestamp"] = f"0x{timestamp:08X}"

        section_offset = e_lfanew + 24 + opt_header_size
        sections = []
        for i in range(min(num_sections, 32)):
            off = section_offset + i * 40
            if off + 40 > len(data):
                break
            raw_name = data[off:off + 8].split(b"\x00", 1)[0].decode("ascii", errors="replace")
            virt_size, virt_addr, raw_size, raw_ptr = struct.unpack_from("<IIII", data, off + 8)
            sec_entropy = 0.0
            if raw_size > 0 and raw_ptr + raw_size <= len(data):
                sec_entropy = shannon_entropy(data[raw_ptr:raw_ptr + min(raw_size, 262144)])
            sections.append({
                "name": raw_name or f"sec_{i}",
                "virtual_size": virt_size,
                "raw_size": raw_size,
                "entropy": sec_entropy,
            })
        result["pe_sections"] = sections
        # Approximate import DLL string references statically
        lower = data[:524288].lower()
        result["pe_imports_count"] = lower.count(b".dll")
    except Exception:
        pass
    return result


def analyze_file_bytes(filename: str, data: bytes) -> Dict[str, Any]:
    clean_name = safe_filename(filename)
    ext = os.path.splitext(clean_name)[1].lower()
    lower_name = clean_name.lower()

    sha256 = hashlib.sha256(data).hexdigest()
    md5 = hashlib.md5(data).hexdigest()
    sha1 = hashlib.sha1(data).hexdigest()

    entropy = shannon_entropy(data)
    file_size = len(data)
    printable_count = sum(1 for b in data[:131072] if 32 <= b <= 126 or b in (9, 10, 13))
    sample_len = max(1, min(len(data), 131072))
    printable_ratio = round(printable_count / sample_len, 4)

    # 16-bin byte distribution summary
    hist = [0] * 16
    for b in data[:131072]:
        hist[b >> 4] += 1
    hist_pct = [round((h / sample_len) * 100, 2) for h in hist]

    pe_info = parse_pe_safely(data)
    lower_data = data[:524288].lower()
    matched_strings = [s.decode("ascii") for s in RANSOM_STRINGS if s in lower_data]

    double_ext = len(clean_name.split(".")) >= 3 and ext in EXECUTABLE_EXTENSIONS
    has_suspicious_ext = ext in SUSPICIOUS_EXTENSIONS
    is_executable = ext in EXECUTABLE_EXTENSIONS or pe_info["is_pe"]

    indicators: List[str] = []
    if entropy >= 7.2:
        indicators.append(f"High Shannon entropy ({entropy} / 8.0) consistent with encryption or packing")
    elif entropy >= 6.5:
        indicators.append(f"Elevated Shannon entropy ({entropy} / 8.0)")
    if has_suspicious_ext:
        indicators.append(f"Known ransomware-associated file extension ({ext})")
    if double_ext:
        indicators.append(f"Masquerading double extension detected ({clean_name})")
    if pe_info["is_pe"]:
        high_ent_secs = [s["name"] for s in pe_info["pe_sections"] if s["entropy"] >= 7.0]
        if high_ent_secs:
            indicators.append(f"Packed/high-entropy PE sections: {', '.join(high_ent_secs)}")
        if any("upx" in s["name"].lower() for s in pe_info["pe_sections"]):
            indicators.append("UPX packer section signature detected")
    if matched_strings:
        indicators.append(f"Suspicious strings found: {', '.join(matched_strings[:5])}")

    # Feature vector for ML classifier:
    # [entropy, log_size, printable_ratio, is_pe, has_susp_ext, double_ext, matched_str_count, max_sec_entropy]
    max_sec_ent = max([s["entropy"] for s in pe_info["pe_sections"]], default=entropy)
    features = [
        entropy,
        round(math.log1p(file_size), 4),
        printable_ratio,
        1.0 if pe_info["is_pe"] else 0.0,
        1.0 if has_suspicious_ext else 0.0,
        1.0 if double_ext else 0.0,
        float(len(matched_strings)),
        max_sec_ent,
    ]

    return {
        "filename": clean_name,
        "extension": ext,
        "file_size": file_size,
        "sha256": sha256,
        "md5": md5,
        "sha1": sha1,
        "entropy": entropy,
        "printable_strings_ratio": printable_ratio,
        "byte_histogram": hist_pct,
        "is_pe": pe_info["is_pe"],
        "is_executable": is_executable,
        "pe_info": pe_info,
        "matched_strings": matched_strings,
        "indicators": indicators,
        "features": features,
    }
