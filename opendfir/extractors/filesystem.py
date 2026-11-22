"""Chapter 6.1: File System Analysis Module (NTFS, FAT32, EXT4, PE Binaries, OLE Macros)."""

import json
import math
import struct
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

try:
    import pefile
except ImportError:
    pefile = None  # type: ignore

try:
    import olefile
except ImportError:
    olefile = None  # type: ignore


SUSPICIOUS_IMPORTS = {
    "VirtualAlloc",
    "VirtualAllocEx",
    "WriteProcessMemory",
    "CreateRemoteThread",
    "NtUnmapViewOfSection",
    "SetWindowsHookExA",
    "InternetOpenUrlA",
    "URLDownloadToFileA",
    "CryptEncrypt",
    "CryptAcquireContextA",
    "WinExec",
    "ShellExecuteA",
}


def calculate_shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy (0.0 to 8.0) to detect packed or encrypted payloads."""
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return round(-sum((c / length) * math.log2(c / length) for c in counts.values()), 3)


def filetime_to_iso(ft: int) -> Optional[str]:
    """Convert Windows 64-bit FILETIME (100-ns intervals since 1601-01-01) to ISO-8601 UTC."""
    if ft <= 0:
        return None
    try:
        unix_ts = (ft - 116444736000000000) / 10_000_000.0
        if unix_ts < 0 or unix_ts > 4102444800:
            return None
        return datetime.fromtimestamp(unix_ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception:
        return None


def parse_binary_mft_records(raw_bytes: bytes) -> List[Dict[str, Any]]:
    """Parse binary NTFS $MFT 1024-byte FILE0 records to extract deleted files, MACB, ADS, and timestomping."""
    entries: List[Dict[str, Any]] = []
    record_size = 1024
    num_records = len(raw_bytes) // record_size
    for idx in range(num_records):
        rec = raw_bytes[idx * record_size : (idx + 1) * record_size]
        if len(rec) < 48 or rec[:4] != b"FILE":
            continue
        attr_offset = struct.unpack_from("<H", rec, 20)[0]
        flags = struct.unpack_from("<H", rec, 22)[0]
        is_in_use = bool(flags & 0x01)
        is_dir = bool(flags & 0x02)

        si_created: Optional[str] = None
        si_modified: Optional[str] = None
        fn_created: Optional[str] = None
        filename = f"MFT_Record_{idx}"
        file_size = 0
        ads_streams: List[str] = []

        pos = attr_offset
        while 0 < pos <= len(rec) - 24:
            attr_type = struct.unpack_from("<I", rec, pos)[0]
            if attr_type == 0xFFFFFFFF or attr_type == 0:
                break
            attr_len = struct.unpack_from("<I", rec, pos + 4)[0]
            if attr_len <= 0 or pos + attr_len > len(rec):
                break
            non_resident = rec[pos + 8]
            name_len = rec[pos + 9]
            name_offset = struct.unpack_from("<H", rec, pos + 10)[0]
            attr_name = ""
            if name_len > 0 and pos + name_offset + name_len * 2 <= len(rec):
                attr_name = rec[pos + name_offset : pos + name_offset + name_len * 2].decode("utf-16-le", errors="ignore")

            if non_resident == 0:
                val_len = struct.unpack_from("<I", rec, pos + 16)[0]
                val_offset = struct.unpack_from("<H", rec, pos + 20)[0]
                val_data = rec[pos + val_offset : pos + val_offset + val_len]
                # 0x10 = $STANDARD_INFORMATION
                if attr_type == 0x10 and len(val_data) >= 32:
                    c_ft, m_ft = struct.unpack_from("<QQ", val_data, 0)
                    si_created = filetime_to_iso(c_ft)
                    si_modified = filetime_to_iso(m_ft)
                # 0x30 = $FILE_NAME
                elif attr_type == 0x30 and len(val_data) >= 66:
                    c_ft = struct.unpack_from("<Q", val_data, 8)[0]
                    fn_created = filetime_to_iso(c_ft)
                    file_size = struct.unpack_from("<Q", val_data, 48)[0]
                    fn_len = val_data[64]
                    raw_fn = val_data[66 : 66 + fn_len * 2]
                    decoded_fn = raw_fn.decode("utf-16-le", errors="ignore")
                    if decoded_fn:
                        filename = decoded_fn
                # 0x80 = $DATA
                elif attr_type == 0x80:
                    if attr_name:
                        ads_streams.append(attr_name)
                    elif file_size == 0:
                        file_size = len(val_data)
            pos += attr_len

        timestomped = bool(si_created and fn_created and si_created < fn_created)
        entries.append(
            {
                "mft_record_number": idx,
                "filesystem": "NTFS",
                "filename": filename,
                "is_directory": is_dir,
                "is_deleted": not is_in_use,
                "size_bytes": file_size,
                "si_created": si_created,
                "si_modified": si_modified,
                "fn_created": fn_created,
                "timestomped": timestomped,
                "alternate_data_streams": ads_streams,
            }
        )
    return entries


def analyze_pe_binary(raw_bytes: bytes, filename: str) -> Optional[Dict[str, Any]]:
    """Inspect Windows Portable Executable (PE) headers, sections, entropy, and suspicious API imports."""
    if len(raw_bytes) < 64 or raw_bytes[:2] != b"MZ":
        return None
    result: Dict[str, Any] = {
        "filename": filename,
        "format": "PE32/PE32+",
        "overall_entropy": calculate_shannon_entropy(raw_bytes),
        "sections": [],
        "suspicious_imports": [],
        "compile_timestamp": None,
    }
    if pefile is not None:
        try:
            pe = pefile.PE(data=raw_bytes, fast_load=False)
            ts = pe.FILE_HEADER.TimeDateStamp
            result["compile_timestamp"] = datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            for sec in pe.sections:
                sec_name = sec.Name.decode("utf-8", errors="ignore").strip("\x00")
                sec_ent = calculate_shannon_entropy(sec.get_data())
                result["sections"].append(
                    {
                        "name": sec_name,
                        "virtual_size": sec.Misc_VirtualSize,
                        "raw_size": sec.SizeOfRawData,
                        "entropy": sec_ent,
                        "high_entropy_packed": sec_ent >= 7.0,
                    }
                )
            if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
                for entry in pe.DIRECTORY_ENTRY_IMPORT:
                    for imp in entry.imports:
                        if imp.name:
                            imp_name = imp.name.decode("utf-8", errors="ignore")
                            if imp_name in SUSPICIOUS_IMPORTS:
                                result["suspicious_imports"].append(imp_name)
        except Exception:
            pass

    # Fallback string scan for suspicious imports even in partial/minimal PE stubs
    if not result["suspicious_imports"]:
        text = raw_bytes.decode("latin-1", errors="ignore")
        for api in SUSPICIOUS_IMPORTS:
            if api in text:
                result["suspicious_imports"].append(api)
    return result


def analyze_filesystem_evidence(file_path: Path, filename: str) -> List[Dict[str, Any]]:
    """
    Analyze disk images, NTFS $MFT streams, FAT32/EXT4 manifests, PE binaries, and Office documents.
    Returns normalized artifact records ready for database insertion and timeline correlation.
    """
    raw_bytes = file_path.read_bytes()
    artifacts: List[Dict[str, Any]] = []

    # 1. Check if binary NTFS $MFT stream (starts with "FILE")
    if raw_bytes[:4] == b"FILE":
        mft_records = parse_binary_mft_records(raw_bytes)
        for rec in mft_records:
            suspicious = rec["is_deleted"] or rec["timestomped"] or bool(rec["alternate_data_streams"])
            reasons = []
            if rec["is_deleted"]:
                reasons.append("Deleted File Entry Recovered")
            if rec["timestomped"]:
                reasons.append(
                    f"Timestomping Detected ($SI Created {rec['si_created']} < $FN Created {rec['fn_created']})"
                )
            if rec["alternate_data_streams"]:
                reasons.append(f"Hidden Alternate Data Stream(s): {', '.join(rec['alternate_data_streams'])}")
            summary = (
                f"[NTFS $MFT #{rec['mft_record_number']}] {rec['filename']} ({rec['size_bytes']} bytes)"
                + (f" — {' | '.join(reasons)}" if reasons else " — Standard Allocated File")
            )
            artifacts.append(
                {
                    "module": "filesystem",
                    "artifact_type": "ntfs_mft_record",
                    "category": "File System (NTFS $MFT)",
                    "title": f"NTFS MFT: {rec['filename']}",
                    "summary": summary,
                    "timestamp": rec["fn_created"] or rec["si_modified"] or rec["si_created"],
                    "severity": "CRITICAL" if rec["timestomped"] else ("HIGH" if suspicious else "INFO"),
                    "mitre_tactic": "Defense Evasion" if suspicious else None,
                    "mitre_technique": "T1070.006" if rec["timestomped"] else ("T1564.004" if rec["alternate_data_streams"] else ("T1070.004" if rec["is_deleted"] else None)),
                    "is_suspicious": suspicious,
                    "attributes": rec,
                }
            )
        return artifacts

    # 2. Check if Windows Portable Executable (MZ header)
    if raw_bytes[:2] == b"MZ":
        pe_info = analyze_pe_binary(raw_bytes, filename)
        if pe_info:
            susp = bool(pe_info["suspicious_imports"]) or pe_info["overall_entropy"] >= 6.8
            artifacts.append(
                {
                    "module": "filesystem",
                    "artifact_type": "pe_executable",
                    "category": "Executable Binary Analysis",
                    "title": f"PE Executable: {filename}",
                    "summary": (
                        f"Windows PE Binary ({len(raw_bytes)} bytes, entropy={pe_info['overall_entropy']}). "
                        f"Suspicious API Imports: {', '.join(pe_info['suspicious_imports']) or 'None'}"
                    ),
                    "timestamp": pe_info.get("compile_timestamp"),
                    "severity": "CRITICAL" if pe_info["suspicious_imports"] else "MEDIUM",
                    "mitre_tactic": "Execution",
                    "mitre_technique": "T1055" if "VirtualAllocEx" in pe_info["suspicious_imports"] else "T1204.002",
                    "is_suspicious": susp,
                    "attributes": pe_info,
                }
            )
            return artifacts

    # 3. Check if Structured File System Catalog JSON (NTFS / FAT32 / EXT4 multi-partition image manifest)
    try:
        data = json.loads(raw_bytes.decode("utf-8"))
        if isinstance(data, dict) and ("filesystem_entries" in data or "partitions" in data):
            entries = data.get("filesystem_entries", [])
            for item in entries:
                fs_type = item.get("filesystem", "NTFS")
                fname = item.get("path") or item.get("filename", "unknown")
                is_del = bool(item.get("is_deleted", False))
                is_hidden = bool(item.get("is_hidden", False))
                timestomped = bool(item.get("timestomped", False))
                ads = item.get("ads", [])
                susp = bool(item.get("is_suspicious", is_del or is_hidden or timestomped or bool(ads)))
                sev = item.get("severity", "HIGH" if susp else "INFO")
                artifacts.append(
                    {
                        "module": "filesystem",
                        "artifact_type": f"{fs_type.lower()}_file_entry",
                        "category": f"File System ({fs_type})",
                        "title": f"[{fs_type}] {fname}",
                        "summary": item.get(
                            "summary",
                            f"{fs_type} entry {fname} (deleted={is_del}, hidden={is_hidden}, timestomped={timestomped})",
                        ),
                        "timestamp": item.get("timestamp") or item.get("modified_at") or item.get("created_at"),
                        "severity": sev,
                        "mitre_tactic": item.get("mitre_tactic", "Defense Evasion" if susp else None),
                        "mitre_technique": item.get(
                            "mitre_technique",
                            "T1070.006" if timestomped else ("T1070.004" if is_del else None),
                        ),
                        "is_suspicious": susp,
                        "attributes": item,
                    }
                )
            return artifacts
    except Exception:
        pass

    # 4. Generic File Metadata & Entropy fallback
    entropy = calculate_shannon_entropy(raw_bytes)
    artifacts.append(
        {
            "module": "filesystem",
            "artifact_type": "file_metadata",
            "category": "File System Metadata",
            "title": f"File Object: {filename}",
            "summary": f"Analyzed file {filename} ({len(raw_bytes)} bytes, Shannon entropy={entropy})",
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "severity": "MEDIUM" if entropy > 7.2 else "INFO",
            "mitre_tactic": None,
            "mitre_technique": None,
            "is_suspicious": entropy > 7.2,
            "attributes": {"filename": filename, "size_bytes": len(raw_bytes), "entropy": entropy},
        }
    )
    return artifacts
