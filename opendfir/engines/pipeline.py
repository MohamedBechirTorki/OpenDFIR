"""Automated Forensic Ingestion, Cryptographic Verification & Multi-Module Analysis Pipeline."""

import mimetypes
import shutil
from pathlib import Path
from typing import Any, Dict, List, Optional

from opendfir.config import ARTIFACTS_DIR, VAULT_DIR, ensure_directories
from opendfir.db import ForensicDatabase
from opendfir.engines.threat_intel import scan_case_threat_intelligence
from opendfir.engines.timeline import reconstruct_case_timeline
from opendfir.extractors.browser import analyze_browser_evidence
from opendfir.extractors.filesystem import analyze_filesystem_evidence, calculate_shannon_entropy
from opendfir.extractors.memory import analyze_memory_dump
from opendfir.extractors.network import analyze_network_evidence
from opendfir.extractors.windows import analyze_windows_evidence
from opendfir.security import (
    compute_bytes_hashes,
    compute_file_hashes,
    decrypt_evidence_bytes,
    encrypt_evidence_bytes,
)


def classify_evidence_type(filename: str, raw_bytes: bytes) -> str:
    """Automatically classify evidence type based on magic bytes and file extension."""
    lower = filename.lower()
    if raw_bytes[:15] == b"SQLite format 3" or "chrome" in lower or "firefox" in lower or "edge" in lower or "browser" in lower:
        return "browser_profile"
    if raw_bytes[:4] == b"FILE" or "mft" in lower or "disk" in lower or "ntfs" in lower or "ext4" in lower or "fat32" in lower or raw_bytes[:2] == b"MZ":
        return "disk_image"
    if "mem" in lower or lower.endswith((".dmp", ".raw", ".vmem", ".lime")) or b"OPENDFIR_MEM_MANIFEST:" in raw_bytes:
        return "memory_dump"
    if raw_bytes[:4] in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4") or lower.endswith((".pcap", ".pcapng")) or "netflow" in lower or "pcap" in lower:
        return "network_capture"
    if raw_bytes[4:8] == b"SCCA" or lower.endswith((".pf", ".evtx", ".reg")) or "windows" in lower or "evtx" in lower or "registry" in lower:
        return "log_file"
    return "individual_file"


def ingest_and_analyze_evidence(
    db: ForensicDatabase,
    case_id: str,
    source_path: Optional[Path] = None,
    raw_bytes: Optional[bytes] = None,
    filename: str = "evidence.bin",
    evidence_type: Optional[str] = None,
    source_host: str = "WS-FINANCE-04",
    acquired_by: str = "Mohamed Lefi",
    encrypt_in_vault: bool = True,
    auto_analyze: bool = True,
) -> Dict[str, Any]:
    """
    Acquire digital evidence (Chapter 5.2 & Chapter 11):
    1. Compute SHA-256, SHA-1, MD5 digests.
    2. Copy working analysis replica + seal encrypted copy in the AES/Fernet Vault.
    3. Extract metadata (entropy, magic header, MIME type).
    4. Run specialized forensic extractors, reconstruct timeline, and evaluate Threat Intel / YARA / Sigma rules.
    """
    ensure_directories()
    if raw_bytes is None:
        if source_path is None or not Path(source_path).exists():
            raise FileNotFoundError(f"Evidence source path not found: {source_path}")
        raw_bytes = Path(source_path).read_bytes()
        filename = filename or Path(source_path).name

    hashes = compute_bytes_hashes(raw_bytes)
    ev_type = evidence_type or classify_evidence_type(filename, raw_bytes)
    mime_type = mimetypes.guess_type(filename)[0] or "application/octet-stream"

    case_dir = ARTIFACTS_DIR / case_id
    case_dir.mkdir(parents=True, exist_ok=True)
    safe_name = f"{hashes['sha256'][:12]}_{Path(filename).name}"
    working_path = case_dir / safe_name
    working_path.write_bytes(raw_bytes)

    vault_path_str: Optional[str] = None
    if encrypt_in_vault:
        encrypted_blob = encrypt_evidence_bytes(raw_bytes)
        vault_file = VAULT_DIR / f"{hashes['sha256']}.enc"
        vault_file.write_bytes(encrypted_blob)
        vault_path_str = str(vault_file)

    metadata = {
        "shannon_entropy": calculate_shannon_entropy(raw_bytes),
        "magic_header_hex": raw_bytes[:16].hex(),
        "original_filename": filename,
        "vault_encryption": "AES-128-CBC-HMAC-SHA256 (Fernet)" if encrypt_in_vault else "NONE",
    }

    ev_record = db.register_evidence(
        case_id=case_id,
        filename=filename,
        evidence_type=ev_type,
        source_host=source_host,
        sha256=hashes["sha256"],
        sha1=hashes["sha1"],
        md5=hashes["md5"],
        size_bytes=hashes["size_bytes"],
        mime_type=mime_type,
        storage_path=str(working_path),
        vault_encrypted_path=vault_path_str,
        is_encrypted=encrypt_in_vault,
        metadata=metadata,
        acquired_by=acquired_by,
    )

    analysis_summary = {}
    if auto_analyze:
        analysis_summary = run_evidence_extraction(db, case_id, ev_record["id"], actor=acquired_by)
        ev_record = db.get_evidence(ev_record["id"]) or ev_record

    return {
        "evidence": ev_record,
        "analysis": analysis_summary,
    }


def verify_evidence_integrity(
    db: ForensicDatabase,
    evidence_id: str,
    actor: str = "Mohamed Lefi",
) -> Dict[str, Any]:
    """
    Cryptographically verify evidence integrity (Chapter 3.2, 5.2, 11):
    - Recomputes SHA-256 of working evidence file.
    - Decrypts the AES/Fernet vault copy and verifies its SHA-256 matches the original intake hash.
    """
    ev = db.get_evidence(evidence_id)
    if not ev:
        raise ValueError(f"Evidence '{evidence_id}' not found")

    expected_sha256 = ev["sha256"]
    storage_path = Path(ev["storage_path"])
    working_ok = False
    working_sha256 = None
    if storage_path.exists():
        h = compute_file_hashes(storage_path)
        working_sha256 = h["sha256"]
        working_ok = working_sha256 == expected_sha256

    vault_ok = True
    vault_sha256 = None
    if ev.get("is_encrypted") and ev.get("vault_encrypted_path"):
        vpath = Path(ev["vault_encrypted_path"])
        if vpath.exists():
            try:
                decrypted = decrypt_evidence_bytes(vpath.read_bytes())
                vault_sha256 = compute_bytes_hashes(decrypted)["sha256"]
                vault_ok = vault_sha256 == expected_sha256
            except Exception:
                vault_ok = False
        else:
            vault_ok = False

    status = "VERIFIED" if (working_ok and vault_ok) else "TAMPERED_OR_MISMATCH"
    db.update_evidence_status(evidence_id, integrity_status=status)
    db.log_audit(
        actor=actor,
        action="EVIDENCE_INTEGRITY_VERIFIED",
        details={
            "expected_sha256": expected_sha256,
            "working_sha256": working_sha256,
            "vault_decrypted_sha256": vault_sha256,
            "integrity_status": status,
        },
        case_id=ev["case_id"],
        evidence_id=evidence_id,
    )
    return {
        "evidence_id": evidence_id,
        "filename": ev["filename"],
        "expected_sha256": expected_sha256,
        "working_copy_sha256": working_sha256,
        "vault_decrypted_sha256": vault_sha256,
        "working_copy_intact": working_ok,
        "encrypted_vault_intact": vault_ok,
        "integrity_status": status,
    }


def run_evidence_extraction(
    db: ForensicDatabase,
    case_id: str,
    evidence_id: str,
    actor: str = "ForensicPipeline",
) -> Dict[str, Any]:
    """Run all applicable forensic extraction modules on a single evidence item and update case correlation."""
    ev = db.get_evidence(evidence_id)
    if not ev:
        raise ValueError(f"Evidence '{evidence_id}' not found")

    db.clear_evidence_derived_data(evidence_id)
    file_path = Path(ev["storage_path"])
    filename = ev["filename"]
    ev_type = ev["evidence_type"]

    extracted_artifacts: List[Dict[str, Any]] = []
    mem_findings: List[Dict[str, Any]] = []

    if ev_type == "browser_profile":
        extracted_artifacts.extend(analyze_browser_evidence(file_path, filename))
    elif ev_type == "memory_dump":
        m_findings, m_arts = analyze_memory_dump(file_path, filename)
        mem_findings.extend(m_findings)
        extracted_artifacts.extend(m_arts)
    elif ev_type == "network_capture":
        extracted_artifacts.extend(analyze_network_evidence(file_path, filename))
    elif ev_type == "log_file":
        extracted_artifacts.extend(analyze_windows_evidence(file_path, filename))
    elif ev_type == "disk_image":
        extracted_artifacts.extend(analyze_filesystem_evidence(file_path, filename))
    else:
        # Try specialized detectors first, fallback to filesystem/binary inspector
        for extractor in (analyze_windows_evidence, analyze_browser_evidence, analyze_network_evidence):
            res = extractor(file_path, filename)
            if res:
                extracted_artifacts.extend(res)
                break
        if not extracted_artifacts:
            extracted_artifacts.extend(analyze_filesystem_evidence(file_path, filename))

    for art in extracted_artifacts:
        db.insert_artifact(
            case_id=case_id,
            evidence_id=evidence_id,
            module=art["module"],
            artifact_type=art["artifact_type"],
            category=art["category"],
            title=art["title"],
            summary=art["summary"],
            timestamp=art.get("timestamp"),
            severity=art.get("severity", "INFO"),
            mitre_tactic=art.get("mitre_tactic"),
            mitre_technique=art.get("mitre_technique"),
            is_suspicious=bool(art.get("is_suspicious", False)),
            attributes=art.get("attributes", {}),
        )

    for mf in mem_findings:
        db.insert_memory_finding(
            case_id=case_id,
            evidence_id=evidence_id,
            plugin_name=mf["plugin_name"],
            finding_type=mf["finding_type"],
            pid=mf.get("pid"),
            ppid=mf.get("ppid"),
            process_name=mf.get("process_name"),
            severity=mf.get("severity", "INFO"),
            summary=mf["summary"],
            details=mf.get("details", {}),
        )

    db.update_evidence_status(
        evidence_id,
        analysis_status="COMPLETED",
        metadata_updates={
            "extracted_artifacts_count": len(extracted_artifacts),
            "memory_findings_count": len(mem_findings),
        },
    )

    tl_result = reconstruct_case_timeline(db, case_id, actor=actor)
    ti_result = scan_case_threat_intelligence(db, case_id, actor=actor)

    return {
        "evidence_id": evidence_id,
        "artifacts_extracted": len(extracted_artifacts),
        "memory_findings_extracted": len(mem_findings),
        "timeline_total_events": tl_result["total_events"],
        "threat_detections_total": ti_result["total_detections"],
    }
