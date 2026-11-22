"""Chapter 9: Threat Intelligence Integration (Hash/IP/Domain IOC Reputation, YARA Scanner, Sigma YAML Engine)."""

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yaml

from opendfir.config import SIGMA_RULES_DIR, YARA_RULES_DIR
from opendfir.db import ForensicDatabase


# Built-in Threat Intelligence IOC Feed (Chapter 9: Hash, IP, Domain Reputation)
KNOWN_IOC_FEED: Dict[str, Dict[str, Any]] = {
    # Malicious IPv4 C2 Nodes
    "185.220.101.44": {
        "type": "ip",
        "threat_actor": "UNC-Nightfall / LockBit Affiliate",
        "reputation": "MALICIOUS_C2",
        "severity": "CRITICAL",
        "mitre_technique": "T1071.001",
        "description": "Primary Nightfall Ransomware Command-and-Control & Cobalt Strike Beacon server",
    },
    "45.133.1.88": {
        "type": "ip",
        "threat_actor": "UNC-Nightfall Infrastructure",
        "reputation": "MALICIOUS_STAGER",
        "severity": "CRITICAL",
        "mitre_technique": "T1105",
        "description": "Second-stage payload distribution and data exfiltration drop server",
    },
    "91.219.236.174": {
        "type": "ip",
        "threat_actor": "Initial Access Broker",
        "reputation": "PHISHING_RELAY",
        "severity": "HIGH",
        "mitre_technique": "T1566.002",
        "description": "Spearphishing lure hosting server",
    },
    # Malicious Domains
    "cdn-update-telemetry.com": {
        "type": "domain",
        "threat_actor": "UNC-Nightfall",
        "reputation": "MALICIOUS_C2_DOMAIN",
        "severity": "CRITICAL",
        "mitre_technique": "T1071.001",
        "description": "Typosquatted C2 domain used for HTTPS beacon check-ins",
    },
    "docs-portal-share.net": {
        "type": "domain",
        "threat_actor": "Initial Access Broker",
        "reputation": "PHISHING_DOMAIN",
        "severity": "HIGH",
        "mitre_technique": "T1566.002",
        "description": "Credential harvesting & macro document delivery portal",
    },
    "exfil-vault-sync.io": {
        "type": "domain",
        "threat_actor": "UNC-Nightfall",
        "reputation": "EXFILTRATION_ENDPOINT",
        "severity": "CRITICAL",
        "mitre_technique": "T1048",
        "description": "Automated Rclone/HTTPS data exfiltration endpoint",
    },
    # Known Malicious File Hashes
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855": {
        "type": "sha256",
        "threat_actor": "Generic",
        "reputation": "SUSPICIOUS_ZERO_BYTE",
        "severity": "MEDIUM",
        "mitre_technique": "T1070",
        "description": "Empty wiped file artifact indicator",
    },
    "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08": {
        "type": "sha256",
        "threat_actor": "UNC-Nightfall",
        "reputation": "MALWARE_STAGER_HASH",
        "severity": "CRITICAL",
        "mitre_technique": "T1204.002",
        "description": "Nightfall PowerShell/PE loader stager SHA-256 signature",
    },
}


# -----------------------------------------------------------------------------
# Native YARA Rule Parser & Evaluator
# -----------------------------------------------------------------------------
def parse_yara_rules_text(yara_text: str) -> List[Dict[str, Any]]:
    """Parse one or more YARA rules from `.yar` source into executable pattern definitions."""
    rules: List[Dict[str, Any]] = []
    rule_pattern = re.compile(
        r"rule\s+([A-Za-z0-9_]+)\s*\{(.*?)\n\}",
        re.DOTALL,
    )
    for match in rule_pattern.finditer(yara_text.strip() + "\n"):
        rule_name = match.group(1)
        body = match.group(2)

        meta: Dict[str, str] = {}
        meta_sec = re.search(r"meta\s*:(.*?)(?:strings\s*:|condition\s*:)", body, re.DOTALL)
        if meta_sec:
            for k, v in re.findall(r'([A-Za-z0-9_]+)\s*=\s*"([^"]*)"', meta_sec.group(1)):
                meta[k] = v

        strings_list: List[Dict[str, Any]] = []
        str_sec = re.search(r"strings\s*:(.*?)(?:condition\s*:)", body, re.DOTALL)
        if str_sec:
            for line in str_sec.group(1).splitlines():
                line = line.strip()
                if not line or line.startswith("//"):
                    continue
                # Text string: $id = "value" [ascii] [wide] [nocase]
                m_str = re.match(r'(\$[A-Za-z0-9_]+)\s*=\s*"([^"]+)"(.*)$', line)
                if m_str:
                    sid, sval, mods = m_str.group(1), m_str.group(2), m_str.group(3).lower()
                    sval_unescaped = sval.replace("\\\\", "\\")
                    strings_list.append(
                        {
                            "id": sid,
                            "type": "text",
                            "value": sval_unescaped,
                            "nocase": "nocase" in mods,
                            "wide": "wide" in mods,
                        }
                    )
                    continue
                # Hex string: $id = { 4D 5A 90 00 }
                m_hex = re.match(r"(\$[A-Za-z0-9_]+)\s*=\s*\{\s*([0-9A-Fa-f\s]+)\s*\}", line)
                if m_hex:
                    sid = m_hex.group(1)
                    hex_bytes = bytes.fromhex("".join(m_hex.group(2).split()))
                    strings_list.append({"id": sid, "type": "hex", "bytes": hex_bytes})

        cond_sec = re.search(r"condition\s*:(.*)$", body, re.DOTALL)
        condition_str = cond_sec.group(1).strip() if cond_sec else "any of them"
        rules.append(
            {
                "name": rule_name,
                "meta": meta,
                "strings": strings_list,
                "condition": condition_str,
            }
        )
    return rules


def evaluate_yara_rule_on_bytes(rule: Dict[str, Any], data: bytes) -> Tuple[bool, List[str]]:
    """Evaluate a parsed YARA rule against raw evidence or memory bytes."""
    matched_ids: Dict[str, bool] = {}
    matched_Preview: List[str] = []
    lower_data = data.lower()

    for s in rule["strings"]:
        sid = s["id"]
        found = False
        if s["type"] == "hex":
            if s["bytes"] in data:
                found = True
                matched_Preview.append(f"{sid}={s['bytes'].hex()[:20]}")
        else:
            val: str = s["value"]
            ascii_bytes = val.encode("utf-8", errors="ignore")
            if s.get("nocase"):
                if ascii_bytes.lower() in lower_data:
                    found = True
            else:
                if ascii_bytes in data:
                    found = True
            if not found and s.get("wide"):
                wide_bytes = val.encode("utf-16-le", errors="ignore")
                if s.get("nocase"):
                    if wide_bytes.lower() in lower_data:
                        found = True
                elif wide_bytes in data:
                    found = True
            if found:
                matched_Preview.append(f"{sid}='{val}'")
        matched_ids[sid] = found

    if not rule["strings"]:
        return False, []

    cond = rule["condition"]
    if "all of them" in cond:
        return all(matched_ids.values()), matched_Preview
    if "any of them" in cond:
        return any(matched_ids.values()), matched_Preview

    # Simple evaluation supporting "any of ($a, $b)" and "$x and $y" / "or"
    if any(matched_ids.values()):
        # Check if explicit `all of` is required
        if cond.strip().startswith("all "):
            return all(matched_ids.values()), matched_Preview
        return True, matched_Preview
    return False, []


def load_builtin_yara_rules() -> List[Dict[str, Any]]:
    rules: List[Dict[str, Any]] = []
    if YARA_RULES_DIR.exists():
        for p in sorted(YARA_RULES_DIR.glob("*.yar")):
            rules.extend(parse_yara_rules_text(p.read_text(encoding="utf-8")))
    return rules


# -----------------------------------------------------------------------------
# Native Sigma YAML Rule Loader & Evaluator
# -----------------------------------------------------------------------------
def load_builtin_sigma_rules() -> List[Dict[str, Any]]:
    rules: List[Dict[str, Any]] = []
    if SIGMA_RULES_DIR.exists():
        for p in sorted(SIGMA_RULES_DIR.glob("*.yml")):
            for doc in yaml.safe_load_all(p.read_text(encoding="utf-8")):
                if isinstance(doc, dict) and "title" in doc and "detection" in doc:
                    rules.append(doc)
    return rules


def evaluate_sigma_rule_on_record(sigma_rule: Dict[str, Any], record: Dict[str, Any]) -> Tuple[bool, List[str]]:
    """Evaluate a Sigma YAML rule's `detection.selection` block against an artifact or event record."""
    detection = sigma_rule.get("detection", {})
    selection = detection.get("selection", {})
    if not isinstance(selection, dict):
        return False, []

    # Build a flat lowercase searchable text map of the record + its attributes
    flat: Dict[str, str] = {}
    for k, v in record.items():
        if isinstance(v, dict):
            for sub_k, sub_v in v.items():
                flat[sub_k.lower()] = str(sub_v)
        else:
            flat[k.lower()] = str(v)
    full_blob = json.dumps(record).lower()

    matched_reasons: List[str] = []
    for field_expr, expected in selection.items():
        parts = field_expr.split("|")
        field_name = parts[0].lower()
        modifiers = [m.lower() for m in parts[1:]]

        candidate_val = flat.get(field_name, full_blob).lower()
        values = expected if isinstance(expected, list) else [expected]
        values_lower = [str(v).lower() for v in values]

        if "all" in modifiers:
            ok = all(v in candidate_val or v in full_blob for v in values_lower)
        elif "startswith" in modifiers:
            ok = any(candidate_val.startswith(v) for v in values_lower)
        elif "endswith" in modifiers:
            ok = any(candidate_val.endswith(v) for v in values_lower)
        else:
            # Default / contains
            ok = any(v in candidate_val or v in full_blob for v in values_lower)

        if not ok:
            return False, []
        matched_tokens = [str(v) for v in values if str(v).lower() in candidate_val or str(v).lower() in full_blob]
        matched_reasons.append(f"{field_expr} matched {matched_tokens[:3]}")

    return bool(matched_reasons), matched_reasons


# -----------------------------------------------------------------------------
# Full Case Threat Intelligence Scanner (IOCs + YARA + Sigma)
# -----------------------------------------------------------------------------
def scan_case_threat_intelligence(
    db: ForensicDatabase,
    case_id: str,
    custom_yara_text: Optional[str] = None,
    custom_sigma_yaml: Optional[str] = None,
    actor: str = "ThreatIntelEngine",
) -> Dict[str, Any]:
    """
    Scan all evidence files, extracted artifacts, and memory findings in a case against:
    1. IOC Reputation Feed (Hashes, IPv4 addresses, Domains)
    2. YARA Rules (Built-in + optional custom rule)
    3. Sigma YAML Rules (Built-in + optional custom rule)
    """
    if not custom_yara_text and not custom_sigma_yaml:
        with db.connect() as conn:
            conn.execute("DELETE FROM threat_detections WHERE case_id = ?", (case_id,))

    evidence_list = db.list_evidence(case_id)
    artifacts = db.list_artifacts(case_id)

    yara_rules = parse_yara_rules_text(custom_yara_text) if custom_yara_text else load_builtin_yara_rules()
    if custom_sigma_yaml:
        sigma_rules = [d for d in yaml.safe_load_all(custom_sigma_yaml) if isinstance(d, dict) and "detection" in d]
    else:
        sigma_rules = load_builtin_sigma_rules()

    ioc_hits = 0
    yara_hits = 0
    sigma_hits = 0
    seen_dedup = set()

    # 1. Scan Evidence Hashes & Raw File Contents (IOCs + YARA)
    for ev in evidence_list:
        ev_id = ev["id"]
        sha256 = ev["sha256"]
        if sha256 in KNOWN_IOC_FEED:
            info = KNOWN_IOC_FEED[sha256]
            db.insert_threat_detection(
                case_id=case_id,
                evidence_id=ev_id,
                engine_type="IOC_HASH",
                rule_name=f"IOC Hash Match ({info['reputation']})",
                rule_id=f"ioc-hash-{sha256[:12]}",
                severity=info["severity"],
                indicator_value=sha256,
                mitre_technique=info["mitre_technique"],
                description=f"{info['description']} (Actor: {info['threat_actor']})",
                matched_context={"filename": ev["filename"], "threat_actor": info["threat_actor"]},
            )
            ioc_hits += 1

        storage_path = Path(ev["storage_path"])
        if storage_path.exists():
            raw_bytes = storage_path.read_bytes()
            raw_text = raw_bytes.decode("latin-1", errors="ignore")

            # Check IPs & Domains in raw evidence
            for indicator, info in KNOWN_IOC_FEED.items():
                if info["type"] in ("ip", "domain") and indicator in raw_text:
                    dedup_key = ("IOC", ev_id, indicator)
                    if dedup_key not in seen_dedup:
                        seen_dedup.add(dedup_key)
                        db.insert_threat_detection(
                            case_id=case_id,
                            evidence_id=ev_id,
                            engine_type=f"IOC_{info['type'].upper()}",
                            rule_name=f"Threat Intel {info['type'].upper()} ({info['reputation']})",
                            rule_id=f"ioc-{indicator}",
                            severity=info["severity"],
                            indicator_value=indicator,
                            mitre_technique=info["mitre_technique"],
                            description=f"{info['description']} — Observed in {ev['filename']}",
                            matched_context={"evidence_filename": ev["filename"], "threat_actor": info["threat_actor"]},
                        )
                        ioc_hits += 1

            # Evaluate YARA rules against raw evidence bytes
            for yrule in yara_rules:
                matched, previews = evaluate_yara_rule_on_bytes(yrule, raw_bytes)
                if matched:
                    meta = yrule.get("meta", {})
                    dedup_key = ("YARA", ev_id, yrule["name"])
                    if dedup_key not in seen_dedup:
                        seen_dedup.add(dedup_key)
                        db.insert_threat_detection(
                            case_id=case_id,
                            evidence_id=ev_id,
                            engine_type="YARA",
                            rule_name=yrule["name"],
                            rule_id=f"yara-{yrule['name'].lower()}",
                            severity=meta.get("severity", "CRITICAL"),
                            indicator_value=", ".join(previews[:4]),
                            mitre_technique=meta.get("mitre_technique", "T1204"),
                            description=meta.get("description", f"YARA rule {yrule['name']} matched {ev['filename']}"),
                            matched_context={
                                "evidence_filename": ev["filename"],
                                "matched_strings": previews,
                                "author": meta.get("author", "OpenDFIR"),
                            },
                        )
                        yara_hits += 1

    # 2. Evaluate Sigma Rules against all extracted Artifacts
    for art in artifacts:
        for srule in sigma_rules:
            matched, reasons = evaluate_sigma_rule_on_record(srule, art)
            if matched:
                rtitle = srule.get("title", "Sigma Detection")
                rid = srule.get("id", "sigma-custom")
                dedup_key = ("SIGMA", art["id"], rid)
                if dedup_key not in seen_dedup:
                    seen_dedup.add(dedup_key)
                    tags = srule.get("tags", [])
                    mitre_tag = next(
                        (t.split("attack.")[1].upper() for t in tags if t.lower().startswith("attack.t")),
                        art.get("mitre_technique") or "T1059",
                    )
                    level = str(srule.get("level", "high")).upper()
                    sev = "CRITICAL" if level == "CRITICAL" else ("HIGH" if level == "HIGH" else "MEDIUM")
                    db.insert_threat_detection(
                        case_id=case_id,
                        evidence_id=art["evidence_id"],
                        artifact_id=art["id"],
                        engine_type="SIGMA",
                        rule_name=rtitle,
                        rule_id=rid,
                        severity=sev,
                        indicator_value="; ".join(reasons),
                        mitre_technique=mitre_tag,
                        description=f"{srule.get('description', rtitle)} — Triggered on artifact '{art['title']}'",
                        matched_context={
                            "artifact_title": art["title"],
                            "artifact_summary": art["summary"],
                            "matched_criteria": reasons,
                        },
                    )
                    sigma_hits += 1

    all_detections = db.list_threat_detections(case_id)
    db.log_audit(
        actor=actor,
        action="THREAT_INTEL_SCAN_COMPLETED",
        details={"ioc_hits": ioc_hits, "yara_hits": yara_hits, "sigma_hits": sigma_hits},
        case_id=case_id,
    )
    return {
        "case_id": case_id,
        "new_ioc_matches": ioc_hits,
        "new_yara_matches": yara_hits,
        "new_sigma_matches": sigma_hits,
        "total_detections": len(all_detections),
        "detections": all_detections,
    }
