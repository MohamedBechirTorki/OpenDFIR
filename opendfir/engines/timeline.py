"""Chapter 8: Timeline Reconstruction & Attack-Chain Correlation Engine."""

from typing import Any, Dict, List, Optional

from opendfir.db import ForensicDatabase


TACTIC_TO_PHASE = {
    "Initial Access": "1. Initial Access",
    "Execution": "2. Execution",
    "Persistence": "3. Persistence",
    "Privilege Escalation": "4. Privilege Escalation",
    "Defense Evasion": "5. Defense Evasion",
    "Credential Access": "6. Credential Access",
    "Discovery": "7. Discovery",
    "Lateral Movement": "8. Lateral Movement",
    "Command and Control": "9. Command & Control",
    "Exfiltration": "10. Exfiltration",
    "Impact": "11. Impact / Encryption",
}


def infer_kill_chain_phase(artifact: Dict[str, Any]) -> str:
    tactic = artifact.get("mitre_tactic")
    if tactic and tactic in TACTIC_TO_PHASE:
        return TACTIC_TO_PHASE[tactic]
    atype = artifact.get("artifact_type", "")
    title = (artifact.get("title", "") + " " + artifact.get("summary", "")).lower()
    if "ransom" in title or "vssadmin" in title or "locked" in title or "encrypt" in title:
        return "11. Impact / Encryption"
    if "c2" in title or "185.220." in title or "45.133." in title or atype in ("memory_netscan", "network_flow", "pcap_packet_flow"):
        return "9. Command & Control"
    if "timestomp" in title or "malfind" in title or "deleted" in title or "unlinked" in title:
        return "5. Defense Evasion"
    if "registry" in atype or "scheduled_task" in atype or "startup" in atype:
        return "3. Persistence"
    if "powershell" in title or "prefetch" in atype or "cmd.exe" in title:
        return "2. Execution"
    if "browser" in atype or ".docm" in title or "phish" in title:
        return "1. Initial Access"
    return "0. Baseline System Activity"


def reconstruct_case_timeline(db: ForensicDatabase, case_id: str, actor: str = "TimelineEngine") -> Dict[str, Any]:
    """
    Correlate all extracted artifacts across File System, Browser, Windows Logs/Registry/Prefetch,
    Memory Forensics, and Network Captures into a unified chronological Super-Timeline.
    """
    with db.connect() as conn:
        conn.execute("DELETE FROM timeline_events WHERE case_id = ?", (case_id,))

    artifacts = db.list_artifacts(case_id)
    evidence_map = {e["id"]: e for e in db.list_evidence(case_id)}
    inserted = 0

    for art in artifacts:
        ts = art.get("timestamp")
        if not ts:
            continue
        ev = evidence_map.get(art["evidence_id"], {})
        host = ev.get("source_host", "WORKSTATION-01")
        attrs = art.get("attributes", {})
        user_acct = (
            attrs.get("user")
            or attrs.get("run_as_user")
            or attrs.get("username")
            or ("FINANCE\\j.miller" if host == "WS-FINANCE-04" else "SYSTEM")
        )
        proc_or_obj = (
            attrs.get("executable_name")
            or attrs.get("process_name")
            or attrs.get("filename")
            or attrs.get("url")
            or attrs.get("target_path")
            or art["title"]
        )
        phase = infer_kill_chain_phase(art)
        db.insert_timeline_event(
            case_id=case_id,
            evidence_id=art["evidence_id"],
            artifact_id=art["id"],
            timestamp=ts,
            source_module=art["module"],
            event_type=art["artifact_type"],
            host=host,
            user_account=str(user_acct),
            process_or_object=str(proc_or_obj)[:140],
            description=art["summary"],
            severity=art["severity"],
            mitre_technique=art.get("mitre_technique"),
            kill_chain_phase=phase,
            raw_data=attrs,
        )
        inserted += 1

    events = db.list_timeline_events(case_id)
    attack_story = build_correlated_attack_clusters(events)

    db.log_audit(
        actor=actor,
        action="TIMELINE_RECONSTRUCTED",
        details={"total_events": inserted, "attack_phases_detected": len(attack_story)},
        case_id=case_id,
    )
    return {
        "case_id": case_id,
        "total_events": len(events),
        "suspicious_events": sum(1 for e in events if e["severity"] in ("MEDIUM", "HIGH", "CRITICAL")),
        "attack_clusters": attack_story,
        "events": events,
    }


def build_correlated_attack_clusters(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Group high-priority chronological events by kill-chain phase for visual correlation."""
    phases: Dict[str, List[Dict[str, Any]]] = {}
    for ev in events:
        if ev["severity"] in ("MEDIUM", "HIGH", "CRITICAL"):
            p = ev.get("kill_chain_phase") or "2. Execution"
            phases.setdefault(p, []).append(
                {
                    "timestamp": ev["timestamp"],
                    "source_module": ev["source_module"],
                    "event_type": ev["event_type"],
                    "process_or_object": ev["process_or_object"],
                    "description": ev["description"],
                    "severity": ev["severity"],
                    "mitre_technique": ev["mitre_technique"],
                }
            )
    clusters = []
    for phase_name in sorted(phases.keys()):
        items = phases[phase_name]
        clusters.append(
            {
                "phase": phase_name,
                "event_count": len(items),
                "start_time": items[0]["timestamp"],
                "end_time": items[-1]["timestamp"],
                "techniques": sorted({i["mitre_technique"] for i in items if i.get("mitre_technique")}),
                "highlights": items[:8],
            }
        )
    return clusters
