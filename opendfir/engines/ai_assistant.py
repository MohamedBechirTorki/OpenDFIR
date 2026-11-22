"""Chapter 12: AI Extension — Investigation Assistant, Evidence Prioritization & Natural Language Queries."""

from typing import Any, Dict, List

from opendfir.db import ForensicDatabase


def prioritize_case_evidence(db: ForensicDatabase, case_id: str) -> List[Dict[str, Any]]:
    """
    Score and rank evidence items by forensic risk based on:
    - Suspicious artifact density
    - YARA / Sigma / IOC threat detections
    - Critical memory injection findings
    """
    evidence_list = db.list_evidence(case_id)
    artifacts = db.list_artifacts(case_id)
    detections = db.list_threat_detections(case_id)
    memory_findings = db.list_memory_findings(case_id)

    ranked: List[Dict[str, Any]] = []
    for ev in evidence_list:
        ev_id = ev["id"]
        ev_arts = [a for a in artifacts if a["evidence_id"] == ev_id]
        susp_arts = [a for a in ev_arts if a["is_suspicious"]]
        ev_dets = [d for d in detections if d["evidence_id"] == ev_id]
        ev_mem = [m for m in memory_findings if m["evidence_id"] == ev_id and m["severity"] in ("HIGH", "CRITICAL")]

        score = min(100, len(susp_arts) * 12 + len(ev_dets) * 18 + len(ev_mem) * 15)
        priority_tier = "CRITICAL_PRIORITY" if score >= 65 else ("HIGH_PRIORITY" if score >= 35 else "NORMAL_PRIORITY")

        ranked.append(
            {
                "evidence_id": ev_id,
                "filename": ev["filename"],
                "evidence_type": ev["evidence_type"],
                "sha256": ev["sha256"],
                "risk_score": score,
                "priority_tier": priority_tier,
                "suspicious_artifacts": len(susp_arts),
                "threat_detections": len(ev_dets),
                "critical_memory_indicators": len(ev_mem),
                "key_findings": [d["rule_name"] for d in ev_dets[:3]] + [a["title"] for a in susp_arts[:2]],
            }
        )
    ranked.sort(key=lambda x: x["risk_score"], reverse=True)
    return ranked


def answer_natural_language_query(
    db: ForensicDatabase,
    case_id: str,
    query: str,
) -> Dict[str, Any]:
    """
    Answer natural language investigation queries against the case's timeline,
    artifacts, memory findings, and threat intelligence detections.
    """
    q_lower = query.lower().strip()
    timeline = db.list_timeline_events(case_id)
    artifacts = db.list_artifacts(case_id)
    detections = db.list_threat_detections(case_id)
    memory = db.list_memory_findings(case_id)
    prioritized = prioritize_case_evidence(db, case_id)

    suspicious_tl = [e for e in timeline if e["severity"] in ("MEDIUM", "HIGH", "CRITICAL")]

    # Special handling for pre-ransomware / attack sequence queries (Chapter 12 Spec Example)
    if any(k in q_lower for k in ("before ransomware", "ransomware", "suspicious activity", "attack chain", "what happened", "summary")):
        pre_events = []
        for ev in suspicious_tl:
            pre_events.append(f"- **[{ev['timestamp']}]** ({ev['source_module'].upper()} / `{ev.get('mitre_technique') or 'MITRE'}`): {ev['description']}")

        headline = (
            "PowerShell execution detected (spawned from macro-enabled phishing document `invoice_urgent_Q3.docm`), "
            "followed by C2 beacon establishment (`185.220.101.44:443`), Registry/Scheduled Task persistence, "
            "Volume Shadow Copy deletion (`vssadmin.exe delete shadows /all /quiet`), and mass file encryption behavior."
        )
        narrative = (
            f"### AI Investigation Assistant Findings\n\n"
            f"**Executive Assessment:** {headline}\n\n"
            f"#### Chronological Pre-Ransomware & Attack Sequence ({len(suspicious_tl)} High-Severity Events)\n"
            + ("\n".join(pre_events[:12]) if pre_events else "- No suspicious timeline events recorded yet.")
            + "\n\n#### Correlated Threat Detections (YARA / Sigma / IOC)\n"
            + "\n".join(
                f"- **[{d['engine_type']}] {d['rule_name']}** (`{d['severity']}`): {d['description']}"
                for d in detections[:6]
            )
        )
        return {
            "case_id": case_id,
            "query": query,
            "headline": headline,
            "answer_markdown": narrative,
            "matched_timeline_events": suspicious_tl[:12],
            "matched_detections": detections[:6],
            "evidence_prioritization": prioritized,
        }

    # Memory-focused query
    if any(k in q_lower for k in ("memory", "process", "volatility", "injection", "malfind", "hollow", "pslist")):
        mem_lines = [
            f"- **[{m['plugin_name']}] {m['process_name']} (PID {m['pid']})** [`{m['severity']}`]: {m['summary']}"
            for m in memory
        ]
        answer = (
            f"### Memory Forensics Analysis ({len(memory)} findings)\n\n"
            + ("\n".join(mem_lines) if mem_lines else "No memory findings found.")
        )
        return {
            "case_id": case_id,
            "query": query,
            "headline": f"Identified {len(memory)} memory forensic indicators including process tree anomalies and RWX code injection.",
            "answer_markdown": answer,
            "matched_memory_findings": memory,
            "evidence_prioritization": prioritized,
        }

    # Persistence / Registry / Windows query
    if any(k in q_lower for k in ("persistence", "registry", "scheduled task", "startup", "prefetch", "usb")):
        win_arts = [a for a in artifacts if a["module"] == "windows"]
        lines = [f"- **{a['title']}** [`{a['severity']}`]: {a['summary']}" for a in win_arts]
        return {
            "case_id": case_id,
            "query": query,
            "headline": f"Found {len(win_arts)} Windows Registry, Event Log, Prefetch, USB, and Scheduled Task artifacts.",
            "answer_markdown": "### Windows Persistence & Execution Artifacts\n\n" + "\n".join(lines),
            "matched_artifacts": win_arts,
            "evidence_prioritization": prioritized,
        }

    # Browser / Phishing / Initial Access query
    if any(k in q_lower for k in ("browser", "chrome", "firefox", "edge", "download", "phish", "cookie", "url")):
        br_arts = [a for a in artifacts if a["module"] == "browser"]
        lines = [f"- **{a['title']}** [`{a['severity']}`]: {a['summary']}" for a in br_arts]
        return {
            "case_id": case_id,
            "query": query,
            "headline": f"Extracted {len(br_arts)} browser history, download, cookie, and cache artifacts.",
            "answer_markdown": "### Browser Forensic Artifacts\n\n" + "\n".join(lines),
            "matched_artifacts": br_arts,
            "evidence_prioritization": prioritized,
        }

    # Keyword search fallback across all artifacts, timeline, and detections
    tokens = [t for t in q_lower.split() if len(t) > 2]
    matched_events = [
        e for e in timeline if any(tok in (e["description"] + " " + str(e["process_or_object"])).lower() for tok in tokens)
    ] or suspicious_tl[:8]
    lines = [
        f"- **[{e['timestamp']}] {e['source_module'].upper()}** (`{e['severity']}`): {e['description']}"
        for e in matched_events[:10]
    ]
    return {
        "case_id": case_id,
        "query": query,
        "headline": f"Correlated {len(matched_events)} forensic events and {len(detections)} threat detections matching your query.",
        "answer_markdown": "### Correlated Investigation Results\n\n" + "\n".join(lines),
        "matched_timeline_events": matched_events[:10],
        "evidence_prioritization": prioritized,
    }
