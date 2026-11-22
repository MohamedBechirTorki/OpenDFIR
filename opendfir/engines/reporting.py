"""Chapter 4 & 15: Automated Forensic Investigation Report Generator (HTML, Markdown, JSON)."""

import html
from typing import Any, Dict, List

from opendfir.config import REPORTS_DIR, ensure_directories
from opendfir.db import ForensicDatabase, utc_now_iso
from opendfir.engines.ai_assistant import prioritize_case_evidence
from opendfir.engines.timeline import build_correlated_attack_clusters


def generate_case_report(
    db: ForensicDatabase,
    case_id: str,
    report_format: str = "html",
    actor: str = "Mohamed Lefi",
) -> Dict[str, Any]:
    """Generate a complete court-admissible forensic investigation report in HTML, Markdown, or JSON."""
    ensure_directories()
    case = db.get_case(case_id)
    if not case:
        raise ValueError(f"Case '{case_id}' not found")

    real_id = case["id"]
    evidence = db.list_evidence(real_id)
    artifacts = db.list_artifacts(real_id)
    susp_artifacts = [a for a in artifacts if a["is_suspicious"]]
    memory = db.list_memory_findings(real_id)
    timeline = db.list_timeline_events(real_id)
    detections = db.list_threat_detections(real_id)
    audit_status = db.verify_audit_chain()
    prioritized_ev = prioritize_case_evidence(db, real_id)
    clusters = build_correlated_attack_clusters(timeline)
    generated_at = utc_now_iso()

    mitre_techniques = sorted(
        {
            t
            for t in (
                [a.get("mitre_technique") for a in artifacts]
                + [d.get("mitre_technique") for d in detections]
                + [e.get("mitre_technique") for e in timeline]
            )
            if t
        }
    )

    # Build Markdown content
    md_lines = [
        f"# OpenDFIR Forensic Investigation Report — {case['case_number']}",
        f"**Case Title:** {case['title']}  ",
        f"**Severity:** `{case['severity']}` | **Status:** `{case['status']}`  ",
        f"**Lead Investigator:** {case['assigned_investigator']}  ",
        f"**Generated At:** {generated_at}  ",
        f"**Chain-of-Custody Audit Integrity:** `{'VERIFIED (HASH CHAIN INTACT)' if audit_status['valid'] else 'ALERT: TAMPER DETECTED'}` (`{audit_status['head_hash'][:24]}...`)",
        "",
        "---",
        "",
        "## 1. Executive Summary",
        case["description"],
        "",
        f"- **Total Evidence Items Acquired:** {len(evidence)}",
        f"- **Total Forensic Artifacts Extracted:** {len(artifacts)} ({len(susp_artifacts)} flagged suspicious)",
        f"- **Memory Forensics Findings:** {len(memory)}",
        f"- **Timeline Events Correlated:** {len(timeline)}",
        f"- **Threat Intelligence / YARA / Sigma Detections:** {len(detections)}",
        f"- **MITRE ATT&CK Techniques Observed:** {', '.join(mitre_techniques) or 'None'}",
        "",
        "## 2. Cryptographic Evidence Chain of Custody",
        "| Evidence File | Type | Host | SHA-256 Digest | Size (Bytes) | Vault Encrypted | Integrity |",
        "| :--- | :--- | :--- | :--- | :---: | :---: | :---: |",
    ]
    for ev in evidence:
        md_lines.append(
            f"| `{ev['filename']}` | `{ev['evidence_type']}` | `{ev['source_host']}` | `{ev['sha256']}` | {ev['size_bytes']} | {'AES-Fernet' if ev['is_encrypted'] else 'No'} | **{ev['integrity_status']}** |"
        )

    md_lines.extend(
        [
            "",
            "## 3. Threat Intelligence, YARA & Sigma Detections",
            "| Engine | Rule / Signature | Severity | MITRE | Matched Indicator | Description |",
            "| :--- | :--- | :---: | :---: | :--- | :--- |",
        ]
    )
    for d in detections:
        md_lines.append(
            f"| **{d['engine_type']}** | `{d['rule_name']}` | `{d['severity']}` | `{d.get('mitre_technique') or 'N/A'}` | `{d['indicator_value'][:60]}` | {d['description']} |"
        )

    md_lines.extend(["", "## 4. Memory Forensics Highlights (Volatility / Memory Engine)"])
    for m in memory:
        md_lines.append(
            f"- **[{m['plugin_name']}] {m['process_name']} (PID {m['pid']})** [`{m['severity']}`]: {m['summary']}"
        )

    md_lines.extend(["", "## 5. Reconstructed Attack Timeline (High-Severity Events)"])
    for e in timeline:
        if e["severity"] in ("MEDIUM", "HIGH", "CRITICAL"):
            md_lines.append(
                f"- **`{e['timestamp']}`** [{e['source_module'].upper()} | `{e['severity']}` | `{e.get('mitre_technique') or '-'}`] **{e['process_or_object']}**: {e['description']}"
            )

    md_lines.extend(["", "## 6. Investigator Case Notes"])
    for n in case.get("notes", []):
        md_lines.append(f"- **[{n['created_at']}] {n['author']} ({n['note_type']})**: {n['content']}")

    markdown_report = "\n".join(md_lines)

    # Build Print-Ready Executive HTML Report
    ev_rows_html = "".join(
        f"<tr><td><code>{html.escape(e['filename'])}</code></td><td>{html.escape(e['evidence_type'])}</td>"
        f"<td>{html.escape(e['source_host'])}</td><td style='font-family:monospace;font-size:11px'>{e['sha256']}</td>"
        f"<td>{e['size_bytes']:,} B</td><td>{'AES-Fernet Sealed' if e['is_encrypted'] else 'Plain'}</td>"
        f"<td><span class='badge badge-ok'>{html.escape(e['integrity_status'])}</span></td></tr>"
        for e in evidence
    )
    det_rows_html = "".join(
        f"<tr><td><strong>{html.escape(d['engine_type'])}</strong></td><td>{html.escape(d['rule_name'])}</td>"
        f"<td><span class='badge badge-{d['severity'].lower()}'>{html.escape(d['severity'])}</span></td>"
        f"<td><code>{html.escape(d.get('mitre_technique') or 'N/A')}</code></td>"
        f"<td><code>{html.escape(d['indicator_value'][:70])}</code></td>"
        f"<td>{html.escape(d['description'])}</td></tr>"
        for d in detections
    )
    tl_rows_html = "".join(
        f"<tr><td style='white-space:nowrap;font-family:monospace'>{html.escape(e['timestamp'])}</td>"
        f"<td>{html.escape(e['source_module'].upper())}</td>"
        f"<td><span class='badge badge-{e['severity'].lower()}'>{html.escape(e['severity'])}</span></td>"
        f"<td><code>{html.escape(e.get('mitre_technique') or '-')}</code></td>"
        f"<td><strong>{html.escape(str(e['process_or_object']))}</strong>: {html.escape(e['description'])}</td></tr>"
        for e in timeline
        if e["severity"] in ("MEDIUM", "HIGH", "CRITICAL")
    )

    html_report = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>OpenDFIR Forensic Report - {html.escape(case['case_number'])}</title>
<style>
  body {{ font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif; background: #0b0f19; color: #e2e8f0; margin: 0; padding: 36px; }}
  .container {{ max-width: 1120px; margin: 0 auto; background: #111827; border: 1px solid #1f2937; border-radius: 12px; padding: 36px; }}
  h1 {{ color: #38bdf8; margin-top: 0; border-bottom: 2px solid #1e293b; padding-bottom: 12px; }}
  h2 {{ color: #93c5fd; margin-top: 28px; border-bottom: 1px solid #1f2937; padding-bottom: 6px; }}
  .meta-grid {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 16px; background: #1e293b; padding: 16px; border-radius: 8px; margin-bottom: 24px; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 12px; font-size: 13px; }}
  th, td {{ border: 1px solid #1f2937; padding: 10px; text-align: left; vertical-align: top; }}
  th {{ background: #1e293b; color: #38bdf8; }}
  .badge {{ padding: 2px 8px; border-radius: 4px; font-size: 11px; font-weight: 700; }}
  .badge-critical {{ background: #7f1d1d; color: #fecaca; }}
  .badge-high {{ background: #7c2d12; color: #fed7aa; }}
  .badge-medium {{ background: #713f12; color: #fef08a; }}
  .badge-info {{ background: #1e3a8a; color: #bfdbfe; }}
  .badge-ok {{ background: #065f46; color: #a7f3d0; }}
</style>
</head>
<body>
<div class="container">
  <h1>OpenDFIR Official Forensic Investigation Report</h1>
  <div class="meta-grid">
    <div><strong>Case Number:</strong> {html.escape(case['case_number'])}</div>
    <div><strong>Title:</strong> {html.escape(case['title'])}</div>
    <div><strong>Severity / Status:</strong> {html.escape(case['severity'])} / {html.escape(case['status'])}</div>
    <div><strong>Lead Investigator:</strong> {html.escape(case['assigned_investigator'])}</div>
    <div><strong>Generated UTC:</strong> {generated_at}</div>
    <div><strong>Audit Chain Hash:</strong> <code>{audit_status['head_hash'][:20]}...</code> ({'VALID' if audit_status['valid'] else 'INVALID'})</div>
  </div>
  <h2>1. Executive Incident Summary</h2>
  <p>{html.escape(case['description'])}</p>
  <p><strong>MITRE ATT&amp;CK Techniques Identified:</strong> <code>{', '.join(mitre_techniques)}</code></p>

  <h2>2. Cryptographic Evidence Chain of Custody</h2>
  <table>
    <thead><tr><th>Filename</th><th>Type</th><th>Host</th><th>SHA-256 Digest</th><th>Size</th><th>Encryption</th><th>Integrity</th></tr></thead>
    <tbody>{ev_rows_html}</tbody>
  </table>

  <h2>3. Threat Intelligence, YARA &amp; Sigma Detections ({len(detections)})</h2>
  <table>
    <thead><tr><th>Engine</th><th>Rule Name</th><th>Severity</th><th>MITRE</th><th>Matched Indicator</th><th>Forensic Context</th></tr></thead>
    <tbody>{det_rows_html}</tbody>
  </table>

  <h2>4. Correlated High-Severity Attack Timeline</h2>
  <table>
    <thead><tr><th>UTC Timestamp</th><th>Module</th><th>Severity</th><th>MITRE</th><th>Correlated Event Description</th></tr></thead>
    <tbody>{tl_rows_html}</tbody>
  </table>
</div>
</body>
</html>"""

    # Persist reports to disk
    md_path = REPORTS_DIR / f"{case['case_number']}_report.md"
    html_path = REPORTS_DIR / f"{case['case_number']}_report.html"
    md_path.write_text(markdown_report, encoding="utf-8")
    html_path.write_text(html_report, encoding="utf-8")

    db.log_audit(
        actor=actor,
        action="FORENSIC_REPORT_GENERATED",
        details={"case_number": case["case_number"], "format": report_format, "html_path": str(html_path)},
        case_id=real_id,
    )

    return {
        "case_id": real_id,
        "case_number": case["case_number"],
        "generated_at": generated_at,
        "audit_chain_verification": audit_status,
        "mitre_techniques": mitre_techniques,
        "attack_clusters": clusters,
        "evidence_prioritization": prioritized_ev,
        "markdown_report_path": str(md_path),
        "html_report_path": str(html_path),
        "markdown": markdown_report,
        "html": html_report if report_format == "html" else None,
    }
