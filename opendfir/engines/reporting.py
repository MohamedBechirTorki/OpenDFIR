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
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600&display=swap" rel="stylesheet">
<style>
  body {{ font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif; background: #090b10; color: #f3f5f8; margin: 0; padding: 32px; font-size: 13px; line-height: 1.5; }}
  .container {{ max-width: 1140px; margin: 0 auto; background: #131722; border: 1px solid #1c2230; border-radius: 8px; padding: 32px; box-shadow: 0 4px 20px rgba(0,0,0,0.5); }}
  .header-band {{ display: flex; align-items: center; justify-content: space-between; border-bottom: 1px solid #232b3d; padding-bottom: 16px; margin-bottom: 20px; }}
  h1 {{ color: #ffffff; margin: 0; font-size: 20px; font-weight: 700; letter-spacing: -0.01em; }}
  .header-tag {{ font-family: 'JetBrains Mono', monospace; font-size: 11px; background: rgba(59, 130, 246, 0.12); color: #93c5fd; border: 1px solid rgba(59, 130, 246, 0.3); padding: 3px 8px; border-radius: 4px; }}
  h2 {{ color: #ffffff; margin-top: 24px; margin-bottom: 10px; font-size: 14px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.05em; border-bottom: 1px solid #1c2230; padding-bottom: 6px; }}
  .meta-grid {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px; background: #0e121a; padding: 14px 16px; border: 1px solid #1c2230; border-radius: 6px; margin-bottom: 20px; font-size: 12px; }}
  .meta-item strong {{ color: #9ea8b9; font-size: 11px; text-transform: uppercase; display: block; margin-bottom: 2px; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 12px; background: #10141d; border: 1px solid #1c2230; border-radius: 6px; overflow: hidden; }}
  th, td {{ border-bottom: 1px solid #1c2230; padding: 8px 12px; text-align: left; vertical-align: middle; }}
  th {{ background: #0a0d14; color: #9ea8b9; font-size: 10.5px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.05em; }}
  td {{ color: #f3f5f8; }}
  tr:last-child td {{ border-bottom: none; }}
  .badge {{ padding: 2px 6px; border-radius: 4px; font-size: 10px; font-weight: 700; font-family: 'JetBrains Mono', monospace; letter-spacing: 0.03em; text-transform: uppercase; }}
  .badge-critical {{ background: rgba(225, 29, 72, 0.12); color: #fb7185; border: 1px solid rgba(225, 29, 72, 0.35); }}
  .badge-high {{ background: rgba(234, 88, 12, 0.12); color: #fb923c; border: 1px solid rgba(234, 88, 12, 0.35); }}
  .badge-medium {{ background: rgba(217, 119, 6, 0.12); color: #fcd34d; border: 1px solid rgba(217, 119, 6, 0.35); }}
  .badge-info {{ background: rgba(59, 130, 246, 0.10); color: #93c5fd; border: 1px solid rgba(59, 130, 246, 0.30); }}
  .badge-ok {{ background: rgba(16, 185, 129, 0.10); color: #34d399; border: 1px solid rgba(16, 185, 129, 0.32); }}
  code {{ font-family: 'JetBrains Mono', monospace; font-size: 11px; }}
  @media print {{
    body {{ background: #ffffff; color: #000000; padding: 0; }}
    .container {{ border: none; box-shadow: none; background: #ffffff; padding: 0; }}
    table, th, td {{ border-color: #cccccc; color: #000000; background: transparent; }}
  }}
</style>
</head>
<body>
<div class="container">
  <div class="header-band">
    <h1>OpenDFIR Forensic Investigation Report</h1>
    <span class="header-tag">{html.escape(case['case_number'])}</span>
  </div>
  <div class="meta-grid">
    <div class="meta-item"><strong>Title</strong> {html.escape(case['title'])}</div>
    <div class="meta-item"><strong>Classification</strong> {html.escape(case['severity'])} / {html.escape(case['status'])}</div>
    <div class="meta-item"><strong>Investigator</strong> {html.escape(case['assigned_investigator'])}</div>
    <div class="meta-item"><strong>Generated UTC</strong> <code>{generated_at}</code></div>
    <div class="meta-item"><strong>Audit Chain Verification</strong> <span class="badge badge-ok">{'VERIFIED' if audit_status['valid'] else 'INVALID'}</span></div>
    <div class="meta-item"><strong>Head Hash</strong> <code>{audit_status['head_hash'][:18]}...</code></div>
  </div>
  <h2>1. Incident Narrative &amp; Findings</h2>
  <p style="color:#9ea8b9;line-height:1.6;margin:0 0 16px;">{html.escape(case['description'])}</p>
  <p style="font-size:12px;"><strong>MITRE ATT&amp;CK Tactics &amp; Techniques:</strong> <code>{', '.join(mitre_techniques)}</code></p>

  <h2>2. Evidence Chain of Custody &amp; Integrity</h2>
  <table>
    <thead><tr><th>Target File</th><th>Type</th><th>Host</th><th>SHA-256 Digest</th><th>Size</th><th>Vault Sealing</th><th>Integrity</th></tr></thead>
    <tbody>{ev_rows_html}</tbody>
  </table>

  <h2>3. Correlated Threat Detections ({len(detections)})</h2>
  <table>
    <thead><tr><th>Engine</th><th>Rule Name</th><th>Severity</th><th>MITRE</th><th>Matched Indicator</th><th>Forensic Context</th></tr></thead>
    <tbody>{det_rows_html}</tbody>
  </table>

  <h2>4. High-Severity Attack Progression Timeline</h2>
  <table>
    <thead><tr><th>UTC Timestamp</th><th>Engine</th><th>Severity</th><th>MITRE</th><th>Adversary Activity Narrative</th></tr></thead>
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
