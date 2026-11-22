---
name: opendfir-investigator
description: >-
  Autonomous Digital Forensics and Incident Response (DFIR) investigation skill for OpenDFIR.
  Activate when the user asks to investigate a security incident, triage forensic evidence
  (disk images, NTFS $MFT, browser history, Windows event logs, Registry, Prefetch, memory dumps,
  or network captures), reconstruct timelines, check chain-of-custody integrity, or generate
  forensic investigation reports using the OpenDFIR platform or MCP server.
---

# OpenDFIR Autonomous Incident Investigator Skill

Use this skill to conduct structured, court-admissible digital forensic investigations using the **OpenDFIR** platform and its **Model Context Protocol (MCP)** tools.

## Standard Forensic Investigation Workflow

### Phase 1: Case Initialization & Evidence Preservation
1. **Create or Select a Case**:
   - Call `opendfir_list_cases` or `opendfir_create_case` with incident metadata (title, severity, lead investigator).
2. **Acquire & Verify Evidence**:
   - Ingest evidence files via `opendfir_ingest_evidence`.
   - Always verify cryptographic integrity (`SHA-256`, `MD5`, `SHA-1`) and chain-of-custody audit hash chains via `opendfir_verify_evidence_integrity` before trusting derived findings.

### Phase 2: Multi-Source Artifact Extraction
Run `opendfir_run_forensic_pipeline` or query individual artifact domains with `opendfir_query_artifacts`:
- **File System (`filesystem`)**: Inspect NTFS `$MFT` records for deleted files (`is_deleted: true`), timestomping anomalies (`$STANDARD_INFORMATION` vs `$FILE_NAME` discrepancy), Alternate Data Streams (ADS), PE binary imports/entropy, and OLE macro streams.
- **Browser Forensics (`browser`)**: Examine Chrome, Firefox, and Edge `History`, `Downloads`, and `Cookies` around the initial compromise window to identify phishing lures or drive-by downloads.
- **Windows Artifacts (`windows`)**: Check Event Logs (`4624`, `4625`, `4688`, `4698`, `7045`, `4104`), Registry persistence (`Run`/`RunOnce`, `Services`, `USBSTOR`), Prefetch execution counts, and Scheduled Tasks.
- **Memory Forensics (`memory`)**: Call `opendfir_analyze_memory` to inspect process trees (`pslist`/`pstree`), identify suspicious parent-child relationships (e.g., `WINWORD.EXE -> powershell.exe`), active C2 network sockets (`netscan`), and injected RWX memory regions (`malfind`).

### Phase 3: Timeline Reconstruction & Threat Intelligence Correlation
1. **Reconstruct Super-Timeline**:
   - Call `opendfir_reconstruct_timeline` to correlate file, browser, registry, event log, memory, and network events chronologically.
2. **Scan IOCs, YARA, and Sigma Rules**:
   - Call `opendfir_scan_threat_intel` to evaluate all artifacts against known malicious hashes, C2 IPs/domains, YARA signatures, and Sigma detection rules.
3. **Natural Language Synthesis**:
   - Use `opendfir_ask_ai_assistant` for targeted timeline questions (e.g., *"Show suspicious activity before ransomware execution"*).

### Phase 4: Executive & Technical Reporting
- Generate a comprehensive forensic report via `opendfir_generate_report` containing executive summary, chain-of-custody verification, MITRE ATT&CK attack path, key artifacts, IOC matches, and remediation recommendations.

## CLI / Local Execution Reference
- Start the OpenDFIR Web Dashboard & API Server:
  `python3 -m opendfir.api --port 8080`
- Run the OpenDFIR MCP Server (Stdio mode):
  `python3 -m opendfir.mcp_server`
- Seed realistic forensic evidence ("Operation Nightfall Ransomware"):
  `python3 -m opendfir.seed_demo`
