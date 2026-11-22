# OpenDFIR — Open Source Digital Forensics Investigation Platform & MCP Server

**Author Specification:** Mohamed Lefi (`thisishama@gmail.com`)  
**Version:** 1.0.0 (Production Grade Implementation)

OpenDFIR is an automated Digital Forensics and Incident Response (DFIR) platform that unifies cryptographic evidence preservation, multi-source forensic artifact extraction, Volatility-compatible memory forensics, super-timeline correlation, YARA/Sigma/IOC threat intelligence, an AI Investigation Assistant, and a full **Model Context Protocol (MCP) Server**.

---

## Architecture & Modules Implemented

1. **Case Management & Cryptographic Evidence Vault (Chapters 5 & 11)**
   - Case creation, investigator assignment, status tracking (`OPEN`, `IN_PROGRESS`, `CONTAINED`, `CLOSED`), and analyst notes.
   - Automatic **SHA-256, SHA-1, and MD5** digest calculation on evidence intake.
   - **AES-128-CBC + HMAC-SHA256 (`Fernet`)** encryption at rest inside `data/vault/`.
   - **Tamper-Evident Cryptographic Hash-Chained Audit Log**: Every action records `entry_hash = SHA256(prev_hash | timestamp | actor | role | action | details)`.
   - **RBAC & JWT Authentication**: `ADMIN`, `LEAD_INVESTIGATOR`, `ANALYST`, and `READ_ONLY` permission matrices.

2. **Forensic Analysis Modules (Chapter 6)**
   - **6.1 File System Analysis (`opendfir/extractors/filesystem.py`)**:
     - Binary **NTFS `$MFT` 1024-byte `FILE` record parser**: recovers deleted files (`flags == 0x00`), detects **Timestomping** (`$STANDARD_INFORMATION` vs `$FILE_NAME` discrepancy), and extracts **Alternate Data Streams (ADS)**.
     - **EXT4 & FAT32** deleted/hidden object inspection, Shannon entropy calculation, and **Windows PE (`pefile`)** & **Office Macro (`olefile`)** binary analysis.
   - **6.2 Browser Artifact Analysis (`opendfir/extractors/browser.py`)**:
     - Native SQLite & JSON parser for **Google Chrome**, **Mozilla Firefox**, and **Microsoft Edge** (`History`, `Downloads`, `Cookies`, and `Cache` with WebKit & PRTime microsecond epoch conversion).
   - **6.3 Windows Artifact Analysis (`opendfir/extractors/windows.py`)**:
     - Binary **Windows Prefetch (`.pf` `SCCA` header)** parser (run count, prefetch hash, last execution FILETIME).
     - **Registry** persistence (`Run`, `RunOnce`, `Services`), **Windows Event Logs** (`4624`, `4625`, `4688`, `4698`, `7045`, `4104`, `1102`), **USB History (`USBSTOR`)**, **Startup Programs**, and **Scheduled Tasks**.
   - **Network Capture Analysis (`opendfir/extractors/network.py`)**:
     - Binary **`libpcap` (`.pcap`)** Ethernet/IPv4/TCP/UDP packet parser and NetFlow analyzer.

3. **Memory Forensics Engine (Chapter 7 — `opendfir/extractors/memory.py`)**
   - Volatility 3 CLI bridge + built-in memory dump analyzer supporting:
     - `windows.pstree` / `pslist` (process enumeration & parent-child anomaly detection like `WINWORD.EXE -> powershell.exe`)
     - `windows.netscan` (active C2 socket identification)
     - `windows.ldrmodules` (unlinked/reflective DLL detection)
     - `windows.malfind` (`PAGE_EXECUTE_READWRITE` injected code & MZ headers)
     - Physical memory string & IOC carving.

4. **Super-Timeline Reconstruction Engine (Chapter 8 — `opendfir/engines/timeline.py`)**
   - Correlates File, Browser, Event Log, Registry, Prefetch, Memory, and Network timestamps into a chronological super-timeline and clusters events into **MITRE ATT&CK Kill-Chain Phases**.

5. **Threat Intelligence, YARA & Sigma Engine (Chapter 9 — `opendfir/engines/threat_intel.py`)**
   - Built-in **IOC Reputation Feed** (SHA-256 hashes, C2 IPv4 nodes, phishing/exfiltration domains).
   - Built-in **YARA Rule Compiler & Scanner** (`opendfir/rules/yara/forensic_rules.yar` + live custom YARA editor).
   - Built-in **Sigma YAML Rule Engine** (`opendfir/rules/sigma/windows_forensics.yml` + live custom Sigma YAML editor).

6. **AI Investigation Assistant & Model Context Protocol (MCP) Server (Chapter 12 — `opendfir/mcp_server.py`)**
   - **14 MCP Tools**, **5 MCP Resources**, and **2 Guided Forensic Prompts** accessible via **Stdio (`python3 -m opendfir.mcp_server`)** and **Streamable HTTP (`POST /mcp`)**.
   - **Custom Antigravity Workspace Skills**:
     - `.agents/skills/opendfir-investigator/SKILL.md`
     - `.agents/skills/opendfir-detection-engineer/SKILL.md`

---

## Quick Start

```bash
# 1. Seed the flagship "Operation Nightfall" ransomware investigation case
python3 -m opendfir.seed_demo

# 2. Launch the OpenDFIR Web Investigation Dashboard & Streamable HTTP MCP Server
python3 -m opendfir.api --host 127.0.0.1 --port 8080

# 3. Run the MCP Server over Stdio (for Antigravity / Claude Desktop / Cursor)
python3 -m opendfir.mcp_server

# 4. Run the full Unit, Integration, Security, Forensic Validation & MCP Test Suite
python3 -m unittest discover -s tests -v
```
