# OpenDFIR Workspace Rules & Architecture Guide

OpenDFIR is a production-grade open-source Digital Forensics and Incident Response (DFIR) platform.

## Key Commands
- **Run API & Web UI**: `python3 -m opendfir.api --port 8080`
- **Run MCP Server (Stdio)**: `python3 -m opendfir.mcp_server`
- **Seed Demo Forensic Investigation**: `python3 -m opendfir.seed_demo`
- **Run Full Test Suite**: `python3 -m unittest discover -s tests -v`

## Forensic Integrity Guidelines
- Never mutate raw ingested evidence files inside `data/vault/`.
- Every case or evidence operation must record a cryptographic hash-chained entry in `audit_logs`.
- Preserve UTC ISO-8601 timestamps across all timeline correlations.
