"""OpenDFIR Model Context Protocol (MCP) Server — Stdio & Streamable HTTP JSON-RPC 2.0."""

import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from opendfir import __version__
from opendfir.db import ForensicDatabase
from opendfir.engines.ai_assistant import answer_natural_language_query, prioritize_case_evidence
from opendfir.engines.pipeline import (
    ingest_and_analyze_evidence,
    run_evidence_extraction,
    verify_evidence_integrity,
)
from opendfir.engines.reporting import generate_case_report
from opendfir.engines.threat_intel import (
    KNOWN_IOC_FEED,
    load_builtin_sigma_rules,
    load_builtin_yara_rules,
    scan_case_threat_intelligence,
)
from opendfir.engines.timeline import reconstruct_case_timeline


MCP_TOOLS: List[Dict[str, Any]] = [
    {
        "name": "opendfir_list_cases",
        "description": "List all digital forensics investigation cases in OpenDFIR with artifact, timeline, memory, and detection counts.",
        "inputSchema": {
            "type": "object",
            "properties": {},
        },
    },
    {
        "name": "opendfir_create_case",
        "description": "Create a new forensic investigation case with investigator assignment and severity.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "title": {"type": "string", "description": "Case title"},
                "description": {"type": "string", "description": "Incident background and scope"},
                "assigned_investigator": {"type": "string", "description": "Lead investigator name"},
                "severity": {"type": "string", "enum": ["LOW", "MEDIUM", "HIGH", "CRITICAL"]},
                "tags": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["title", "description"],
        },
    },
    {
        "name": "opendfir_get_case_summary",
        "description": "Get comprehensive case details, evidence items, prioritized risk scores, and investigator notes.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "case_id": {"type": "string", "description": "Case ID or Case Number (e.g. DFIR-2026-0101)"},
            },
            "required": ["case_id"],
        },
    },
    {
        "name": "opendfir_add_case_note",
        "description": "Append an investigator note or finding to a case file.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "case_id": {"type": "string"},
                "author": {"type": "string"},
                "content": {"type": "string"},
                "note_type": {"type": "string", "enum": ["INVESTIGATION", "FINDING", "CONTAINMENT", "EVIDENCE"]},
            },
            "required": ["case_id", "content"],
        },
    },
    {
        "name": "opendfir_ingest_evidence",
        "description": "Acquire a file into the OpenDFIR Evidence Vault (computing SHA-256/SHA-1/MD5, AES-Fernet encryption, and running automated artifact extraction).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "case_id": {"type": "string"},
                "file_path": {"type": "string", "description": "Path to evidence file on disk"},
                "evidence_type": {
                    "type": "string",
                    "enum": ["disk_image", "memory_dump", "log_file", "network_capture", "browser_profile", "individual_file"],
                },
                "source_host": {"type": "string"},
                "acquired_by": {"type": "string"},
            },
            "required": ["case_id", "file_path"],
        },
    },
    {
        "name": "opendfir_verify_evidence_integrity",
        "description": "Cryptographically verify evidence SHA-256 digests, decrypt and verify the AES-Fernet vault replica, and validate the tamper-evident audit hash chain.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "case_id": {"type": "string", "description": "Verify all evidence in this case"},
                "evidence_id": {"type": "string", "description": "Optional specific evidence ID"},
            },
            "required": ["case_id"],
        },
    },
    {
        "name": "opendfir_query_artifacts",
        "description": "Query extracted forensic artifacts across filesystem (NTFS $MFT, FAT32, EXT4, PE), browser (Chrome, Firefox, Edge), windows (Registry, Event Logs, Prefetch, USB, Tasks), memory, and network modules.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "case_id": {"type": "string"},
                "module": {
                    "type": "string",
                    "enum": ["all", "filesystem", "browser", "windows", "memory", "network"],
                },
                "suspicious_only": {"type": "boolean"},
                "search": {"type": "string"},
            },
            "required": ["case_id"],
        },
    },
    {
        "name": "opendfir_analyze_memory",
        "description": "Retrieve Memory Forensics findings (Volatility pslist/pstree process anomalies, netscan C2 sockets, ldrmodules unlinked DLLs, and malfind RWX injected code regions).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "case_id": {"type": "string"},
                "finding_type": {
                    "type": "string",
                    "enum": ["process_enumeration", "network_connection", "loaded_module", "malware_indicator"],
                },
            },
            "required": ["case_id"],
        },
    },
    {
        "name": "opendfir_reconstruct_timeline",
        "description": "Reconstruct and query the chronological Super-Timeline correlating file, browser, registry, event log, memory, and network activity mapped to MITRE ATT&CK phases.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "case_id": {"type": "string"},
                "suspicious_only": {"type": "boolean"},
                "search": {"type": "string"},
            },
            "required": ["case_id"],
        },
    },
    {
        "name": "opendfir_scan_threat_intel",
        "description": "Run the Threat Intelligence Engine across a case: checks Hash/IP/Domain IOC reputation, evaluates built-in YARA rules, and evaluates built-in Sigma YAML rules.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "case_id": {"type": "string"},
            },
            "required": ["case_id"],
        },
    },
    {
        "name": "opendfir_evaluate_yara_rule",
        "description": "Compile and scan a custom YARA rule against all evidence files and memory dumps in a case.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "case_id": {"type": "string"},
                "yara_rule": {"type": "string", "description": "Full YARA rule definition"},
            },
            "required": ["case_id", "yara_rule"],
        },
    },
    {
        "name": "opendfir_evaluate_sigma_rule",
        "description": "Compile and evaluate a custom Sigma YAML rule against all extracted Windows Event Logs, Registry, File System, and Process artifacts in a case.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "case_id": {"type": "string"},
                "sigma_yaml": {"type": "string", "description": "Sigma YAML rule definition"},
            },
            "required": ["case_id", "sigma_yaml"],
        },
    },
    {
        "name": "opendfir_ask_ai_assistant",
        "description": "Ask the OpenDFIR AI Investigation Assistant a natural language question about the case (e.g. 'Show suspicious activity before ransomware execution').",
        "inputSchema": {
            "type": "object",
            "properties": {
                "case_id": {"type": "string"},
                "query": {"type": "string"},
            },
            "required": ["case_id", "query"],
        },
    },
    {
        "name": "opendfir_generate_report",
        "description": "Generate an executive & technical forensic investigation report (Markdown and HTML) with cryptographic chain-of-custody verification.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "case_id": {"type": "string"},
                "format": {"type": "string", "enum": ["markdown", "html"]},
            },
            "required": ["case_id"],
        },
    },
]

MCP_RESOURCES: List[Dict[str, Any]] = [
    {
        "uri": "opendfir://cases",
        "name": "OpenDFIR Active Forensic Cases",
        "description": "List of all forensic cases and summary statistics",
        "mimeType": "application/json",
    },
    {
        "uri": "opendfir://audit-chain",
        "name": "Cryptographic Chain-of-Custody Audit Verification",
        "description": "Tamper-evident SHA-256 hash chain verification status and recent audit trail",
        "mimeType": "application/json",
    },
    {
        "uri": "opendfir://threat-intel/iocs",
        "name": "OpenDFIR Threat Intelligence IOC Feed",
        "description": "Known malicious SHA-256 hashes, C2 IPv4 addresses, and phishing/exfiltration domains",
        "mimeType": "application/json",
    },
    {
        "uri": "opendfir://rules/yara",
        "name": "OpenDFIR Built-in YARA Signatures",
        "description": "Loaded YARA rules for malware, ransomware, and memory beacon detection",
        "mimeType": "application/json",
    },
    {
        "uri": "opendfir://rules/sigma",
        "name": "OpenDFIR Built-in Sigma Detection Rules",
        "description": "Loaded Sigma YAML rules for Windows Event Logs, Registry, and File System anomalies",
        "mimeType": "application/json",
    },
]

MCP_PROMPTS: List[Dict[str, Any]] = [
    {
        "name": "investigate_ransomware_incident",
        "description": "Full autonomous DFIR workflow to investigate a ransomware intrusion from initial access to encryption.",
        "arguments": [
            {"name": "case_id", "description": "Case ID to investigate", "required": True},
        ],
    },
    {
        "name": "triage_memory_and_timeline",
        "description": "Correlate Volatility memory findings (pslist, netscan, malfind) against NTFS $MFT and Windows Event Log timelines.",
        "arguments": [
            {"name": "case_id", "description": "Case ID to triage", "required": True},
        ],
    },
]


class OpenDFIRMCPServer:
    """Implements the Model Context Protocol (MCP) over JSON-RPC 2.0 for OpenDFIR."""

    def __init__(self, db: Optional[ForensicDatabase] = None) -> None:
        self.db = db or ForensicDatabase()

    def _resolve_case_id(self, case_id_or_number: str) -> str:
        c = self.db.get_case(case_id_or_number)
        if not c:
            raise ValueError(f"Case '{case_id_or_number}' not found")
        return c["id"]

    def execute_tool(self, name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
        """Dispatch an MCP tool call and return a structured dictionary."""
        if name == "opendfir_list_cases":
            return {"cases": self.db.list_cases()}

        if name == "opendfir_create_case":
            case = self.db.create_case(
                title=arguments["title"],
                description=arguments["description"],
                assigned_investigator=arguments.get("assigned_investigator", "Mohamed Lefi"),
                severity=arguments.get("severity", "CRITICAL"),
                tags=arguments.get("tags", ["DFIR", "MCP"]),
                actor="MCP_Agent",
            )
            return {"case": case}

        if name == "opendfir_get_case_summary":
            cid = self._resolve_case_id(arguments["case_id"])
            case = self.db.get_case(cid)
            evidence = self.db.list_evidence(cid)
            prioritized = prioritize_case_evidence(self.db, cid)
            return {
                "case": case,
                "evidence": evidence,
                "evidence_prioritization": prioritized,
            }

        if name == "opendfir_add_case_note":
            cid = self._resolve_case_id(arguments["case_id"])
            note = self.db.add_case_note(
                case_id=cid,
                author=arguments.get("author", "MCP Forensic Agent"),
                content=arguments["content"],
                note_type=arguments.get("note_type", "FINDING"),
            )
            return {"note": note}

        if name == "opendfir_ingest_evidence":
            cid = self._resolve_case_id(arguments["case_id"])
            fpath = Path(arguments["file_path"])
            res = ingest_and_analyze_evidence(
                db=self.db,
                case_id=cid,
                source_path=fpath,
                filename=fpath.name,
                evidence_type=arguments.get("evidence_type"),
                source_host=arguments.get("source_host", "WS-FINANCE-04"),
                acquired_by=arguments.get("acquired_by", "MCP Forensic Agent"),
            )
            return res

        if name == "opendfir_verify_evidence_integrity":
            cid = self._resolve_case_id(arguments["case_id"])
            ev_id = arguments.get("evidence_id")
            verifications = []
            if ev_id:
                verifications.append(verify_evidence_integrity(self.db, ev_id, actor="MCP Forensic Agent"))
            else:
                for ev in self.db.list_evidence(cid):
                    verifications.append(verify_evidence_integrity(self.db, ev["id"], actor="MCP Forensic Agent"))
            audit_chain = self.db.verify_audit_chain()
            return {
                "case_id": cid,
                "evidence_verifications": verifications,
                "audit_chain_integrity": audit_chain,
            }

        if name == "opendfir_query_artifacts":
            cid = self._resolve_case_id(arguments["case_id"])
            arts = self.db.list_artifacts(
                case_id=cid,
                module=arguments.get("module"),
                suspicious_only=bool(arguments.get("suspicious_only", False)),
                search=arguments.get("search"),
            )
            return {"case_id": cid, "count": len(arts), "artifacts": arts}

        if name == "opendfir_analyze_memory":
            cid = self._resolve_case_id(arguments["case_id"])
            findings = self.db.list_memory_findings(
                case_id=cid,
                finding_type=arguments.get("finding_type"),
            )
            return {"case_id": cid, "count": len(findings), "memory_findings": findings}

        if name == "opendfir_reconstruct_timeline":
            cid = self._resolve_case_id(arguments["case_id"])
            reconstructed = reconstruct_case_timeline(self.db, cid, actor="MCP Forensic Agent")
            events = reconstructed["events"]
            if arguments.get("suspicious_only"):
                events = [e for e in events if e["severity"] in ("MEDIUM", "HIGH", "CRITICAL")]
            if arguments.get("search"):
                q = arguments["search"].lower()
                events = [e for e in events if q in e["description"].lower() or q in str(e["process_or_object"]).lower()]
            return {
                "case_id": cid,
                "total_events": reconstructed["total_events"],
                "filtered_count": len(events),
                "attack_clusters": reconstructed["attack_clusters"],
                "events": events,
            }

        if name == "opendfir_scan_threat_intel":
            cid = self._resolve_case_id(arguments["case_id"])
            return scan_case_threat_intelligence(self.db, cid, actor="MCP Forensic Agent")

        if name == "opendfir_evaluate_yara_rule":
            cid = self._resolve_case_id(arguments["case_id"])
            return scan_case_threat_intelligence(
                self.db,
                cid,
                custom_yara_text=arguments["yara_rule"],
                actor="MCP Detection Engineer",
            )

        if name == "opendfir_evaluate_sigma_rule":
            cid = self._resolve_case_id(arguments["case_id"])
            return scan_case_threat_intelligence(
                self.db,
                cid,
                custom_sigma_yaml=arguments["sigma_yaml"],
                actor="MCP Detection Engineer",
            )

        if name == "opendfir_ask_ai_assistant":
            cid = self._resolve_case_id(arguments["case_id"])
            return answer_natural_language_query(self.db, cid, arguments["query"])

        if name == "opendfir_generate_report":
            cid = self._resolve_case_id(arguments["case_id"])
            fmt = arguments.get("format", "markdown")
            rep = generate_case_report(self.db, cid, report_format=fmt, actor="MCP Forensic Agent")
            return {
                "case_id": cid,
                "case_number": rep["case_number"],
                "generated_at": rep["generated_at"],
                "markdown_report_path": rep["markdown_report_path"],
                "html_report_path": rep["html_report_path"],
                "audit_chain_verification": rep["audit_chain_verification"],
                "mitre_techniques": rep["mitre_techniques"],
                "report_markdown": rep["markdown"],
            }

        raise ValueError(f"Unknown MCP tool: {name}")

    def read_resource(self, uri: str) -> Dict[str, Any]:
        if uri == "opendfir://cases":
            payload = self.db.list_cases()
        elif uri == "opendfir://audit-chain":
            payload = {
                "verification": self.db.verify_audit_chain(),
                "recent_logs": self.db.list_audit_logs(limit=25),
            }
        elif uri == "opendfir://threat-intel/iocs":
            payload = KNOWN_IOC_FEED
        elif uri == "opendfir://rules/yara":
            payload = [
                {"name": r["name"], "meta": r["meta"], "condition": r["condition"]}
                for r in load_builtin_yara_rules()
            ]
        elif uri == "opendfir://rules/sigma":
            payload = load_builtin_sigma_rules()
        else:
            raise ValueError(f"Unknown resource URI: {uri}")
        return {
            "contents": [
                {
                    "uri": uri,
                    "mimeType": "application/json",
                    "text": json.dumps(payload, indent=2),
                }
            ]
        }

    def get_prompt(self, name: str, arguments: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        args = arguments or {}
        cid = args.get("case_id", "DFIR-2026-0101")
        if name == "investigate_ransomware_incident":
            text = (
                f"Perform a comprehensive ransomware forensic investigation on OpenDFIR case '{cid}':\n"
                f"1. Call `opendfir_verify_evidence_integrity` for case '{cid}' to confirm SHA-256 and AES-Fernet vault chain of custody.\n"
                f"2. Call `opendfir_reconstruct_timeline` with `suspicious_only=true` to trace initial access through encryption.\n"
                f"3. Call `opendfir_analyze_memory` to identify process hollowing, RWX malfind injections, and C2 sockets.\n"
                f"4. Call `opendfir_scan_threat_intel` to correlate YARA, Sigma, and IOC hits.\n"
                f"5. Call `opendfir_generate_report` and present the MITRE ATT&CK kill chain and remediation plan."
            )
        elif name == "triage_memory_and_timeline":
            text = (
                f"Triage volatile memory and disk timeline artifacts for case '{cid}':\n"
                f"1. Call `opendfir_analyze_memory` for case '{cid}'.\n"
                f"2. Call `opendfir_query_artifacts` with `module='filesystem'` and `suspicious_only=true` to check for NTFS $MFT timestomping and deleted files.\n"
                f"3. Call `opendfir_ask_ai_assistant` with query='Show suspicious activity before ransomware execution'."
            )
        else:
            raise ValueError(f"Unknown prompt: {name}")
        return {
            "description": f"OpenDFIR Guided Forensic Workflow ({name})",
            "messages": [
                {
                    "role": "user",
                    "content": {"type": "text", "text": text},
                }
            ],
        }

    def handle_jsonrpc(self, request: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Process a single JSON-RPC 2.0 message and return a response dict (or None for notifications)."""
        method = request.get("method", "")
        req_id = request.get("id")
        params = request.get("params") or {}

        # Notifications do not have an `id` and expect no response
        if req_id is None and method.startswith("notifications/"):
            return None

        try:
            if method == "initialize":
                client_proto = params.get("protocolVersion", "2025-03-26")
                supported = client_proto if client_proto in ("2024-11-05", "2025-03-26") else "2025-03-26"
                result = {
                    "protocolVersion": supported,
                    "capabilities": {
                        "tools": {"listChanged": False},
                        "resources": {"subscribe": False, "listChanged": False},
                        "prompts": {"listChanged": False},
                    },
                    "serverInfo": {
                        "name": "opendfir-mcp-server",
                        "version": __version__,
                    },
                }
            elif method == "ping":
                result = {}
            elif method == "tools/list":
                result = {"tools": MCP_TOOLS}
            elif method == "tools/call":
                tool_name = params.get("name", "")
                tool_args = params.get("arguments") or {}
                output = self.execute_tool(tool_name, tool_args)
                result = {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(output, indent=2),
                        }
                    ],
                    "structuredContent": output,
                    "isError": False,
                }
            elif method == "resources/list":
                result = {"resources": MCP_RESOURCES}
            elif method == "resources/read":
                result = self.read_resource(params.get("uri", ""))
            elif method == "prompts/list":
                result = {"prompts": MCP_PROMPTS}
            elif method == "prompts/get":
                result = self.get_prompt(params.get("name", ""), params.get("arguments"))
            else:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32601, "message": f"Method not found: {method}"},
                }
            return {"jsonrpc": "2.0", "id": req_id, "result": result}
        except Exception as exc:
            if method == "tools/call":
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": f"Error executing tool: {exc}"}],
                        "isError": True,
                    },
                }
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32000, "message": str(exc)},
            }


def run_stdio_server() -> None:
    """Run the OpenDFIR MCP Server over standard input/output (Stdio transport)."""
    server = OpenDFIRMCPServer()
    for line in sys.stdin:
        raw = line.strip()
        if not raw:
            continue
        try:
            req = json.loads(raw)
        except json.JSONDecodeError:
            err_resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": "Parse error"},
            }
            sys.stdout.write(json.dumps(err_resp) + "\n")
            sys.stdout.flush()
            continue

        resp = server.handle_jsonrpc(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    run_stdio_server()
