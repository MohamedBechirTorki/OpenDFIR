"""Chapter 14: Comprehensive Unit, Integration, Security, Forensic Validation & MCP Protocol Tests."""

import json
import tempfile
import unittest
from pathlib import Path

from opendfir.db import ForensicDatabase
from opendfir.engines.ai_assistant import answer_natural_language_query
from opendfir.engines.pipeline import verify_evidence_integrity
from opendfir.engines.reporting import generate_case_report
from opendfir.extractors.filesystem import parse_binary_mft_records
from opendfir.extractors.network import parse_libpcap_binary
from opendfir.extractors.windows import parse_binary_prefetch
from opendfir.mcp_server import OpenDFIRMCPServer
from opendfir.security import (
     compute_bytes_hashes,
    create_access_token,
    decode_access_token,
    decrypt_evidence_bytes,
    encrypt_evidence_bytes,
    has_permission,
)
from opendfir.seed_demo import (
    generate_binary_prefetch_file,
    generate_ntfs_mft_file,
    generate_pcap_file,
    seed_demo_investigation,
)


class OpenDFIRTestSuite(unittest.TestCase):
    """Full validation suite for OpenDFIR Forensic Platform & MCP Server."""

    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp_dir.name) / "test_opendfir.db"
        self.db = ForensicDatabase(self.db_path)

    def tearDown(self) -> None:
        self.tmp_dir.cleanup()

    def test_01_security_rbac_jwt_and_vault_encryption(self) -> None:
        """Chapter 11: Validate RBAC permissions, JWT tokens, and AES-Fernet evidence encryption."""
        self.assertTrue(has_permission("ADMIN", "user:manage"))
        self.assertTrue(has_permission("LEAD_INVESTIGATOR", "evidence:encrypt"))
        self.assertFalse(has_permission("READ_ONLY", "evidence:ingest"))

        token = create_access_token("usr-1", "mlefi", "ADMIN", "Mohamed Lefi")
        claims = decode_access_token(token)
        self.assertIsNotNone(claims)
        self.assertEqual(claims["username"], "mlefi")
        self.assertIn("evidence:verify", claims["permissions"])

        sample_payload = b"FORENSIC_EVIDENCE_PAYLOAD_2026"
        sealed = encrypt_evidence_bytes(sample_payload)
        self.assertNotEqual(sealed, sample_payload)
        unsealed = decrypt_evidence_bytes(sealed)
        self.assertEqual(unsealed, sample_payload)

    def test_02_forensic_binary_parsers_mft_prefetch_and_pcap(self) -> None:
        """Chapter 6 & 14: Forensic validation of binary NTFS $MFT, Windows Prefetch (.pf), and libpcap (.pcap) parsers."""
        mft_file = generate_ntfs_mft_file(Path(self.tmp_dir.name) / "sample_mft.bin")
        records = parse_binary_mft_records(mft_file.read_bytes())
        self.assertEqual(len(records), 4)
        # Record 1 is timestomped nightfall_crypt.exe with ADS
        crypt_rec = next(r for r in records if r["filename"] == "nightfall_crypt.exe")
        self.assertTrue(crypt_rec["timestomped"])
        self.assertIn("c2_beacon_cfg.bin", crypt_rec["alternate_data_streams"])
        # Record 2 is deleted stage2_beacon.dll
        del_rec = next(r for r in records if r["filename"] == "stage2_beacon.dll")
        self.assertTrue(del_rec["is_deleted"])

        # Windows Prefetch SCCA binary test
        pf_file = generate_binary_prefetch_file(Path(self.tmp_dir.name) / "POWERSHELL.EXE-A8F31C09.pf")
        pf_art = parse_binary_prefetch(pf_file.read_bytes(), pf_file.name)
        self.assertIsNotNone(pf_art)
        self.assertEqual(pf_art["attributes"]["executable_name"], "POWERSHELL.EXE")
        self.assertEqual(pf_art["attributes"]["run_count"], 4)
        self.assertTrue(pf_art["is_suspicious"])

        # Binary PCAP parser test
        pcap_file = generate_pcap_file(Path(self.tmp_dir.name) / "c2.pcap")
        pkt_arts = parse_libpcap_binary(pcap_file.read_bytes(), pcap_file.name)
        self.assertEqual(len(pkt_arts), 2)
        self.assertTrue(any("185.220.101.44" in a["title"] for a in pkt_arts))

    def test_03_full_pipeline_timeline_threat_intel_ai_and_tamper_detection(self) -> None:
        """Chapters 5-12: Validate end-to-end case ingestion, timeline reconstruction, YARA/Sigma, AI query, and tamper detection."""
        seed_res = seed_demo_investigation(self.db, force=True)
        self.assertTrue(seed_res["seeded"])
        case = seed_res["primary_case"]
        cid = case["id"]

        self.assertGreaterEqual(case["evidence_count"], 6)
        self.assertGreaterEqual(case["artifact_count"], 20)
        self.assertGreaterEqual(case["memory_finding_count"], 8)
        self.assertGreaterEqual(case["timeline_count"], 18)
        self.assertGreaterEqual(case["detection_count"], 8)

        # Verify audit hash chain is mathematically valid
        chain = self.db.verify_audit_chain()
        self.assertTrue(chain["valid"])
        self.assertGreater(chain["total_records"], 10)

        # Verify AI assistant answers pre-ransomware query accurately
        ai_res = answer_natural_language_query(
            self.db, cid, "Show suspicious activity before ransomware execution"
        )
        self.assertIn("PowerShell execution detected", ai_res["headline"])
        self.assertGreater(len(ai_res["matched_timeline_events"]), 5)

        # Verify evidence integrity & test tamper detection
        ev_list = self.db.list_evidence(cid)
        first_ev = ev_list[0]
        ver_ok = verify_evidence_integrity(self.db, first_ev["id"])
        self.assertEqual(ver_ok["integrity_status"], "VERIFIED")
        self.assertTrue(ver_ok["encrypted_vault_intact"])

        # Simulate tampering with working copy on disk -> must detect mismatch while vault copy remains intact
        wpath = Path(first_ev["storage_path"])
        orig_bytes = wpath.read_bytes()
        wpath.write_bytes(orig_bytes + b"TAMPER_BYTE")
        ver_tampered = verify_evidence_integrity(self.db, first_ev["id"])
        self.assertEqual(ver_tampered["integrity_status"], "TAMPERED_OR_MISMATCH")
        self.assertFalse(ver_tampered["working_copy_intact"])
        self.assertTrue(ver_tampered["encrypted_vault_intact"])
        # Restore original bytes
        wpath.write_bytes(orig_bytes)

        # Generate forensic report
        rep = generate_case_report(self.db, cid, report_format="html")
        self.assertIn("DFIR-2026-0101", rep["markdown"])
        self.assertIn("T1059.001", rep["mitre_techniques"])

    def test_04_mcp_server_jsonrpc_compliance(self) -> None:
        """Validate OpenDFIR Model Context Protocol (MCP) Server JSON-RPC 2.0 compliance across tools, resources, and prompts."""
        seed_demo_investigation(self.db, force=True)
        mcp = OpenDFIRMCPServer(self.db)

        # 1. initialize
        init_resp = mcp.handle_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2025-03-26", "clientInfo": {"name": "test-client", "version": "1.0"}},
            }
        )
        self.assertEqual(init_resp["result"]["serverInfo"]["name"], "opendfir-mcp-server")

        # 2. tools/list
        tools_resp = mcp.handle_jsonrpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        tools = tools_resp["result"]["tools"]
        self.assertEqual(len(tools), 14)

        # 3. tools/call -> opendfir_get_case_summary
        call_resp = mcp.handle_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "opendfir_get_case_summary",
                    "arguments": {"case_id": "DFIR-2026-0101"},
                },
            }
        )
        self.assertFalse(call_resp["result"]["isError"])
        structured = call_resp["result"]["structuredContent"]
        self.assertEqual(structured["case"]["case_number"], "DFIR-2026-0101")

        # 4. resources/read -> opendfir://audit-chain
        res_read = mcp.handle_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "resources/read",
                "params": {"uri": "opendfir://audit-chain"},
            }
        )
        audit_payload = json.loads(res_read["result"]["contents"][0]["text"])
        self.assertTrue(audit_payload["verification"]["valid"])

        # 5. prompts/get -> investigate_ransomware_incident
        prompt_resp = mcp.handle_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "prompts/get",
                "params": {"name": "investigate_ransomware_incident", "arguments": {"case_id": "DFIR-2026-0101"}},
            }
        )
        self.assertIn("opendfir_verify_evidence_integrity", prompt_resp["result"]["messages"][0]["content"]["text"])

    def test_05_case_evidence_note_crud_and_audit_integrity(self) -> None:
        """Validate case editing, note deletion, evidence deletion, and case deletion preserve audit integrity."""
        case = self.db.create_case(
            title="Temporary Triage Case",
            description="Initial scope",
            assigned_investigator="Med",
            severity="MEDIUM",
            tags=["Triage"],
            actor="Med",
        )
        cid = case["id"]

        updated = self.db.update_case(
            cid,
            title="Updated Triage Case",
            severity="HIGH",
            status="CONTAINED",
            tags=["Triage", "Contained"],
            actor="Med",
        )
        self.assertIsNotNone(updated)
        self.assertEqual(updated["title"], "Updated Triage Case")
        self.assertEqual(updated["severity"], "HIGH")
        self.assertEqual(updated["status"], "CONTAINED")

        note = self.db.add_case_note(cid, author="Med", content="Temporary note", note_type="FINDING")
        self.assertTrue(self.db.delete_case_note(cid, note["id"], actor="Med"))
        self.assertFalse(self.db.delete_case_note(cid, note["id"], actor="Med"))

        ev = self.db.register_evidence(
            case_id=cid,
            filename="sample.bin",
            evidence_type="individual_file",
            source_host="HOST-01",
            sha256="a" * 64,
            sha1="b" * 40,
            md5="c" * 32,
            size_bytes=128,
            mime_type="application/octet-stream",
            storage_path="/tmp/nonexistent_sample.bin",
            vault_encrypted_path=None,
            is_encrypted=False,
            metadata={},
            acquired_by="Med",
        )
        deleted_ev = self.db.delete_evidence(ev["id"], actor="Med")
        self.assertIsNotNone(deleted_ev)
        self.assertIsNone(self.db.get_evidence(ev["id"]))

        deleted_case = self.db.delete_case(cid, actor="Med")
        self.assertIsNotNone(deleted_case)
        self.assertIsNone(self.db.get_case(cid))

        audit_ver = self.db.verify_audit_chain()
        self.assertTrue(audit_ver["valid"])


if __name__ == "__main__":
    unittest.main()
