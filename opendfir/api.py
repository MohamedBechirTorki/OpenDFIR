"""OpenDFIR REST API Server & Streamable HTTP MCP Endpoint (aiohttp)."""

import argparse
import base64
import json
from pathlib import Path
from typing import Any, Dict, Optional

from aiohttp import web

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
from opendfir.engines.timeline import build_correlated_attack_clusters, reconstruct_case_timeline
from opendfir.extractors.memory import check_volatility_available
from opendfir.mcp_server import MCP_PROMPTS, MCP_RESOURCES, MCP_TOOLS, OpenDFIRMCPServer
from opendfir.security import (
    ROLE_PERMISSIONS,
    create_access_token,
    decode_access_token,
    verify_password,
)
from opendfir.seed_demo import seed_demo_investigation

STATIC_DIR = Path(__file__).resolve().parent / "web" / "static"


def get_actor_from_request(request: web.Request) -> str:
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        claims = decode_access_token(auth_header[7:])
        if claims:
            return claims.get("full_name") or claims.get("username", "Med")
    return request.headers.get("X-Investigator", "Med")


def create_app(db: Optional[ForensicDatabase] = None, auto_seed: bool = True) -> web.Application:
    """Create and configure the OpenDFIR aiohttp web application."""
    database = db or ForensicDatabase()
    if auto_seed:
        seed_demo_investigation(database, force=False)
    mcp = OpenDFIRMCPServer(database)

    app = web.Application(client_max_size=1024 * 1024 * 100)  # 100 MB upload limit
    app["db"] = database
    app["mcp"] = mcp

    # -------------------------------------------------------------------------
    # CORS & Error Handling Middleware
    # -------------------------------------------------------------------------
    @web.middleware
    async def cors_and_error_middleware(request: web.Request, handler: Any) -> web.StreamResponse:
        if request.method == "OPTIONS":
            resp = web.Response(status=204)
        else:
            try:
                resp = await handler(request)
            except web.HTTPException as http_exc:
                resp = http_exc
            except Exception as exc:
                resp = web.json_response({"error": str(exc)}, status=400)
        resp.headers["Access-Control-Allow-Origin"] = "*"
        resp.headers["Access-Control-Allow-Methods"] = "GET, POST, PATCH, PUT, DELETE, OPTIONS"
        resp.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization, X-Investigator"
        return resp

    app.middlewares.append(cors_and_error_middleware)

    # -------------------------------------------------------------------------
    # Frontend UI & Streamable HTTP MCP Endpoint
    # -------------------------------------------------------------------------
    async def index_handler(request: web.Request) -> web.FileResponse:
        return web.FileResponse(STATIC_DIR / "index.html")

    async def mcp_http_handler(request: web.Request) -> web.Response:
        """Streamable HTTP MCP JSON-RPC 2.0 transport endpoint (/mcp)."""
        payload = await request.json()
        if isinstance(payload, list):
            responses = [r for req in payload if (r := mcp.handle_jsonrpc(req)) is not None]
            return web.json_response(responses)
        resp = mcp.handle_jsonrpc(payload)
        if resp is None:
            return web.Response(status=202)
        return web.json_response(resp)

    # -------------------------------------------------------------------------
    # System Health & Auth Endpoints
    # -------------------------------------------------------------------------
    async def health_handler(request: web.Request) -> web.Response:
        audit_status = database.verify_audit_chain()
        vol_bin = check_volatility_available()
        return web.json_response(
            {
                "status": "OPERATIONAL",
                "platform": "OpenDFIR - Open Source Digital Forensics Investigation Platform",
                "version": __version__,
                "author": "Med",
                "volatility_engine": vol_bin or "OpenDFIR Built-in Volatility-Compatible Engine",
                "mcp_server": {
                    "transport": ["stdio", "streamable-http (/mcp)"],
                    "tools_count": len(MCP_TOOLS),
                    "resources_count": len(MCP_RESOURCES),
                    "prompts_count": len(MCP_PROMPTS),
                },
                "security": {
                    "audit_chain_valid": audit_status["valid"],
                    "audit_total_records": audit_status["total_records"],
                    "audit_head_hash": audit_status["head_hash"],
                    "vault_encryption": "AES-128-CBC-HMAC-SHA256 (Fernet)",
                },
            }
        )

    async def login_handler(request: web.Request) -> web.Response:
        body = await request.json()
        username = body.get("username", "med")
        password = body.get("password", "")
        user = database.get_user_by_username(username)
        if not user or not verify_password(password, user["password_hash"]):
            return web.json_response({"error": "Invalid investigator credentials"}, status=401)
        token = create_access_token(user["id"], user["username"], user["role"], user["full_name"])
        database.log_audit(
            actor=user["full_name"],
            role=user["role"],
            action="USER_AUTHENTICATED",
            details={"username": username, "role": user["role"]},
        )
        return web.json_response(
            {
                "access_token": token,
                "token_type": "Bearer",
                "user": {
                    "id": user["id"],
                    "username": user["username"],
                    "full_name": user["full_name"],
                    "email": user["email"],
                    "role": user["role"],
                    "permissions": sorted(ROLE_PERMISSIONS.get(user["role"], [])),
                },
            }
        )

    async def users_handler(request: web.Request) -> web.Response:
        return web.json_response({"users": database.list_users(), "rbac_matrix": {k: sorted(v) for k, v in ROLE_PERMISSIONS.items()}})

    # -------------------------------------------------------------------------
    # Case Management Endpoints (Chapter 5.1)
    # -------------------------------------------------------------------------
    async def list_cases_handler(request: web.Request) -> web.Response:
        return web.json_response({"cases": database.list_cases()})

    async def create_case_handler(request: web.Request) -> web.Response:
        body = await request.json()
        actor = get_actor_from_request(request)
        case = database.create_case(
            title=body["title"],
            description=body.get("description", ""),
            assigned_investigator=body.get("assigned_investigator", actor),
            severity=body.get("severity", "HIGH"),
            tags=body.get("tags", ["DFIR"]),
            actor=actor,
        )
        return web.json_response({"case": case}, status=201)

    async def get_case_handler(request: web.Request) -> web.Response:
        cid = request.match_info["case_id"]
        case = database.get_case(cid)
        if not case:
            return web.json_response({"error": f"Case '{cid}' not found"}, status=404)
        real_id = case["id"]
        return web.json_response(
            {
                "case": case,
                "evidence": database.list_evidence(real_id),
                "evidence_prioritization": prioritize_case_evidence(database, real_id),
            }
        )

    async def update_case_handler(request: web.Request) -> web.Response:
        cid = request.match_info["case_id"]
        body = await request.json()
        actor = get_actor_from_request(request)
        updated = database.update_case(
            case_id=cid,
            status=body.get("status"),
            assigned_investigator=body.get("assigned_investigator"),
            severity=body.get("severity"),
            description=body.get("description"),
            title=body.get("title"),
            tags=body.get("tags"),
            actor=actor,
        )
        if not updated:
            return web.json_response({"error": "Case not found"}, status=404)
        return web.json_response({"case": updated})

    async def delete_case_handler(request: web.Request) -> web.Response:
        cid = request.match_info["case_id"]
        actor = get_actor_from_request(request)
        deleted = database.delete_case(cid, actor=actor)
        if not deleted:
            return web.json_response({"error": "Case not found"}, status=404)
        return web.json_response({"deleted": True, "case": deleted})

    async def add_note_handler(request: web.Request) -> web.Response:
        cid = request.match_info["case_id"]
        body = await request.json()
        actor = body.get("author") or get_actor_from_request(request)
        note = database.add_case_note(
            case_id=cid,
            author=actor,
            content=body["content"],
            note_type=body.get("note_type", "FINDING"),
        )
        return web.json_response({"note": note}, status=201)

    async def delete_note_handler(request: web.Request) -> web.Response:
        cid = request.match_info["case_id"]
        nid = request.match_info["note_id"]
        actor = get_actor_from_request(request)
        ok = database.delete_case_note(cid, nid, actor=actor)
        if not ok:
            return web.json_response({"error": "Case note not found"}, status=404)
        return web.json_response({"deleted": True, "note_id": nid})

    # -------------------------------------------------------------------------
    # Evidence Acquisition & Cryptographic Integrity Endpoints (Chapter 5.2)
    # -------------------------------------------------------------------------
    async def list_evidence_handler(request: web.Request) -> web.Response:
        cid = request.match_info["case_id"]
        return web.json_response(
            {
                "evidence": database.list_evidence(cid),
                "prioritization": prioritize_case_evidence(database, cid),
            }
        )

    async def ingest_evidence_handler(request: web.Request) -> web.Response:
        cid = request.match_info["case_id"]
        actor = get_actor_from_request(request)
        content_type = request.headers.get("Content-Type", "")

        if "multipart/form-data" in content_type:
            reader = await request.multipart()
            raw_bytes = b""
            filename = "uploaded_evidence.bin"
            evidence_type = None
            source_host = "WS-FINANCE-04"
            while True:
                part = await reader.next()
                if part is None:
                    break
                if part.name == "file":
                    filename = part.filename or filename
                    raw_bytes = bytes(await part.read(decode=False))
                elif part.name == "evidence_type":
                    val = (await part.text()).strip()
                    if val and val != "auto":
                        evidence_type = val
                elif part.name == "source_host":
                    source_host = (await part.text()).strip() or source_host
            result = ingest_and_analyze_evidence(
                db=database,
                case_id=cid,
                raw_bytes=raw_bytes,
                filename=filename,
                evidence_type=evidence_type,
                source_host=source_host,
                acquired_by=actor,
            )
            return web.json_response(result, status=201)

        body = await request.json()
        if "content_base64" in body:
            raw_bytes = base64.b64decode(body["content_base64"])
            result = ingest_and_analyze_evidence(
                db=database,
                case_id=cid,
                raw_bytes=raw_bytes,
                filename=body.get("filename", "uploaded_evidence.bin"),
                evidence_type=body.get("evidence_type"),
                source_host=body.get("source_host", "WS-FINANCE-04"),
                acquired_by=actor,
            )
        elif "content_text" in body:
            raw_bytes = body["content_text"].encode("utf-8")
            result = ingest_and_analyze_evidence(
                db=database,
                case_id=cid,
                raw_bytes=raw_bytes,
                filename=body.get("filename", "artifact_bundle.json"),
                evidence_type=body.get("evidence_type"),
                source_host=body.get("source_host", "WS-FINANCE-04"),
                acquired_by=actor,
            )
        else:
            fpath = Path(body["file_path"])
            result = ingest_and_analyze_evidence(
                db=database,
                case_id=cid,
                source_path=fpath,
                filename=body.get("filename", fpath.name),
                evidence_type=body.get("evidence_type"),
                source_host=body.get("source_host", "WS-FINANCE-04"),
                acquired_by=actor,
            )
        return web.json_response(result, status=201)

    async def verify_evidence_handler(request: web.Request) -> web.Response:
        ev_id = request.match_info["evidence_id"]
        actor = get_actor_from_request(request)
        res = verify_evidence_integrity(database, ev_id, actor=actor)
        return web.json_response(res)

    async def reanalyze_evidence_handler(request: web.Request) -> web.Response:
        ev_id = request.match_info["evidence_id"]
        ev = database.get_evidence(ev_id)
        if not ev:
            return web.json_response({"error": "Evidence not found"}, status=404)
        actor = get_actor_from_request(request)
        res = run_evidence_extraction(database, ev["case_id"], ev_id, actor=actor)
        return web.json_response(res)

    async def delete_evidence_handler(request: web.Request) -> web.Response:
        ev_id = request.match_info["evidence_id"]
        actor = get_actor_from_request(request)
        deleted = database.delete_evidence(ev_id, actor=actor)
        if not deleted:
            return web.json_response({"error": "Evidence not found"}, status=404)
        return web.json_response({"deleted": True, "evidence": deleted})

    # -------------------------------------------------------------------------
    # Forensic Analysis Modules, Memory, Timeline & Threat Intel Endpoints
    # -------------------------------------------------------------------------
    async def list_artifacts_handler(request: web.Request) -> web.Response:
        cid = request.match_info["case_id"]
        module = request.query.get("module")
        susp_only = request.query.get("suspicious_only", "").lower() in ("1", "true", "yes")
        search = request.query.get("search")
        arts = database.list_artifacts(cid, module=module, suspicious_only=susp_only, search=search)
        return web.json_response({"case_id": cid, "count": len(arts), "artifacts": arts})

    async def list_memory_handler(request: web.Request) -> web.Response:
        cid = request.match_info["case_id"]
        ftype = request.query.get("finding_type")
        findings = database.list_memory_findings(cid, finding_type=ftype)
        return web.json_response(
            {
                "case_id": cid,
                "volatility_engine": check_volatility_available() or "OpenDFIR Volatility-Compatible Memory Engine",
                "count": len(findings),
                "memory_findings": findings,
            }
        )

    async def get_timeline_handler(request: web.Request) -> web.Response:
        cid = request.match_info["case_id"]
        mod = request.query.get("module")
        sev = request.query.get("severity")
        search = request.query.get("search")
        events = database.list_timeline_events(cid, source_module=mod, min_severity=sev, search=search)
        all_events = database.list_timeline_events(cid)
        return web.json_response(
            {
                "case_id": cid,
                "total_events": len(all_events),
                "filtered_count": len(events),
                "attack_clusters": build_correlated_attack_clusters(all_events),
                "events": events,
            }
        )

    async def reconstruct_timeline_handler(request: web.Request) -> web.Response:
        cid = request.match_info["case_id"]
        actor = get_actor_from_request(request)
        res = reconstruct_case_timeline(database, cid, actor=actor)
        return web.json_response(res)

    async def get_threat_intel_handler(request: web.Request) -> web.Response:
        cid = request.match_info["case_id"]
        etype = request.query.get("engine_type")
        dets = database.list_threat_detections(cid, engine_type=etype)
        return web.json_response(
            {
                "case_id": cid,
                "count": len(dets),
                "detections": dets,
            }
        )

    async def scan_threat_intel_handler(request: web.Request) -> web.Response:
        cid = request.match_info["case_id"]
        actor = get_actor_from_request(request)
        body = {}
        if request.can_read_body:
            try:
                body = await request.json()
            except Exception:
                body = {}
        res = scan_case_threat_intelligence(
            database,
            cid,
            custom_yara_text=body.get("yara_rule"),
            custom_sigma_yaml=body.get("sigma_yaml"),
            actor=actor,
        )
        return web.json_response(res)

    async def list_rules_handler(request: web.Request) -> web.Response:
        from opendfir.config import SIGMA_RULES_DIR, YARA_RULES_DIR

        yara_sources = [p.read_text(encoding="utf-8") for p in sorted(YARA_RULES_DIR.glob("*.yar"))]
        sigma_sources = [p.read_text(encoding="utf-8") for p in sorted(SIGMA_RULES_DIR.glob("*.yml"))]
        return web.json_response(
            {
                "yara_rules": load_builtin_yara_rules(),
                "yara_raw": "\n\n".join(yara_sources),
                "sigma_rules": load_builtin_sigma_rules(),
                "sigma_raw": "\n---\n".join(sigma_sources),
                "ioc_feed": KNOWN_IOC_FEED,
            }
        )

    # -------------------------------------------------------------------------
    # AI Extension, Reporting, Audit Chain & MCP Catalog Endpoints
    # -------------------------------------------------------------------------
    async def ai_query_handler(request: web.Request) -> web.Response:
        cid = request.match_info["case_id"]
        body = await request.json()
        query = body.get("query", "Show suspicious activity before ransomware execution")
        res = answer_natural_language_query(database, cid, query)
        return web.json_response(res)

    async def report_handler(request: web.Request) -> web.Response:
        cid = request.match_info["case_id"]
        fmt = request.query.get("format", "json").lower()
        actor = get_actor_from_request(request)
        rep = generate_case_report(database, cid, report_format="html", actor=actor)
        if fmt == "html":
            return web.Response(text=rep["html"], content_type="text/html")
        if fmt == "markdown":
            return web.Response(text=rep["markdown"], content_type="text/markdown")
        return web.json_response(rep)

    async def audit_handler(request: web.Request) -> web.Response:
        case_id = request.query.get("case_id")
        return web.json_response(
            {
                "verification": database.verify_audit_chain(),
                "logs": database.list_audit_logs(case_id=case_id, limit=150),
            }
        )

    async def mcp_catalog_handler(request: web.Request) -> web.Response:
        return web.json_response(
            {
                "server_name": "opendfir-mcp-server",
                "version": __version__,
                "protocol_version": "2025-03-26",
                "tools": MCP_TOOLS,
                "resources": MCP_RESOURCES,
                "prompts": MCP_PROMPTS,
            }
        )

    # Register Routes
    app.router.add_get("/", index_handler)
    app.router.add_post("/mcp", mcp_http_handler)
    app.router.add_get("/api/v1/health", health_handler)
    app.router.add_post("/api/v1/auth/login", login_handler)
    app.router.add_get("/api/v1/users", users_handler)
    app.router.add_get("/api/v1/cases", list_cases_handler)
    app.router.add_post("/api/v1/cases", create_case_handler)
    app.router.add_get("/api/v1/cases/{case_id}", get_case_handler)
    app.router.add_patch("/api/v1/cases/{case_id}", update_case_handler)
    app.router.add_delete("/api/v1/cases/{case_id}", delete_case_handler)
    app.router.add_post("/api/v1/cases/{case_id}/notes", add_note_handler)
    app.router.add_delete("/api/v1/cases/{case_id}/notes/{note_id}", delete_note_handler)
    app.router.add_get("/api/v1/cases/{case_id}/evidence", list_evidence_handler)
    app.router.add_post("/api/v1/cases/{case_id}/evidence", ingest_evidence_handler)
    app.router.add_post("/api/v1/evidence/{evidence_id}/verify", verify_evidence_handler)
    app.router.add_post("/api/v1/evidence/{evidence_id}/reanalyze", reanalyze_evidence_handler)
    app.router.add_delete("/api/v1/evidence/{evidence_id}", delete_evidence_handler)
    app.router.add_get("/api/v1/cases/{case_id}/artifacts", list_artifacts_handler)
    app.router.add_get("/api/v1/cases/{case_id}/memory", list_memory_handler)
    app.router.add_get("/api/v1/cases/{case_id}/timeline", get_timeline_handler)
    app.router.add_post("/api/v1/cases/{case_id}/timeline/reconstruct", reconstruct_timeline_handler)
    app.router.add_get("/api/v1/cases/{case_id}/threat-intel", get_threat_intel_handler)
    app.router.add_post("/api/v1/cases/{case_id}/threat-intel/scan", scan_threat_intel_handler)
    app.router.add_get("/api/v1/rules", list_rules_handler)
    app.router.add_post("/api/v1/cases/{case_id}/ai-query", ai_query_handler)
    app.router.add_get("/api/v1/cases/{case_id}/report", report_handler)
    app.router.add_get("/api/v1/audit", audit_handler)
    app.router.add_get("/api/v1/mcp/catalog", mcp_catalog_handler)

    if STATIC_DIR.exists():
        app.router.add_static("/static/", path=STATIC_DIR, name="static")

    return app


def main() -> None:
    parser = argparse.ArgumentParser(description="OpenDFIR Investigation API & Web UI Server")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host")
    parser.add_argument("--port", type=int, default=8080, help="Bind port")
    args = parser.parse_args()
    app = create_app(auto_seed=True)
    print(f"[*] OpenDFIR Forensic Platform running on http://{args.host}:{args.port}")
    print(f"[*] Streamable HTTP MCP Server active on http://{args.host}:{args.port}/mcp")
    web.run_app(app, host=args.host, port=args.port, print=None)


if __name__ == "__main__":
    main()
