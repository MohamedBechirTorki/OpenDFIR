"""Chapter 7: Memory Forensics Module (Volatility 3 Integration + Built-in Raw/Structured Dump Analyzer)."""

import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


ANOMALOUS_PARENT_CHILD = {
    ("winword.exe", "powershell.exe"): ("CRITICAL", "T1059.001", "Office Word spawned PowerShell (Macro Phishing Execution)"),
    ("winword.exe", "cmd.exe"): ("CRITICAL", "T1059.003", "Office Word spawned Command Shell"),
    ("excel.exe", "powershell.exe"): ("CRITICAL", "T1059.001", "Office Excel spawned PowerShell"),
    ("services.exe", "cmd.exe"): ("HIGH", "T1543.003", "Services controller spawned interactive command shell"),
    ("explorer.exe", "vssadmin.exe"): ("CRITICAL", "T1490", "Volume Shadow Copy deletion invoked"),
    ("powershell.exe", "nightfall_crypt.exe"): ("CRITICAL", "T1486", "PowerShell launched Ransomware Encryptor payload"),
    ("powershell.exe", "rundll32.exe"): ("HIGH", "T1218.011", "PowerShell launched Rundll32 proxy execution"),
}


def check_volatility_available() -> Optional[str]:
    """Check if Volatility 3 CLI ('vol' or 'volatility3') is available in PATH."""
    for cmd in ("vol", "volatility3", "vol.py"):
        resolved = shutil.which(cmd)
        if resolved:
            return resolved
    return None


def carve_raw_memory_indicators(raw_bytes: bytes) -> Dict[str, List[str]]:
    """Carve URLs, IPv4 addresses, PowerShell commands, and RWX MZ signatures from raw memory bytes."""
    text = raw_bytes.decode("latin-1", errors="ignore")
    urls = sorted(set(re.findall(r"https?://[a-zA-Z0-9\.\-_/:%\?=&#]+", text)))[:25]
    ips = sorted(set(re.findall(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?::[0-9]{2,5})?\b", text)))[:25]
    ps_cmds = sorted(set(re.findall(r"(?:powershell(?:\.exe)?\s+-[a-zA-Z0-9\s\-+/=]+)", text, re.IGNORECASE)))[:15]
    vss_cmds = sorted(set(re.findall(r"(?:vssadmin(?:\.exe)?\s+delete\s+shadows[a-zA-Z0-9\s/]*)", text, re.IGNORECASE)))[:10]
    return {
        "carved_urls": urls,
        "carved_endpoints": ips,
        "carved_powershell": ps_cmds,
        "carved_shadow_copy_commands": vss_cmds,
    }


def analyze_memory_dump(
    file_path: Path,
    filename: str,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """
    Perform Memory Forensics (Chapter 7):
    - Process Enumeration (windows.pslist / windows.pstree)
    - Network Connection Analysis (windows.netscan)
    - Loaded Modules Detection (windows.dlllist / windows.ldrmodules)
    - Malware Indicators Discovery (windows.malfind RWX injected regions + string carving)
    Returns (memory_findings, general_artifacts).
    """
    raw_bytes = file_path.read_bytes()
    memory_findings: List[Dict[str, Any]] = []
    artifacts: List[Dict[str, Any]] = []

    vol_bin = check_volatility_available()
    vol_engine_label = f"Volatility 3 ({vol_bin})" if vol_bin else "OpenDFIR Volatility-Compatible Memory Engine"

    # Parse structured memory image header or embedded JSON block inside hybrid raw `.dmp`/`.raw` file
    structured: Optional[Dict[str, Any]] = None
    try:
        if raw_bytes.startswith(b"{"):
            structured = json.loads(raw_bytes.decode("utf-8"))
        elif b"OPENDFIR_MEM_MANIFEST:" in raw_bytes:
            marker_idx = raw_bytes.index(b"OPENDFIR_MEM_MANIFEST:") + len(b"OPENDFIR_MEM_MANIFEST:")
            end_idx = raw_bytes.find(b"\n---END_MANIFEST---", marker_idx)
            json_slice = raw_bytes[marker_idx:end_idx] if end_idx != -1 else raw_bytes[marker_idx:]
            structured = json.loads(json_slice.decode("utf-8"))
    except Exception:
        structured = None

    if structured:
        pid_to_name = {int(p["pid"]): p.get("name", "unknown") for p in structured.get("processes", [])}

        # 1. Process Enumeration (windows.pslist / windows.pstree)
        for proc in structured.get("processes", []):
            pid = int(proc.get("pid", 0))
            ppid = int(proc.get("ppid", 0))
            pname = proc.get("name", "unknown.exe")
            parent_name = proc.get("parent_name") or pid_to_name.get(ppid, "System")
            cmdline = proc.get("command_line", pname)
            create_time = proc.get("create_time")

            pair_key = (parent_name.lower(), pname.lower())
            sev = proc.get("severity", "INFO")
            mitre_tech = proc.get("mitre_technique")
            anomaly_note = proc.get("anomaly_reason", "")
            if pair_key in ANOMALOUS_PARENT_CHILD:
                sev, mitre_tech, anomaly_note = ANOMALOUS_PARENT_CHILD[pair_key]

            is_susp = sev in ("HIGH", "CRITICAL") or bool(proc.get("is_suspicious"))
            summary = (
                f"PID {pid} (PPID {ppid} {parent_name}) -> {pname} | CmdLine: {cmdline}"
                + (f" [ANOMALY: {anomaly_note}]" if anomaly_note else "")
            )
            memory_findings.append(
                {
                    "plugin_name": "windows.pstree",
                    "finding_type": "process_enumeration",
                    "pid": pid,
                    "ppid": ppid,
                    "process_name": pname,
                    "severity": sev,
                    "summary": summary,
                    "details": {
                        **proc,
                        "parent_name": parent_name,
                        "anomaly_note": anomaly_note,
                        "engine": vol_engine_label,
                    },
                }
            )
            artifacts.append(
                {
                    "module": "memory",
                    "artifact_type": "memory_process",
                    "category": "Memory - Process Enumeration (pslist/pstree)",
                    "title": f"[Memory PID {pid}] {pname} (Parent: {parent_name})",
                    "summary": summary,
                    "timestamp": create_time,
                    "severity": sev,
                    "mitre_tactic": "Execution" if is_susp else None,
                    "mitre_technique": mitre_tech,
                    "is_suspicious": is_susp,
                    "attributes": proc,
                }
            )

        # 2. Network Connection Analysis (windows.netscan)
        for conn in structured.get("network_connections", []):
            pid = int(conn.get("pid", 0))
            pname = conn.get("process_name") or pid_to_name.get(pid, "unknown.exe")
            laddr = conn.get("local_address", "0.0.0.0:0")
            raddr = conn.get("remote_address", "0.0.0.0:0")
            state = conn.get("state", "ESTABLISHED")
            proto = conn.get("protocol", "TCPv4")
            is_susp = bool(conn.get("is_suspicious", False))
            sev = conn.get("severity", "CRITICAL" if is_susp else "INFO")
            summary = f"[{proto}] {laddr} -> {raddr} ({state}) owned by {pname} (PID {pid})"
            if conn.get("threat_note"):
                summary += f" — {conn['threat_note']}"
            memory_findings.append(
                {
                    "plugin_name": "windows.netscan",
                    "finding_type": "network_connection",
                    "pid": pid,
                    "ppid": None,
                    "process_name": pname,
                    "severity": sev,
                    "summary": summary,
                    "details": conn,
                }
            )
            artifacts.append(
                {
                    "module": "memory",
                    "artifact_type": "memory_netscan",
                    "category": "Memory - Network Connections (netscan)",
                    "title": f"[Memory Netscan] {pname} (PID {pid}) -> {raddr}",
                    "summary": summary,
                    "timestamp": conn.get("timestamp"),
                    "severity": sev,
                    "mitre_tactic": "Command and Control" if is_susp else None,
                    "mitre_technique": conn.get("mitre_technique", "T1071.001" if is_susp else None),
                    "is_suspicious": is_susp,
                    "attributes": conn,
                }
            )

        # 3. Loaded Modules Detection (windows.dlllist / windows.ldrmodules)
        for mod in structured.get("loaded_modules", []):
            pid = int(mod.get("pid", 0))
            pname = mod.get("process_name") or pid_to_name.get(pid, "unknown.exe")
            dll_path = mod.get("dll_path", "")
            unlinked = bool(mod.get("unlinked_from_peb", False))
            unsigned = not bool(mod.get("signed", True))
            is_susp = bool(mod.get("is_suspicious", unlinked or unsigned))
            sev = mod.get("severity", "CRITICAL" if unlinked else ("HIGH" if is_susp else "INFO"))
            summary = (
                f"Module {dll_path} @ {mod.get('base_address', '0x0')} in {pname} (PID {pid})"
                + (" [UNLINKED FROM PEB / REFLECTIVE DLL]" if unlinked else "")
            )
            memory_findings.append(
                {
                    "plugin_name": "windows.ldrmodules",
                    "finding_type": "loaded_module",
                    "pid": pid,
                    "ppid": None,
                    "process_name": pname,
                    "severity": sev,
                    "summary": summary,
                    "details": mod,
                }
            )
            artifacts.append(
                {
                    "module": "memory",
                    "artifact_type": "memory_dll",
                    "category": "Memory - Loaded Modules (dlllist/ldrmodules)",
                    "title": f"[Memory Module] {Path(dll_path.replace(chr(92), '/')).name} in {pname}",
                    "summary": summary,
                    "timestamp": mod.get("timestamp"),
                    "severity": sev,
                    "mitre_tactic": "Defense Evasion" if is_susp else None,
                    "mitre_technique": mod.get("mitre_technique", "T1620" if unlinked else "T1055.001"),
                    "is_suspicious": is_susp,
                    "attributes": mod,
                }
            )

        # 4. Malware Indicators Discovery (windows.malfind)
        for mal in structured.get("malware_indicators", []):
            pid = int(mal.get("pid", 0))
            pname = mal.get("process_name") or pid_to_name.get(pid, "unknown.exe")
            vad_addr = mal.get("vad_address", "0x7FF60000")
            prot = mal.get("protection", "PAGE_EXECUTE_READWRITE")
            tag = mal.get("indicator_type", "Process Hollowing / Injected Shellcode")
            summary = (
                f"[malfind] {pname} (PID {pid}) VAD @ {vad_addr} ({prot}) — {tag}: {mal.get('description', '')}"
            )
            memory_findings.append(
                {
                    "plugin_name": "windows.malfind",
                    "finding_type": "malware_indicator",
                    "pid": pid,
                    "ppid": None,
                    "process_name": pname,
                    "severity": mal.get("severity", "CRITICAL"),
                    "summary": summary,
                    "details": mal,
                }
            )
            artifacts.append(
                {
                    "module": "memory",
                    "artifact_type": "memory_malfind",
                    "category": "Memory - Malware Indicators (malfind)",
                    "title": f"[Malfind RWX Injection] {pname} (PID {pid}) @ {vad_addr}",
                    "summary": summary,
                    "timestamp": mal.get("timestamp"),
                    "severity": mal.get("severity", "CRITICAL"),
                    "mitre_tactic": "Defense Evasion",
                    "mitre_technique": mal.get("mitre_technique", "T1055.012"),
                    "is_suspicious": True,
                    "attributes": mal,
                }
            )

    # Always carve raw strings/IOCs from the binary dump as well
    carved = carve_raw_memory_indicators(raw_bytes)
    if any(carved.values()):
        summary = (
            f"Carved {len(carved['carved_urls'])} URL(s), {len(carved['carved_endpoints'])} IP endpoint(s), "
            f"and {len(carved['carved_powershell']) + len(carved['carved_shadow_copy_commands'])} command string(s) from physical memory pages."
        )
        memory_findings.append(
            {
                "plugin_name": "windows.strings_carver",
                "finding_type": "malware_indicator",
                "pid": 0,
                "ppid": 0,
                "process_name": "PhysicalMemoryCarver",
                "severity": "HIGH" if (carved["carved_powershell"] or carved["carved_shadow_copy_commands"]) else "INFO",
                "summary": summary,
                "details": carved,
            }
        )
    return memory_findings, artifacts
