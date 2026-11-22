"""Chapter 6.3: Windows Artifact Analysis Module (Registry, Event Logs, Prefetch, USB History, Startup, Scheduled Tasks)."""

import json
import struct
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, List, Optional

from opendfir.extractors.filesystem import filetime_to_iso


EVENT_ID_METADATA = {
    4624: ("Windows Logon Success", "INFO", "Initial Access", "T1078"),
    4625: ("Windows Logon Failure (Brute Force Indicator)", "MEDIUM", "Credential Access", "T1110"),
    4688: ("New Process Created", "INFO", "Execution", "T1059"),
    4698: ("Scheduled Task Created", "HIGH", "Persistence", "T1053.005"),
    7045: ("New Windows Service Installed", "HIGH", "Persistence", "T1543.003"),
    4104: ("PowerShell ScriptBlock Execution Logged", "HIGH", "Execution", "T1059.001"),
    1102: ("Security Audit Log Cleared", "CRITICAL", "Defense Evasion", "T1070.001"),
}

SUSPICIOUS_CMD_TOKENS = (
    "-enc",
    "-encodedcommand",
    "frombase64string",
    "vssadmin",
    "delete shadows",
    "wbadmin",
    "bcdedit",
    "bypass",
    "hidden",
    "downloadstring",
    "invoke-webrequest",
    "cobalt",
    "nightfall",
    "mimikatz",
    "lsass",
    "rundll32",
    "regsvr32",
)


def parse_binary_prefetch(raw_bytes: bytes, filename: str) -> Optional[Dict[str, Any]]:
    """
    Parse a binary Windows Prefetch (.pf) header with 'SCCA' magic signature:
    - Offset 0x00 (4 bytes): Version (0x17=Win8, 0x1A=Win8.1, 0x1E=Win10/11)
    - Offset 0x04 (4 bytes): 'SCCA' signature
    - Offset 0x10 (60 bytes): UTF-16LE Executable Name
    - Offset 0x4C (4 bytes): Prefetch Hash
    - Offset 0x80 (8 bytes): Last Run FILETIME
    - Offset 0xD0 (4 bytes): Run Count
    """
    if len(raw_bytes) < 0xD8 or raw_bytes[4:8] != b"SCCA":
        return None
    version = struct.unpack_from("<I", raw_bytes, 0)[0]
    exe_raw = raw_bytes[0x10:0x4C]
    exe_name = exe_raw.decode("utf-16-le", errors="ignore").split("\x00")[0]
    pf_hash = f"{struct.unpack_from('<I', raw_bytes, 0x4C)[0]:08X}"
    last_run_ft = struct.unpack_from("<Q", raw_bytes, 0x80)[0]
    run_count = struct.unpack_from("<I", raw_bytes, 0xD0)[0]
    last_run_iso = filetime_to_iso(last_run_ft)
    susp = any(s in exe_name.lower() for s in ("powershell", "vssadmin", "ransom", "nightfall", "cmd", "rundll32", "psexec"))
    return {
        "module": "windows",
        "artifact_type": "windows_prefetch",
        "category": "Windows Prefetch (.pf)",
        "title": f"Prefetch Execution: {exe_name}-{pf_hash}.pf",
        "summary": f"Executable '{exe_name}' executed {run_count} time(s); last run at {last_run_iso} (Prefetch Hash {pf_hash}, v{version})",
        "timestamp": last_run_iso,
        "severity": "HIGH" if susp else "INFO",
        "mitre_tactic": "Execution" if susp else None,
        "mitre_technique": "T1059" if susp else None,
        "is_suspicious": susp,
        "attributes": {
            "source_file": filename,
            "executable_name": exe_name,
            "prefetch_hash": pf_hash,
            "run_count": run_count,
            "last_execution_time": last_run_iso,
            "prefetch_version": version,
        },
    }


def analyze_windows_evidence(file_path: Path, filename: str) -> List[Dict[str, Any]]:
    """
    Extract Windows Forensic Artifacts:
    - Prefetch (.pf binary SCCA headers & JSON prefetch records)
    - Registry hives (Run/RunOnce Startup programs, Services, USBSTOR USB history)
    - Windows Event Logs (Security, System, PowerShell Event IDs)
    - Scheduled Tasks
    """
    raw_bytes = file_path.read_bytes()
    artifacts: List[Dict[str, Any]] = []

    # 1. Check if binary Windows Prefetch (.pf)
    pf_art = parse_binary_prefetch(raw_bytes, filename)
    if pf_art:
        return [pf_art]

    # 2. Parse structured Windows Forensic Bundle (JSON containing registry, event_logs, prefetch, usb_history, startup_programs, scheduled_tasks)
    try:
        data = json.loads(raw_bytes.decode("utf-8"))
    except Exception:
        data = None

    if isinstance(data, dict):
        # 2a. Registry keys (Run, RunOnce, Services, ShimCache)
        for reg in data.get("registry", []):
            key_path = reg.get("key_path", "")
            val_name = reg.get("value_name", "")
            val_data = reg.get("value_data", "")
            susp = bool(
                reg.get("is_suspicious")
                or any(tok in str(val_data).lower() for tok in SUSPICIOUS_CMD_TOKENS)
                or "\\run" in key_path.lower()
            )
            artifacts.append(
                {
                    "module": "windows",
                    "artifact_type": "windows_registry",
                    "category": reg.get("category", "Windows Registry"),
                    "title": f"Registry: {val_name} ({key_path.split(chr(92))[-1]})",
                    "summary": f"{key_path} -> [{val_name}] = {val_data}",
                    "timestamp": reg.get("last_write_time") or reg.get("timestamp"),
                    "severity": reg.get("severity", "HIGH" if susp else "INFO"),
                    "mitre_tactic": reg.get("mitre_tactic", "Persistence" if susp else None),
                    "mitre_technique": reg.get("mitre_technique", "T1547.001" if susp else None),
                    "is_suspicious": susp,
                    "attributes": reg,
                }
            )

        # 2b. Windows Event Logs (Security, System, PowerShell)
        for ev in data.get("event_logs", []):
            event_id = int(ev.get("event_id", 0))
            base_title, base_sev, base_tactic, base_tech = EVENT_ID_METADATA.get(
                event_id, (f"Windows Event {event_id}", "INFO", None, None)
            )
            cmd = str(ev.get("command_line", "") or ev.get("script_block", "") or ev.get("message", ""))
            cmd_susp = any(tok in cmd.lower() for tok in SUSPICIOUS_CMD_TOKENS)
            susp = bool(ev.get("is_suspicious", cmd_susp or event_id in (4698, 7045, 4104, 1102)))
            sev = ev.get("severity", "CRITICAL" if (cmd_susp or event_id == 1102) else (base_sev if not susp else "HIGH"))
            artifacts.append(
                {
                    "module": "windows",
                    "artifact_type": "windows_event_log",
                    "category": f"Windows Event Logs ({ev.get('channel', 'Security')})",
                    "title": f"[Event ID {event_id}] {ev.get('title', base_title)}",
                    "summary": ev.get("summary") or f"Event {event_id} ({ev.get('user', 'SYSTEM')}): {cmd[:220]}",
                    "timestamp": ev.get("timestamp"),
                    "severity": sev,
                    "mitre_tactic": ev.get("mitre_tactic", base_tactic),
                    "mitre_technique": ev.get("mitre_technique", base_tech),
                    "is_suspicious": susp,
                    "attributes": ev,
                }
            )

        # 2c. Prefetch items in bundle
        for pf in data.get("prefetch", []):
            exe = pf.get("executable_name", "UNKNOWN.EXE")
            susp = bool(pf.get("is_suspicious") or any(t in exe.lower() for t in ("powershell", "vssadmin", "nightfall", "ransom", "psexec")))
            artifacts.append(
                {
                    "module": "windows",
                    "artifact_type": "windows_prefetch",
                    "category": "Windows Prefetch (.pf)",
                    "title": f"Prefetch: {exe}-{pf.get('prefetch_hash', '00000000')}.pf",
                    "summary": f"{exe} executed {pf.get('run_count', 1)} time(s); last executed at {pf.get('last_execution_time')}",
                    "timestamp": pf.get("last_execution_time") or pf.get("timestamp"),
                    "severity": pf.get("severity", "HIGH" if susp else "INFO"),
                    "mitre_tactic": pf.get("mitre_tactic", "Execution" if susp else None),
                    "mitre_technique": pf.get("mitre_technique", "T1059" if susp else None),
                    "is_suspicious": susp,
                    "attributes": pf,
                }
            )

        # 2d. USB History (`USBSTOR`)
        for usb in data.get("usb_history", []):
            dev = usb.get("device_name", "USB Mass Storage")
            serial = usb.get("serial_number", "UNKNOWN")
            susp = bool(usb.get("is_suspicious", False))
            artifacts.append(
                {
                    "module": "windows",
                    "artifact_type": "windows_usb_history",
                    "category": "Windows USB History (USBSTOR)",
                    "title": f"USB Device Mounted: {dev} (S/N: {serial})",
                    "summary": f"USB device '{dev}' (Vendor={usb.get('vendor_id')}, Product={usb.get('product_id')}, Serial={serial}) mounted at {usb.get('first_connected')}",
                    "timestamp": usb.get("last_connected") or usb.get("first_connected"),
                    "severity": usb.get("severity", "MEDIUM" if susp else "INFO"),
                    "mitre_tactic": "Initial Access" if susp else "Exfiltration",
                    "mitre_technique": "T1091" if susp else "T1052.001",
                    "is_suspicious": susp,
                    "attributes": usb,
                }
            )

        # 2e. Startup Programs
        for st in data.get("startup_programs", []):
            name = st.get("program_name", "Startup Item")
            cmd = st.get("command", "")
            susp = bool(st.get("is_suspicious") or any(tok in cmd.lower() for tok in SUSPICIOUS_CMD_TOKENS))
            artifacts.append(
                {
                    "module": "windows",
                    "artifact_type": "windows_startup",
                    "category": "Windows Startup Programs",
                    "title": f"Startup Program: {name}",
                    "summary": f"Location: {st.get('location')} -> Command: {cmd}",
                    "timestamp": st.get("timestamp"),
                    "severity": st.get("severity", "CRITICAL" if susp else "INFO"),
                    "mitre_tactic": "Persistence",
                    "mitre_technique": "T1547.001",
                    "is_suspicious": susp,
                    "attributes": st,
                }
            )

        # 2f. Scheduled Tasks
        for task in data.get("scheduled_tasks", []):
            tname = task.get("task_name", "Scheduled Task")
            action = task.get("action_command", "")
            susp = bool(task.get("is_suspicious") or any(tok in action.lower() for tok in SUSPICIOUS_CMD_TOKENS))
            artifacts.append(
                {
                    "module": "windows",
                    "artifact_type": "windows_scheduled_task",
                    "category": "Windows Scheduled Tasks",
                    "title": f"Scheduled Task: {tname}",
                    "summary": f"Task '{tname}' runs '{action}' as {task.get('run_as_user', 'SYSTEM')} (Trigger: {task.get('trigger', 'Logon')})",
                    "timestamp": task.get("created_at") or task.get("timestamp"),
                    "severity": task.get("severity", "HIGH" if susp else "INFO"),
                    "mitre_tactic": "Persistence",
                    "mitre_technique": "T1053.005",
                    "is_suspicious": susp,
                    "attributes": task,
                }
            )

    return artifacts
