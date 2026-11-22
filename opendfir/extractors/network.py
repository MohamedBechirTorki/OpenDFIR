"""Chapter 5.2: Network Capture (.pcap & NetFlow) Forensic Analyzer."""

import json
import socket
import struct
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List


def parse_libpcap_binary(raw_bytes: bytes, filename: str) -> List[Dict[str, Any]]:
    """Parse standard libpcap binary capture files (0xa1b2c3d4 / 0xd4c3b2a1) into forensic flow artifacts."""
    artifacts: List[Dict[str, Any]] = []
    if len(raw_bytes) < 24:
        return artifacts
    magic = raw_bytes[:4]
    if magic == b"\xd4\xc3\xb2\xa1":
        endian = "<"
    elif magic == b"\xa1\xb2\xc3\xd4":
        endian = ">"
    else:
        return artifacts

    pos = 24
    pkt_num = 0
    while pos + 16 <= len(raw_bytes):
        ts_sec, ts_usec, incl_len, orig_len = struct.unpack_from(f"{endian}IIII", raw_bytes, pos)
        pos += 16
        pkt_data = raw_bytes[pos : pos + incl_len]
        pos += incl_len
        pkt_num += 1

        iso_ts = datetime.fromtimestamp(ts_sec, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        # Check Ethernet + IPv4 header (14 byte Ethernet + >=20 byte IPv4)
        if len(pkt_data) >= 34 and pkt_data[12:14] == b"\x08\x00":
            ip_hdr = pkt_data[14:34]
            proto = ip_hdr[9]
            src_ip = socket.inet_ntoa(ip_hdr[12:16])
            dst_ip = socket.inet_ntoa(ip_hdr[16:20])
            ihl = (ip_hdr[0] & 0x0F) * 4
            l4_data = pkt_data[14 + ihl :]
            src_port = dst_port = 0
            proto_name = "IPv4"
            if proto == 6 and len(l4_data) >= 4:
                proto_name = "TCP"
                src_port, dst_port = struct.unpack_from(">HH", l4_data, 0)
            elif proto == 17 and len(l4_data) >= 4:
                proto_name = "UDP"
                src_port, dst_port = struct.unpack_from(">HH", l4_data, 0)
            payload_preview = l4_data[8:96].decode("latin-1", errors="ignore").strip()
            is_susp = dst_ip.startswith(("185.220.", "45.133.", "91.219.")) or dst_port in (4444, 8443, 9001, 1337)
            artifacts.append(
                {
                    "module": "network",
                    "artifact_type": "pcap_packet_flow",
                    "category": "Network Capture (PCAP)",
                    "title": f"[PCAP #{pkt_num} {proto_name}] {src_ip}:{src_port} -> {dst_ip}:{dst_port}",
                    "summary": f"{proto_name} packet ({orig_len} bytes) {src_ip}:{src_port} -> {dst_ip}:{dst_port} | Payload: {payload_preview[:80]}",
                    "timestamp": iso_ts,
                    "severity": "CRITICAL" if is_susp else "INFO",
                    "mitre_tactic": "Command and Control" if is_susp else None,
                    "mitre_technique": "T1071.001" if is_susp else None,
                    "is_suspicious": is_susp,
                    "attributes": {
                        "packet_number": pkt_num,
                        "protocol": proto_name,
                        "src_ip": src_ip,
                        "src_port": src_port,
                        "dst_ip": dst_ip,
                        "dst_port": dst_port,
                        "length": orig_len,
                        "payload_preview": payload_preview[:120],
                    },
                }
            )
    return artifacts


def analyze_network_evidence(file_path: Path, filename: str) -> List[Dict[str, Any]]:
    """Analyze binary PCAP files or JSON network flow logs."""
    raw_bytes = file_path.read_bytes()
    if raw_bytes[:4] in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4"):
        return parse_libpcap_binary(raw_bytes, filename)

    artifacts: List[Dict[str, Any]] = []
    try:
        data = json.loads(raw_bytes.decode("utf-8"))
        for flow in data.get("network_flows", []):
            src = f"{flow.get('src_ip')}:{flow.get('src_port')}"
            dst = f"{flow.get('dst_ip')}:{flow.get('dst_port')}"
            proto = flow.get("protocol", "TLSv1.3")
            susp = bool(flow.get("is_suspicious", False))
            artifacts.append(
                {
                    "module": "network",
                    "artifact_type": "network_flow",
                    "category": "Network Capture (NetFlow/PCAP)",
                    "title": f"[{proto} Flow] {src} -> {dst} ({flow.get('domain', '')})",
                    "summary": flow.get(
                        "summary",
                        f"{proto} flow {src} -> {dst} ({flow.get('bytes_sent', 0)}B sent, SNI/Host={flow.get('domain', 'N/A')})",
                    ),
                    "timestamp": flow.get("timestamp"),
                    "severity": flow.get("severity", "CRITICAL" if susp else "INFO"),
                    "mitre_tactic": flow.get("mitre_tactic", "Command and Control" if susp else None),
                    "mitre_technique": flow.get("mitre_technique", "T1071.001" if susp else None),
                    "is_suspicious": susp,
                    "attributes": flow,
                }
            )
    except Exception:
        pass
    return artifacts
