#!/usr/bin/env python3
"""Read-only Sleuth Kit collector that extracts artifacts from .E01/.dd images and pushes them to OpenDFIR."""

import argparse
import base64
import json
import re
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path
from typing import Dict, List, Optional, Tuple


def run_cmd(cmd: List[str]) -> str:
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"Command failed ({' '.join(cmd)}): {res.stderr.strip()}")
    return res.stdout


def api_json(base_url: str, path: str, payload: Optional[Dict] = None, method: str = "GET") -> Dict:
    url = f"{base_url.rstrip('/')}{path}"
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json", "X-Investigator": "Med"}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", errors="ignore")
        raise RuntimeError(f"API {method} {path} failed ({e.code}): {body}") from e


def detect_ntfs_offset(raw_image: Path) -> int:
    out = run_cmd(["mmls", str(raw_image)])
    for line in out.splitlines():
        if "NTFS" in line.upper() or "0x07" in line:
            parts = line.split()
            for tok in parts[2:]:
                if tok.isdigit():
                    return int(tok)
    raise RuntimeError("Could not find an NTFS partition in mmls output.")


def find_target_inodes(raw_image: Path, offset: int, limit_pf: int = 10) -> List[Tuple[str, str, str]]:
    """Return list of (inode, filename, evidence_type)."""
    targets: List[Tuple[str, str, str]] = [("0", "ntfs_mft.bin", "disk_image")]
    out = run_cmd(["fls", "-o", str(offset), "-r", "-p", str(raw_image)])

    pf_count = 0
    for line in out.splitlines():
        m = re.match(r"^[r-]/[r-]\s+\*?\s*([0-9]+(?:-[0-9]+-[0-9]+)?):\s+(.+)$", line.strip())
        if not m:
            continue
        inode, full_path = m.group(1), m.group(2).strip()
        name = Path(full_path).name
        lower = name.lower()

        if lower in ("history", "places.sqlite") and ("chrome" in full_path.lower() or "edge" in full_path.lower() or "mozilla" in full_path.lower() or "firefox" in full_path.lower()):
            safe_name = f"{Path(full_path).parent.name}_{name}.sqlite".replace(" ", "_")
            targets.append((inode, safe_name, "browser_profile"))
        elif lower.endswith(".pf") and pf_count < limit_pf:
            targets.append((inode, name, "log_file"))
            pf_count += 1

    return targets


def main() -> None:
    parser = argparse.ArgumentParser(description="Extract artifacts from .E01/.dd and ingest into OpenDFIR")
    parser.add_argument("image", type=Path, help="Path to .E01, .dd, or .raw disk image")
    parser.add_argument("--api-url", default="http://127.0.0.1:8080", help="OpenDFIR server URL")
    parser.add_argument("--case-id", default=None, help="Existing case ID/number (creates new case if omitted)")
    parser.add_argument("--case-title", default=None, help="Title if creating a new case")
    parser.add_argument("--host", default="DISK-IMAGE-HOST", help="Source hostname label")
    parser.add_argument("--max-prefetch", type=int, default=10, help="Max .pf files to extract")
    args = parser.parse_args()

    if not args.image.exists():
        sys.exit(f"Error: Disk image not found: {args.image}")

    with tempfile.TemporaryDirectory(prefix="opendfir_collect_") as tmp:
        tmp_dir = Path(tmp)
        ewf_mnt: Optional[Path] = None
        raw_image = args.image

        try:
            if args.image.suffix.lower() == ".e01":
                ewf_mnt = tmp_dir / "ewf_mnt"
                ewf_mnt.mkdir()
                print(f"[*] Mounting E01 read-only: {args.image.name}")
                run_cmd(["ewfmount", str(args.image), str(ewf_mnt)])
                raw_image = ewf_mnt / "ewf1"

            offset = detect_ntfs_offset(raw_image)
            print(f"[*] Detected NTFS partition at sector offset {offset}")

            targets = find_target_inodes(raw_image, offset, limit_pf=args.max_prefetch)
            print(f"[*] Found {len(targets)} artifacts to extract ($MFT + browser/prefetch)")

            case_id = args.case_id
            if not case_id:
                title = args.case_title or f"Disk Investigation — {args.image.name}"
                created = api_json(
                    args.api_url,
                    "/api/v1/cases",
                    payload={
                        "title": title,
                        "description": f"Automated Sleuth Kit extraction from {args.image.name}",
                        "severity": "HIGH",
                        "tags": ["DiskImage", "SleuthKit"],
                    },
                    method="POST",
                )
                case_id = created["case"]["id"]
                print(f"[+] Created OpenDFIR case: {created['case']['case_number']} ({case_id})")

            for inode, filename, ev_type in targets:
                out_file = tmp_dir / filename
                with out_file.open("wb") as fh:
                    subprocess.run(
                        ["icat", "-o", str(offset), str(raw_image), inode],
                        stdout=fh,
                        check=True,
                    )
                raw_bytes = out_file.read_bytes()
                if not raw_bytes or len(raw_bytes) > 95 * 1024 * 1024:
                    print(f"[-] Skipping {filename} (empty or >95 MB)")
                    continue

                api_json(
                    args.api_url,
                    f"/api/v1/cases/{case_id}/evidence",
                    payload={
                        "filename": filename,
                        "evidence_type": ev_type,
                        "source_host": args.host,
                        "content_base64": base64.b64encode(raw_bytes).decode("ascii"),
                    },
                    method="POST",
                )
                print(f"[+] Ingested {filename} ({len(raw_bytes):,} bytes) -> {ev_type}")

            print(f"\n[✓] Done! Open {args.api_url}/?case={case_id} to investigate.")
        finally:
            if ewf_mnt and ewf_mnt.exists():
                subprocess.run(["fusermount", "-u", str(ewf_mnt)], capture_output=True)


if __name__ == "__main__":
    main()
