"""Chapter 6.2: Browser Artifact Analysis Module (Google Chrome, Mozilla Firefox, Microsoft Edge)."""

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional


SUSPICIOUS_URL_INDICATORS = (
    ".docm",
    ".xlsm",
    ".hta",
    ".ps1",
    ".scr",
    ".vbs",
    "payload",
    "invoice_urgent",
    "c2",
    "pastebin",
    "temp-share",
    "evil",
    "nightfall",
    "ransom",
    "185.220.101.",
    "45.133.1.",
    "onion",
)


def webkit_to_iso(webkit_microseconds: int) -> Optional[str]:
    """Convert Chrome/Edge WebKit timestamp (microseconds since 1601-01-01 UTC) to ISO-8601."""
    if not webkit_microseconds or webkit_microseconds <= 0:
        return None
    try:
        unix_ts = (webkit_microseconds - 11644473600000000) / 1_000_000.0
        if unix_ts < 0 or unix_ts > 4102444800:
            return None
        return datetime.fromtimestamp(unix_ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception:
        return None


def prtime_to_iso(prtime_microseconds: int) -> Optional[str]:
    """Convert Mozilla Firefox PRTime (microseconds since 1970-01-01 UTC) to ISO-8601."""
    if not prtime_microseconds or prtime_microseconds <= 0:
        return None
    try:
        unix_ts = prtime_microseconds / 1_000_000.0
        return datetime.fromtimestamp(unix_ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception:
        return None


def is_url_suspicious(url: str, target_path: str = "") -> bool:
    combined = f"{url} {target_path}".lower()
    return any(ind in combined for ind in SUSPICIOUS_URL_INDICATORS)


def extract_browser_sqlite(file_path: Path, filename: str) -> List[Dict[str, Any]]:
    """Extract History, Downloads, Cookies, and Cache entries from real Chrome, Edge, or Firefox SQLite DBs."""
    artifacts: List[Dict[str, Any]] = []
    lower_name = filename.lower()
    browser_name = "Microsoft Edge" if "edge" in lower_name else ("Mozilla Firefox" if "firefox" in lower_name or "places" in lower_name else "Google Chrome")

    conn = sqlite3.connect(str(file_path))
    conn.row_factory = sqlite3.Row
    try:
        tables = {
            r["name"]
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }

        # Chrome / Edge History (`urls` table)
        if "urls" in tables:
            rows = conn.execute(
                "SELECT url, title, visit_count, last_visit_time FROM urls ORDER BY last_visit_time ASC"
            ).fetchall()
            for r in rows:
                url = r["url"] or ""
                title = r["title"] or url
                ts = webkit_to_iso(r["last_visit_time"])
                susp = is_url_suspicious(url)
                artifacts.append(
                    {
                        "module": "browser",
                        "artifact_type": "browser_history",
                        "category": f"{browser_name} - History",
                        "title": f"[{browser_name} Visit] {title[:80]}",
                        "summary": f"Visited {url} (visit_count={r['visit_count']})",
                        "timestamp": ts,
                        "severity": "HIGH" if susp else "INFO",
                        "mitre_tactic": "Initial Access" if susp else None,
                        "mitre_technique": "T1566.002" if susp else None,
                        "is_suspicious": susp,
                        "attributes": {
                            "browser": browser_name,
                            "url": url,
                            "page_title": title,
                            "visit_count": r["visit_count"],
                            "last_visit_time": ts,
                        },
                    }
                )

        # Chrome / Edge Downloads (`downloads` table)
        if "downloads" in tables:
            rows = conn.execute(
                "SELECT target_path, tab_url, total_bytes, start_time, mime_type FROM downloads ORDER BY start_time ASC"
            ).fetchall()
            for r in rows:
                target = r["target_path"] or ""
                tab_url = r["tab_url"] or ""
                ts = webkit_to_iso(r["start_time"])
                susp = is_url_suspicious(tab_url, target)
                artifacts.append(
                    {
                        "module": "browser",
                        "artifact_type": "browser_download",
                        "category": f"{browser_name} - Downloads",
                        "title": f"[{browser_name} Download] {Path(target.replace(chr(92), '/')).name or target}",
                        "summary": f"Downloaded {target} ({r['total_bytes']} bytes) from {tab_url}",
                        "timestamp": ts,
                        "severity": "CRITICAL" if susp else "INFO",
                        "mitre_tactic": "Initial Access" if susp else None,
                        "mitre_technique": "T1566.001" if susp else None,
                        "is_suspicious": susp,
                        "attributes": {
                            "browser": browser_name,
                            "target_path": target,
                            "source_url": tab_url,
                            "total_bytes": r["total_bytes"],
                            "mime_type": r["mime_type"],
                        },
                    }
                )

        # Chrome / Edge Cookies (`cookies` table)
        if "cookies" in tables:
            rows = conn.execute(
                "SELECT host_key, name, path, creation_utc, is_httponly, is_secure FROM cookies ORDER BY creation_utc ASC"
            ).fetchall()
            for r in rows:
                host = r["host_key"] or ""
                cname = r["name"] or ""
                ts = webkit_to_iso(r["creation_utc"])
                susp = is_url_suspicious(host, cname)
                artifacts.append(
                    {
                        "module": "browser",
                        "artifact_type": "browser_cookie",
                        "category": f"{browser_name} - Cookies",
                        "title": f"[{browser_name} Cookie] {host} ({cname})",
                        "summary": f"Cookie '{cname}' on host {host} (secure={bool(r['is_secure'])}, httponly={bool(r['is_httponly'])})",
                        "timestamp": ts,
                        "severity": "HIGH" if susp else "INFO",
                        "mitre_tactic": "Credential Access" if susp else None,
                        "mitre_technique": "T1539" if susp else None,
                        "is_suspicious": susp,
                        "attributes": {
                            "browser": browser_name,
                            "host_key": host,
                            "cookie_name": cname,
                            "path": r["path"],
                            "is_secure": bool(r["is_secure"]),
                            "is_httponly": bool(r["is_httponly"]),
                        },
                    }
                )

        # Chrome / Edge Cache (`cache_entries` table if present)
        if "cache_entries" in tables:
            rows = conn.execute(
                "SELECT resource_url, content_type, payload_size, cached_at_webkit, sha256_payload FROM cache_entries"
            ).fetchall()
            for r in rows:
                url = r["resource_url"] or ""
                ts = webkit_to_iso(r["cached_at_webkit"])
                susp = is_url_suspicious(url)
                artifacts.append(
                    {
                        "module": "browser",
                        "artifact_type": "browser_cache",
                        "category": f"{browser_name} - Cache",
                        "title": f"[{browser_name} Cache] {url[:75]}",
                        "summary": f"Cached resource {url} ({r['content_type']}, {r['payload_size']} bytes, SHA256={r['sha256_payload']})",
                        "timestamp": ts,
                        "severity": "HIGH" if susp else "INFO",
                        "mitre_tactic": "Command and Control" if susp else None,
                        "mitre_technique": "T1105" if susp else None,
                        "is_suspicious": susp,
                        "attributes": dict(r),
                    }
                )

        # Mozilla Firefox (`moz_places`)
        if "moz_places" in tables:
            rows = conn.execute(
                "SELECT url, title, visit_count, last_visit_date FROM moz_places ORDER BY last_visit_date ASC"
            ).fetchall()
            for r in rows:
                url = r["url"] or ""
                title = r["title"] or url
                ts = prtime_to_iso(r["last_visit_date"])
                susp = is_url_suspicious(url)
                artifacts.append(
                    {
                        "module": "browser",
                        "artifact_type": "browser_history",
                        "category": "Mozilla Firefox - History",
                        "title": f"[Mozilla Firefox Visit] {title[:80]}",
                        "summary": f"Visited {url} (visit_count={r['visit_count']})",
                        "timestamp": ts,
                        "severity": "HIGH" if susp else "INFO",
                        "mitre_tactic": "Initial Access" if susp else None,
                        "mitre_technique": "T1566.002" if susp else None,
                        "is_suspicious": susp,
                        "attributes": {
                            "browser": "Mozilla Firefox",
                            "url": url,
                            "page_title": title,
                            "visit_count": r["visit_count"],
                        },
                    }
                )
    finally:
        conn.close()
    return artifacts


def analyze_browser_evidence(file_path: Path, filename: str) -> List[Dict[str, Any]]:
    """Analyze browser SQLite databases or JSON artifact bundles for Chrome, Firefox, and Edge."""
    raw = file_path.read_bytes()
    if raw[:15] == b"SQLite format 3":
        return extract_browser_sqlite(file_path, filename)

    artifacts: List[Dict[str, Any]] = []
    try:
        data = json.loads(raw.decode("utf-8"))
        entries = data.get("browser_artifacts", []) if isinstance(data, dict) else data
        for item in entries:
            browser = item.get("browser", "Google Chrome")
            atype = item.get("artifact_type", "history")
            url = item.get("url", "")
            target = item.get("target_path", "")
            susp = bool(item.get("is_suspicious", is_url_suspicious(url, target)))
            artifacts.append(
                {
                    "module": "browser",
                    "artifact_type": f"browser_{atype}",
                    "category": f"{browser} - {atype.capitalize()}",
                    "title": item.get("title", f"[{browser} {atype.capitalize()}] {url or target}"),
                    "summary": item.get("summary", f"{browser} {atype}: {url} {target}"),
                    "timestamp": item.get("timestamp"),
                    "severity": item.get("severity", "HIGH" if susp else "INFO"),
                    "mitre_tactic": item.get("mitre_tactic", "Initial Access" if susp else None),
                    "mitre_technique": item.get("mitre_technique", "T1566.001" if susp else None),
                    "is_suspicious": susp,
                    "attributes": item,
                }
            )
    except Exception:
        pass
    return artifacts
