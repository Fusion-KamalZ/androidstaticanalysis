#!/usr/bin/env python3
"""
MobSF APK Scanner — Helper script for the Android Static Analysis skill.

Uploads an APK to a MobSF instance, triggers a scan, retrieves the JSON
report, and saves it locally.  Uses only Python standard-library modules
so there are zero external dependencies.

Usage:
    python mobsf_scan.py <mobsf_base_url> <api_key> <apk_path>
    python mobsf_scan.py --saved <apk_path>
    python mobsf_scan.py --save-config <mobsf_base_url> <api_key>
    python mobsf_scan.py --show-config

The first time the user provides URL + API key, this script automatically
saves them to a config file so they don't need to re-enter next time.
Use --saved to scan using previously saved credentials.

Exit codes:
    0  — success (report saved as mobsf_report.json next to the APK)
    1  — usage / argument error
    2  — upload failed
    3  — scan failed
    4  — report retrieval failed
"""

import json
import os
import sys
import uuid
import http.client
from urllib.parse import urlparse


# ──────────────────────────────────────────────
# Config persistence
# ──────────────────────────────────────────────

def _config_path() -> str:
    """Return the path to the persistent config file."""
    script_dir = os.path.dirname(os.path.abspath(__file__))
    config_dir = os.path.join(os.path.dirname(script_dir), "config")
    return os.path.join(config_dir, "mobsf_config.json")


def save_config(base_url: str, api_key: str) -> str:
    """Save MobSF credentials to the config file. Returns the file path."""
    path = _config_path()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    data = {"mobsf_url": base_url, "api_key": api_key}
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
    return path


def load_config() -> dict:
    """Load saved MobSF credentials. Returns dict with 'mobsf_url' and 'api_key', or empty dict."""
    path = _config_path()
    if not os.path.isfile(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if data.get("mobsf_url") and data.get("api_key"):
            return data
    except (json.JSONDecodeError, IOError):
        pass
    return {}


def show_config() -> None:
    """Print the current saved config."""
    cfg = load_config()
    if cfg:
        print(f"[*] Saved MobSF config:")
        print(f"    URL    : {cfg['mobsf_url']}")
        print(f"    API Key: {cfg['api_key'][:8]}{'*' * (len(cfg['api_key']) - 8)}")
        print(f"    File   : {_config_path()}")
    else:
        print("[*] No saved MobSF config found.")
        print(f"    Expected at: {_config_path()}")


# ──────────────────────────────────────────────
# Helpers
# ──────────────────────────────────────────────

def _build_multipart_body(file_path: str) -> tuple:
    """Build a multipart/form-data body containing the file.

    Returns (content_type, body_bytes).
    """
    boundary = uuid.uuid4().hex
    filename = os.path.basename(file_path)

    with open(file_path, "rb") as fh:
        file_data = fh.read()

    lines = []
    lines.append(f"--{boundary}".encode())
    lines.append(
        f'Content-Disposition: form-data; name="file"; filename="{filename}"'.encode()
    )
    lines.append(b"Content-Type: application/octet-stream")
    lines.append(b"")
    lines.append(file_data)
    lines.append(f"--{boundary}--".encode())
    lines.append(b"")

    body = b"\r\n".join(lines)
    content_type = f"multipart/form-data; boundary={boundary}"
    return content_type, body


def _post(base_url: str, path: str, api_key: str,
          body: bytes = b"", content_type: str = "application/x-www-form-urlencoded") -> dict:
    """Send a POST request and return the parsed JSON response."""
    parsed = urlparse(base_url)
    scheme = parsed.scheme or "http"
    host = parsed.hostname
    port = parsed.port or (443 if scheme == "https" else 8000)

    if scheme == "https":
        conn = http.client.HTTPSConnection(host, port, timeout=600)
    else:
        conn = http.client.HTTPConnection(host, port, timeout=600)

    headers = {
        "Authorization": api_key,
        "X-Mobsf-Api-Key": api_key,
        "Content-Type": content_type,
    }

    conn.request("POST", path, body=body, headers=headers)
    resp = conn.getresponse()
    raw = resp.read().decode("utf-8", errors="replace")
    conn.close()

    if resp.status not in (200, 201):
        raise RuntimeError(
            f"HTTP {resp.status} from {path}:\n{raw[:500]}"
        )

    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        raise RuntimeError(f"Non-JSON response from {path}:\n{raw[:500]}")


def _form_encode(params: dict) -> bytes:
    """URL-encode simple key=value pairs."""
    from urllib.parse import urlencode
    return urlencode(params).encode("utf-8")


# ──────────────────────────────────────────────
# Core workflow
# ──────────────────────────────────────────────

def upload_apk(base_url: str, api_key: str, apk_path: str) -> dict:
    """Upload the APK file to MobSF.  Returns the upload response JSON."""
    print(f"[*] Uploading {os.path.basename(apk_path)} to MobSF ...")
    content_type, body = _build_multipart_body(apk_path)
    result = _post(base_url, "/api/v1/upload", api_key,
                   body=body, content_type=content_type)
    print(f"[+] Upload OK — hash: {result.get('hash', 'N/A')}")
    return result


def scan_apk(base_url: str, api_key: str, upload_resp: dict) -> dict:
    """Start a static scan.  Returns the scan response JSON."""
    file_hash = upload_resp["hash"]
    file_name = upload_resp.get("file_name", "")
    scan_type = upload_resp.get("scan_type", "apk")

    print(f"[*] Starting scan (hash={file_hash[:12]}…) ...")
    body = _form_encode({
        "hash": file_hash,
        "file_name": file_name,
        "scan_type": scan_type,
    })
    result = _post(base_url, "/api/v1/scan", api_key, body=body)
    print("[+] Scan complete.")
    return result


def get_report(base_url: str, api_key: str, file_hash: str) -> dict:
    """Retrieve the JSON report for a completed scan."""
    print("[*] Fetching JSON report ...")
    body = _form_encode({"hash": file_hash})
    result = _post(base_url, "/api/v1/report_json", api_key, body=body)
    print("[+] Report retrieved.")
    return result


def get_scorecard(base_url: str, api_key: str, file_hash: str) -> dict:
    """Retrieve the scorecard for a completed scan (best-effort)."""
    try:
        body = _form_encode({"hash": file_hash})
        return _post(base_url, "/api/v1/scorecard", api_key, body=body)
    except Exception:
        return {}


# ──────────────────────────────────────────────
# Pretty-print summary
# ──────────────────────────────────────────────

def print_summary(report: dict) -> None:
    """Print a human-readable summary of key MobSF findings."""
    print("\n" + "=" * 60)
    print("  MobSF SCAN SUMMARY")
    print("=" * 60)

    # App info
    print(f"  App Name       : {report.get('app_name', 'N/A')}")
    print(f"  Package        : {report.get('package_name', 'N/A')}")
    print(f"  Version        : {report.get('version_name', 'N/A')}")
    print(f"  Security Score : {report.get('security_score', 'N/A')}/100")
    print(f"  Average CVSS   : {report.get('average_cvss', 'N/A')}")

    # Severity counts from code_analysis
    code = report.get("code_analysis", {})
    if isinstance(code, dict):
        severity_counts = {"high": 0, "warning": 0, "info": 0, "secure": 0}
        for _rule_id, details in code.items():
            sev = details.get("metadata", {}).get("severity", "info").lower()
            if sev in severity_counts:
                severity_counts[sev] += 1
            else:
                severity_counts["info"] += 1
        print(f"\n  Code Analysis Findings:")
        print(f"    High     : {severity_counts['high']}")
        print(f"    Warning  : {severity_counts['warning']}")
        print(f"    Info     : {severity_counts['info']}")
        print(f"    Secure   : {severity_counts['secure']}")

    # Manifest findings
    manifest = report.get("manifest_analysis", [])
    if isinstance(manifest, list) and manifest:
        sev_map = {}
        for item in manifest:
            sev = item.get("severity", item.get("stat", "info")).lower()
            sev_map[sev] = sev_map.get(sev, 0) + 1
        print(f"\n  Manifest Analysis Findings:")
        for sev, count in sorted(sev_map.items()):
            print(f"    {sev.title():10s}: {count}")

    # Network security
    ns = report.get("network_security", {})
    if ns:
        print(f"\n  Network Security Issues: {len(ns) if isinstance(ns, list) else 'see report'}")

    # Permissions
    perms = report.get("permissions", {})
    if isinstance(perms, dict):
        dangerous = [p for p, info in perms.items()
                     if isinstance(info, dict) and
                     info.get("status", "").lower() == "dangerous"]
        print(f"\n  Dangerous Permissions: {len(dangerous)}")
        for p in dangerous[:10]:
            print(f"    • {p}")
        if len(dangerous) > 10:
            print(f"    … and {len(dangerous) - 10} more")

    print("=" * 60 + "\n")


# ──────────────────────────────────────────────
# Entry point
# ──────────────────────────────────────────────

def _print_usage():
    print(__doc__)
    print("Usage:")
    print("  python mobsf_scan.py <mobsf_base_url> <api_key> <apk_path>   Scan (saves config for next time)")
    print("  python mobsf_scan.py --saved <apk_path>                      Scan using saved config")
    print("  python mobsf_scan.py --save-config <mobsf_base_url> <api_key>  Save config only")
    print("  python mobsf_scan.py --show-config                           Show saved config")
    print("")
    print("Arguments:")
    print("  mobsf_base_url   Base URL of your MobSF instance (e.g. http://192.168.1.10:8000)")
    print("  api_key          MobSF REST API key (found on the MobSF home page)")
    print("  apk_path         Path to the APK file to scan")
    print("")
    print("Output:")
    print("  Saves mobsf_report.json in the same directory as the APK.")


def main():
    # Handle special flags
    if "--help" in sys.argv or "-h" in sys.argv:
        _print_usage()
        sys.exit(0)

    if "--show-config" in sys.argv:
        show_config()
        sys.exit(0)

    if "--save-config" in sys.argv:
        idx = sys.argv.index("--save-config")
        if idx + 2 >= len(sys.argv):
            print("[!] Usage: --save-config <mobsf_base_url> <api_key>", file=sys.stderr)
            sys.exit(1)
        url = sys.argv[idx + 1].rstrip("/")
        key = sys.argv[idx + 2]
        path = save_config(url, key)
        print(f"[+] MobSF config saved to: {path}")
        sys.exit(0)

    # Determine base_url, api_key, apk_path
    if "--saved" in sys.argv:
        idx = sys.argv.index("--saved")
        if idx + 1 >= len(sys.argv):
            print("[!] Usage: --saved <apk_path>", file=sys.stderr)
            sys.exit(1)
        apk_path = sys.argv[idx + 1]
        cfg = load_config()
        if not cfg:
            print("[!] No saved MobSF config found. Run with --save-config first or provide URL + API key.", file=sys.stderr)
            sys.exit(1)
        base_url = cfg["mobsf_url"]
        api_key = cfg["api_key"]
        print(f"[*] Using saved config — URL: {base_url}")
    elif len(sys.argv) >= 4:
        base_url = sys.argv[1].rstrip("/")
        api_key = sys.argv[2]
        apk_path = sys.argv[3]
        # Auto-save config for next time
        path = save_config(base_url, api_key)
        print(f"[*] Config saved for next time: {path}")
    else:
        _print_usage()
        sys.exit(1)

    if not os.path.isfile(apk_path):
        print(f"[!] APK not found: {apk_path}", file=sys.stderr)
        sys.exit(1)

    # Step 1: Upload
    try:
        upload_resp = upload_apk(base_url, api_key, apk_path)
    except Exception as exc:
        print(f"[!] Upload failed: {exc}", file=sys.stderr)
        sys.exit(2)

    file_hash = upload_resp.get("hash")
    if not file_hash:
        print("[!] Upload response did not contain a hash.", file=sys.stderr)
        sys.exit(2)

    # Step 2: Scan
    try:
        scan_apk(base_url, api_key, upload_resp)
    except Exception as exc:
        print(f"[!] Scan failed: {exc}", file=sys.stderr)
        sys.exit(3)

    # Step 3: Get report
    try:
        report = get_report(base_url, api_key, file_hash)
    except Exception as exc:
        print(f"[!] Report retrieval failed: {exc}", file=sys.stderr)
        sys.exit(4)

    # Step 4: Get scorecard (optional, best-effort)
    scorecard = get_scorecard(base_url, api_key, file_hash)
    if scorecard:
        report["_scorecard"] = scorecard

    # Step 5: Save report
    out_dir = os.path.dirname(os.path.abspath(apk_path))
    out_path = os.path.join(out_dir, "mobsf_report.json")
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, ensure_ascii=False)
    print(f"[+] Full report saved to: {out_path}")

    # Step 6: Print summary
    print_summary(report)

    sys.exit(0)


if __name__ == "__main__":
    main()
