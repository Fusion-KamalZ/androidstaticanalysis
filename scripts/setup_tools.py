#!/usr/bin/env python3
"""
setup_tools.py — First-time prerequisite installer for Android Static Analysis Skill
======================================================================================
Downloads apktool, jadx, radare2, blutter, and hermes-dec into the skill's tools/ directory.
Also verifies Semgrep and Java availability.

Usage:
    python setup_tools.py           # Install missing tools, skip installed ones
    python setup_tools.py --force   # Re-download all tools regardless
    python setup_tools.py --check   # Show installation status without downloading

Exit codes:
    0  All tools ready (or --check completed).
    1  One or more tools failed to install.
"""

import argparse
import io
import json
import os
import shutil
import subprocess
import sys
import urllib.request
import zipfile
from pathlib import Path

# ──────────────────────────────────────────────
# Configuration
# ──────────────────────────────────────────────

SKILL_DIR = Path(__file__).resolve().parent.parent
TOOLS_DIR = SKILL_DIR / "tools"

# Pinned apktool version (update when a new stable release ships)
APKTOOL_VERSION = "2.9.3"
APKTOOL_JAR_URL = (
    f"https://github.com/iBotPeaches/Apktool/releases/download/"
    f"v{APKTOOL_VERSION}/apktool_{APKTOOL_VERSION}.jar"
)
APKTOOL_WRAPPER_URL = (
    "https://raw.githubusercontent.com/iBotPeaches/Apktool/master/scripts/windows/apktool.bat"
)

JADX_GITHUB = "skylot/jadx"

# Pinned radare2 version — update URL when upgrading
RADARE2_VERSION = "6.1.0"
RADARE2_ZIP_URL = "https://github.com/radareorg/radare2/releases/download/6.1.0/radare2-6.1.0-w64.zip"


# ──────────────────────────────────────────────
# Helpers
# ──────────────────────────────────────────────

def _print(icon: str, msg: str) -> None:
    print(f"  {icon}  {msg}", flush=True)


def _get_latest_release(repo: str) -> dict:
    """Return the latest GitHub release JSON for owner/repo."""
    url = f"https://api.github.com/repos/{repo}/releases/latest"
    req = urllib.request.Request(url, headers={"User-Agent": "setup_tools/1.0"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode())


def _download(url: str, dest: Path, label: str) -> None:
    """Stream-download url to dest, showing a simple progress counter."""
    _print("⬇️ ", f"Downloading {label} ...")
    req = urllib.request.Request(url, headers={"User-Agent": "setup_tools/1.0"})
    with urllib.request.urlopen(req, timeout=120) as resp, open(dest, "wb") as fh:
        total = int(resp.headers.get("Content-Length", 0))
        downloaded = 0
        chunk = 1024 * 256  # 256 KB
        while True:
            data = resp.read(chunk)
            if not data:
                break
            fh.write(data)
            downloaded += len(data)
            if total:
                pct = downloaded * 100 // total
                print(f"\r       {pct:3d}%  ({downloaded // 1024:,} KB)", end="", flush=True)
    print()  # newline after progress


def _extract_zip(zip_path: Path, dest_dir: Path) -> None:
    """Extract a zip archive to dest_dir."""
    with zipfile.ZipFile(zip_path, "r") as zf:
        zf.extractall(dest_dir)


def _check_java() -> tuple[bool, str]:
    """Return (available, version_string) for java on PATH."""
    try:
        result = subprocess.run(
            ["java", "-version"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if result.returncode == 0:
            version_line = (result.stderr or result.stdout).splitlines()[0].strip()
            return True, version_line
        return False, ""
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False, ""


def _check_semgrep() -> tuple[bool, str]:
    """Return (available, version_string) for semgrep on PATH."""
    try:
        if sys.platform == "win32":
            cmd = ["semgrep.exe", "--version"]
        else:
            cmd = ["semgrep", "--version"]
            
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=10,
        )
        if result.returncode == 0:
            return True, result.stdout.strip()
        return False, ""
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False, ""

# ──────────────────────────────────────────────
# Tool installers
# ──────────────────────────────────────────────

def install_apktool(force: bool) -> bool:
    """Install apktool.jar + apktool.bat into tools/apktool/."""
    dest_jar = TOOLS_DIR / "apktool" / "apktool.jar"
    dest_bat = TOOLS_DIR / "apktool" / "apktool.bat"
    dest_dir = TOOLS_DIR / "apktool"
    dest_dir.mkdir(parents=True, exist_ok=True)

    if not force and dest_jar.exists():
        _print("✅", f"apktool already installed  →  {dest_jar}")
        return True

    try:
        _download(APKTOOL_JAR_URL, dest_jar, f"apktool {APKTOOL_VERSION}")
        _download(APKTOOL_WRAPPER_URL, dest_bat, "apktool.bat wrapper")
        _print("✅", f"apktool {APKTOOL_VERSION} installed  →  {dest_dir}")
        return True
    except Exception as exc:
        _print("❌", f"apktool install FAILED: {exc}")
        return False


def install_jadx(force: bool) -> bool:
    """Install jadx (latest) into tools/jadx/ by extracting the no-jre zip."""
    dest_dir = TOOLS_DIR / "jadx"
    sentinel = dest_dir / "bin" / "jadx.bat"
    dest_dir.mkdir(parents=True, exist_ok=True)

    if not force and sentinel.exists():
        _print("✅", f"jadx already installed  →  {sentinel}")
        return True

    try:
        release = _get_latest_release(JADX_GITHUB)
        tag = release["tag_name"]

        # Prefer the no-jre zip (smaller); fall back to the plain zip
        assets = {a["name"]: a["browser_download_url"] for a in release.get("assets", [])}
        zip_name = next(
            (n for n in assets if n.endswith(".zip") and "no-jre" in n),
            next((n for n in assets if n.endswith(".zip")), None),
        )
        if not zip_name:
            _print("❌", "jadx: no zip asset found in latest release.")
            return False

        zip_url = assets[zip_name]
        tmp_zip = TOOLS_DIR / "jadx" / "_jadx_tmp.zip"

        _download(zip_url, tmp_zip, f"jadx {tag}")

        # Clear old contents (except the tmp zip) before extracting
        for item in dest_dir.iterdir():
            if item != tmp_zip:
                if item.is_dir():
                    shutil.rmtree(item)
                else:
                    item.unlink()

        _extract_zip(tmp_zip, dest_dir)
        tmp_zip.unlink(missing_ok=True)

        # Some releases nest everything under a subdirectory — flatten if needed
        subdirs = [d for d in dest_dir.iterdir() if d.is_dir()]
        if len(subdirs) == 1 and not sentinel.exists():
            subdir = subdirs[0]
            for item in subdir.iterdir():
                shutil.move(str(item), str(dest_dir / item.name))
            subdir.rmdir()

        _print("✅", f"jadx {tag} installed  →  {dest_dir}")
        return True
    except Exception as exc:
        _print("❌", f"jadx install FAILED: {exc}")
        return False


def install_radare2(force: bool) -> bool:
    """Install radare2 (pinned Windows w64 zip) into tools/radare2/."""
    dest_dir = TOOLS_DIR / "radare2"
    sentinel = dest_dir / "bin" / "rabin2.exe"
    dest_dir.mkdir(parents=True, exist_ok=True)

    if not force and sentinel.exists():
        _print("✅", f"radare2 already installed  →  {sentinel}")
        return True

    try:
        tmp_zip = dest_dir / "_r2_tmp.zip"

        _download(RADARE2_ZIP_URL, tmp_zip, f"radare2 {RADARE2_VERSION}")

        # Clear old contents before extracting
        for item in dest_dir.iterdir():
            if item != tmp_zip:
                if item.is_dir():
                    shutil.rmtree(item)
                else:
                    item.unlink()

        _extract_zip(tmp_zip, dest_dir)
        tmp_zip.unlink(missing_ok=True)

        # The w64 zip extracts into a single top-level folder (e.g. radare2-6.1.0-w64/)
        # Flatten it so tools/radare2/bin/rabin2.exe is at the expected path.
        subdirs = [d for d in dest_dir.iterdir() if d.is_dir()]
        if len(subdirs) == 1 and not sentinel.exists():
            subdir = subdirs[0]
            for item in subdir.iterdir():
                shutil.move(str(item), str(dest_dir / item.name))
            subdir.rmdir()

        # Safety net: if bin/ doesn't exist yet but .exe files are loose, create bin/
        if not sentinel.exists():
            loose_rabin2 = dest_dir / "rabin2.exe"
            if loose_rabin2.exists():
                bin_dir = dest_dir / "bin"
                bin_dir.mkdir(exist_ok=True)
                for exe in dest_dir.glob("*.exe"):
                    shutil.copy2(exe, bin_dir / exe.name)
                _print("ℹ️ ", "rabin2.exe copied into bin/ subdirectory")

        if not sentinel.exists():
            _print("❌", f"radare2: rabin2.exe not found after extraction at {sentinel}")
            return False

        _print("✅", f"radare2 {RADARE2_VERSION} installed  →  {dest_dir}")
        return True
    except Exception as exc:
        _print("❌", f"radare2 install FAILED: {exc}")
        return False


def install_blutter(force: bool) -> bool:
    """Install blutter (latest main zip) into tools/blutter/."""
    dest_dir = TOOLS_DIR / "blutter"
    sentinel = dest_dir / "blutter.py"
    dest_dir.mkdir(parents=True, exist_ok=True)

    if not force and sentinel.exists():
        _print("✅", f"blutter already installed  →  {sentinel}")
        return True

    try:
        zip_url = "https://github.com/worawit/blutter/archive/refs/heads/main.zip"
        tmp_zip = dest_dir / "_blutter_tmp.zip"
        _download(zip_url, tmp_zip, "blutter main branch")

        # Clear old contents
        for item in dest_dir.iterdir():
            if item != tmp_zip:
                if item.is_dir():
                    shutil.rmtree(item)
                else:
                    item.unlink()

        _extract_zip(tmp_zip, dest_dir)
        tmp_zip.unlink(missing_ok=True)

        # Flatten blutter-main dir
        subdirs = [d for d in dest_dir.iterdir() if d.is_dir()]
        if len(subdirs) == 1 and not sentinel.exists():
            subdir = subdirs[0]
            for item in subdir.iterdir():
                shutil.move(str(item), str(dest_dir / item.name))
            subdir.rmdir()

        _print("✅", f"blutter installed  →  {dest_dir}")
        return True
    except Exception as exc:
        _print("❌", f"blutter install FAILED: {exc}")
        return False


def _check_pip_package(name: str) -> tuple[bool, str]:
    """Check if a pip package is installed and return its version."""
    try:
        result = subprocess.run(
            [sys.executable, "-m", "pip", "show", name],
            capture_output=True, text=True, timeout=10
        )
        if result.returncode == 0:
            for line in result.stdout.splitlines():
                if line.startswith("Version:"):
                    return True, line.split(":", 1)[1].strip()
            return True, "unknown"
        return False, ""
    except Exception:
        return False, ""


def install_hermes_dec(force: bool) -> bool:
    """Install hermes-dec via pip."""
    ok, ver = _check_pip_package("hermes-dec")
    if not force and ok:
        _print("✅", f"hermes-dec already installed  →  v{ver}")
        return True

    try:
        _print("⬇️ ", "Installing hermes-dec via pip...")
        result = subprocess.run(
            [sys.executable, "-m", "pip", "install", "-U", "hermes-dec"],
            capture_output=True, text=True, timeout=60
        )
        if result.returncode == 0:
            _, new_ver = _check_pip_package("hermes-dec")
            _print("✅", f"hermes-dec v{new_ver} installed.")
            return True
        else:
            _print("❌", f"pip install hermes-dec failed:\n{result.stderr}")
            return False
    except Exception as exc:
        _print("❌", f"hermes-dec install FAILED: {exc}")
        return False


# ──────────────────────────────────────────────
# Status check (--check mode)
# ──────────────────────────────────────────────

def _check_status() -> None:
    """Print current installation status for all tools — no downloads."""
    tools = {
        "apktool":    (TOOLS_DIR / "apktool" / "apktool.jar", APKTOOL_VERSION),
        "jadx":       (TOOLS_DIR / "jadx" / "bin" / "jadx.bat", "latest"),
        "radare2":    (TOOLS_DIR / "radare2" / "bin" / "rabin2.exe", RADARE2_VERSION),
        "blutter":    (TOOLS_DIR / "blutter" / "blutter.py", "main"),
    }
    all_ok = True
    for name, (sentinel, ver) in tools.items():
        if sentinel.exists():
            _print("✅", f"{name:<10}  v{ver:<12}  → {sentinel}")
        else:
            _print("❌", f"{name:<10}  NOT INSTALLED  (expected: {sentinel})")
            all_ok = False
            
    # Check PIP packages
    ok, ver = _check_pip_package("hermes-dec")
    if ok:
        _print("✅", f"{'hermes-dec':<10}  v{ver:<12}  → (pip package)")
    else:
        _print("❌", f"{'hermes-dec':<10}  NOT INSTALLED  (expected: pip package)")
        all_ok = False
    print()
    if all_ok:
        _print("✅", "All tools present. Use --force to re-download.")
    else:
        _print("⚠️ ", "Some tools missing. Run without --check to install them.")


# ──────────────────────────────────────────────
# Entry point
# ──────────────────────────────────────────────

def main() -> int:
    parser = argparse.ArgumentParser(
        description="Install analysis tools for the Android Static Analysis Skill.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="  (no flags)   Install missing tools, skip installed ones\n"
               "  --force      Re-download all tools regardless\n"
               "  --check      Show status without downloading",
    )
    parser.add_argument("--force", action="store_true", help="Re-download all tools even if already present.")
    parser.add_argument("--check", action="store_true", help="Show installation status without downloading.")
    args = parser.parse_args()

    print()
    print("╔══════════════════════════════════════════════════════╗")
    print("║   Android Static Analysis — Prerequisite Setup      ║")
    print("╚══════════════════════════════════════════════════════╝")
    print(f"  Tools directory: {TOOLS_DIR}")
    print()

    # Java check — display version string if found
    java_ok, java_ver = _check_java()
    if java_ok:
        _print("✅", f"Java: {java_ver}")
    else:
        _print("⚠️ ", "WARNING: 'java' not found on PATH.")
        _print("   ", "apktool and jadx require Java 8+. Install JDK and retry.")
        
    # Semgrep check
    semgrep_ok, semgrep_ver = _check_semgrep()
    if semgrep_ok:
        _print("✅", f"Semgrep: {semgrep_ver}")
    else:
        _print("⚠️ ", "WARNING: 'semgrep' not found on PATH.")
        _print("   ", "Install via 'pip install semgrep' for enhanced data-flow analysis.")
    print()

    # --check mode: show status only, no downloads
    if args.check:
        _check_status()
        return 0

    results = {}

    print("── apktool ─────────────────────────────────────────────")
    results["apktool"] = install_apktool(args.force)

    print()
    print("── jadx ────────────────────────────────────────────────")
    results["jadx"] = install_jadx(args.force)

    print()
    print("── radare2 ─────────────────────────────────────────────")
    results["radare2"] = install_radare2(args.force)

    print()
    print("── blutter ─────────────────────────────────────────────")
    results["blutter"] = install_blutter(args.force)

    print()
    print("── hermes-dec ──────────────────────────────────────────")
    results["hermes-dec"] = install_hermes_dec(args.force)

    print()
    failed = [name for name, ok in results.items() if not ok]
    if failed:
        _print("❌", f"Setup INCOMPLETE — failed tools: {', '.join(failed)}")
        print("     Check your internet connection and retry.")
        print()
        return 1

    _print("✅", "All tools ready. You can now run the Android Static Analysis Skill.")
    print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
