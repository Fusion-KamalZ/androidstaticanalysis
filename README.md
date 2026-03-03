# Android Static Analysis Skill — Setup Guide

> **Skill for:** [Antigravity](https://antigravity.dev) AI Coding Assistant  
> **Repo:** [Fusion-KamalZ/androidstaticanalysis](https://github.com/Fusion-KamalZ/androidstaticanalysis)  
> **Covers:** OWASP MASVS v2 · Produces `security_report.md` + `attack_surface.md`

---

## Prerequisites

- **Python 3.6+** (must be on PATH)
- **Java 8+** (required by apktool & jadx — must be on PATH)
- **Internet access** on first run (tools are auto-downloaded)

---

## Install

### Option A — Clone directly into the skills folder (recommended)

```powershell
# Windows (PowerShell)
git clone https://github.com/Fusion-KamalZ/androidstaticanalysis `
    "$env:USERPROFILE\.gemini\antigravity\skills\androidstaticanalysis"
```

```bash
# macOS / Linux
git clone https://github.com/Fusion-KamalZ/androidstaticanalysis \
    ~/.gemini/antigravity/skills/androidstaticanalysis
```

---

### Option B — Manual copy

1. Download or extract the skill folder.
2. Copy it to the Antigravity skills directory:

| OS | Skills directory |
|----|-----------------|
| Windows | `%USERPROFILE%\.gemini\antigravity\skills\` |
| macOS / Linux | `~/.gemini/antigravity/skills/` |

The final structure should be:

```
~/.gemini/antigravity/skills/
└── androidstaticanalysis/
    ├── SKILL.md
    ├── README.md
    ├── scripts/
    │   ├── setup_tools.py
    │   └── mobsf_scan.py
    ├── tools/
    │   ├── apktool/
    │   ├── jadx/
    │   └── radare2/
    └── references/
        ├── CHECKLIST.md
        └── RECONNAISSANCE.md
```

---

## First-Time Tool Setup

After cloning, run the prerequisite setup script **once**. It automatically downloads apktool, jadx, and radare2 into the `tools/` folder:

```powershell
# Windows
python "$env:USERPROFILE\.gemini\antigravity\skills\androidstaticanalysis\scripts\setup_tools.py"
```

```bash
# macOS / Linux
python ~/.gemini/antigravity/skills/androidstaticanalysis/scripts/setup_tools.py
```

Expected output (first run):

```
╔══════════════════════════════════════════════════════╗
║   Android Static Analysis — Prerequisite Setup      ║
╚══════════════════════════════════════════════════════╝
  Tools directory: ...

── apktool ──────────────────────────────────────────────
  ⬇️   Downloading apktool 2.9.3 ...
  ✅  apktool 2.9.3 installed

── jadx ─────────────────────────────────────────────────
  ⬇️   Downloading jadx v1.5.x ...
  ✅  jadx v1.5.x installed

── radare2 ──────────────────────────────────────────────
  ⬇️   Downloading radare2 6.1.0 ...
  ✅  radare2 6.1.0 installed

  ✅  All tools ready. You can now run the Android Static Analysis Skill.
```

Subsequent runs detect installed tools instantly (idempotent). To force a full re-download:

```bash
python setup_tools.py --force
```

---

## Usage & Prompt Examples

1. Open Antigravity and start a new conversation.
2. The agent will automatically detect and use this skill when you ask it to analyze an APK.

**Example Prompts:**

*Standard static analysis:*
> "Analyze this APK for security vulnerabilities using your android static analysis skill. The file is located at `C:\Users\admin\Downloads\app-release.apk`."

*Analysis with MobSF integration (First time / Setting config):*
> "Run a full static pentest on `C:\Users\admin\Downloads\target.apk`. I have a local instance of MobSF running. Please use `http://127.0.0.1:8000` as the MobSF IP and `YOUR_MOBSF_API_KEY_HERE` as the API key to supplement your static findings."

*Analysis with MobSF integration (Using saved config):*
> "Please analyze `/tmp/app.apk` and include MobSF scanning using my previously saved config."

---

## Tool Versions

| Tool | Version | Source |
|------|---------|--------|
| apktool | 2.9.3 (pinned) | [iBotPeaches/Apktool](https://github.com/iBotPeaches/Apktool) |
| jadx | latest release | [skylot/jadx](https://github.com/skylot/jadx) |
| radare2 | 6.1.0 (pinned) | [radareorg/radare2](https://github.com/radareorg/radare2) |

To update a pinned version, edit the constants at the top of `scripts/setup_tools.py`.

---

## Optional: MobSF Integration

For enhanced scanning, run a local [MobSF](https://github.com/MobSF/Mobile-Security-Framework-MobSF) instance and provide the URL + API key when prompted during analysis. The skill uses `scripts/mobsf_scan.py` to interface with it.
