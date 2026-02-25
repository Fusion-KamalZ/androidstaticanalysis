---
name: androidstaticanalysis
description: Android APK static security analysis with optional MobSF. Covers OWASP MASVS v2 (Storage, Crypto, Auth, Network, Platform, Code, Resilience, Privacy). Produces security_report.md + attack_surface.md.
compatibility: Java 8+, Python 3.6+, Windows x64.
metadata:
  author: antigravity-user
  version: "7.0"
---

# Android Static Analysis Skill

Decompile the APK, analyze everything, produce two output files. Think like a penetration tester — assess severity, exploitability, and risk from full context. No false positives.

---

## Tools

Skill directory: `c:\Users\admin\.gemini\antigravity\skills\androidstaticanalysis\`

```
<skill_dir>/tools/jadx/bin/jadx.bat          # DEX → Java
<skill_dir>/tools/apktool/apktool.jar        # APK → manifest, resources, smali, assets
<skill_dir>/tools/radare2/bin/rabin2.exe     # Native .so analysis
<skill_dir>/scripts/mobsf_scan.py            # MobSF REST API helper
```

```bash
# Decompile
<jadx> -d <out>/jadx_output <apk>
java -jar <apktool> d -f -o <out>/apktool_output <apk>

# Native libs
<rabin2> -I <so>    # protection flags
<rabin2> -i <so>    # imports
<rabin2> -zz <so>   # strings
```

Run both jadx and apktool for every analysis.

---

## Phase -1: Prerequisites (ALWAYS RUN FIRST)

**Before anything else**, run the prerequisite setup script to ensure all tools are installed:

```bash
python <skill_dir>/scripts/setup_tools.py
```

- If all tools are already present it exits instantly (idempotent).
- If a tool is missing it downloads the latest stable release from GitHub automatically.
- If the script exits with a **non-zero code**, stop and report the error to the user — do not proceed with analysis.
- Pass `--force` to re-download all tools regardless of current state.

> **Java requirement:** apktool and jadx both require **Java 8+** on the system PATH. If `setup_tools.py` warns that `java` is not found, ask the user to install the JDK before continuing.

---

## Analysis Phases

Work through every phase. Collect intelligence (endpoints, keys, SDKs, cloud services) into `attack_surface.md` throughout.

### Phase 0: Reconnaissance

Before decompiling, determine:
- Package name, version, size
- Technology stack (React Native / Flutter / Cordova / Xamarin / Unity / Native) — check assets/lib after apktool decode
- APK signing: scheme version, cert subject/validity/algorithm — flag test certs or weak signing

### Phase 0.5: MobSF (Optional)

```bash
python <skill_dir>/scripts/mobsf_scan.py --show-config
```

If saved config exists → ask user to confirm. If not → ask for URL + API key. If declined → skip.

```bash
# With saved config
python <skill_dir>/scripts/mobsf_scan.py --saved <apk>
# With new config
python <skill_dir>/scripts/mobsf_scan.py <url> <api_key> <apk>
```

Read `mobsf_report.json` — note security score, CVSS, code/manifest/network findings, permissions, secrets. Carry forward as supplementary evidence through all phases. Do not blindly trust MobSF — revalidate everything.

### Phase 1: Decompile

Run both tools. Confirm success. Note any obfuscation issues.

### Phase 2: Manifest Analysis

Read `apktool_output/AndroidManifest.xml` fully. Assess:
- Debug mode, backup, cleartext traffic flags
- Network security config (read the referenced XML)
- Min/target SDK versions
- All exported components (activities, services, receivers, providers) — check permissions
- Requested permissions — flag unnecessary ones
- Deep links and URL schemes — hijacking risk
- Launch mode + task affinity — task hijacking risk
- Content provider URI permissions scope

### Phase 3: Source Code Analysis

Browse jadx output. Start with auth, crypto, network, security, API, storage packages.

| Area | Key Focus |
|------|-----------|
| **3a. Secrets** | Hardcoded API keys, tokens, passwords, certs, encoded credentials. Verify each is real and active before flagging. |
| **3b. Crypto** | Algorithms, modes, key sizes, hardcoded keys/IVs, secure random usage, custom crypto. |
| **3c. Network** | TLS everywhere, custom TrustManager/HostnameVerifier (read full impl), cert pinning, token exposure in URLs/logs. |
| **3d. Storage** | SharedPreferences encryption, SQLite encryption, external storage writes, cache/temp files. |
| **3e. WebView** | JS enabled, file access, JS interfaces, user-controlled URLs, SSL error handling, mixed content. |
| **3f. Auth** | Session management, client-side auth bypass, biometric crypto binding, JWT validation. |
| **3g. Leakage** | Log statements, clipboard, keyboard cache, screenshot protection, crash/analytics payloads. |
| **3h. Injection** | SQL (rawQuery/execSQL), content provider queries, shell commands with external input. |
| **3i. IPC** | Implicit intents with sensitive data, PendingIntent mutability, broadcast protection, deep link validation. |
| **3j. Runtime Protection** | Root/emulator/debugger detection, integrity checks, anti-hook, attestation. Absence matters more for high-value apps. |
| **3k. Third-Party** | Known CVEs in library versions, SDK data collection scope, inherited permissions. |

### Phase 4: Native Libraries

For each `.so` in `apktool_output/lib/`:

| Check | Command | Look For |
|-------|---------|----------|
| Protection flags | `rabin2 -I` | PIE, canary, NX, RELRO, stripped |
| Dangerous imports | `rabin2 -i` | system(), exec*, popen(), dlopen(), gets, strcpy, sprintf |
| Embedded strings | `rabin2 -zz` | URLs, credentials, debug strings, security tool references |

Flutter `libapp.so` — Dart string constants survive compilation, scan thoroughly.

### Phase 5: Resources & Assets

- `res/values/strings.xml`, `res/xml/network_security_config.xml`, `res/xml/file_paths.xml`
- `res/raw/`, `assets/`, `google-services.json`
- Any `.properties`, `.json`, `.pem`, `.crt`, `.p12`, `.jks`, `.keystore` files
- React Native: `assets/index.android.bundle` — search for secrets, endpoints, debug gates
- Cordova: `assets/www/config.xml` + JS source
- Xamarin: note presence, flag that full analysis needs additional tooling
- `res/layout/` EditText fields — check `inputType` for sensitive inputs

### Phase 6: Revalidation (MANDATORY)

**Step 1 — Full Re-Scan (do this before reviewing any previous findings)**

Re-sweep every area from scratch. Do not rely on memory — run fresh greps. Missing a finding here means it is missed forever.

```bash
# === SECRETS & HARDCODED VALUES ===
grep -rn "password\|passwd\|secret\|api_key\|apikey\|token\|credential\|private_key\|access_key" <jadx_output>/sources/ --include="*.java" -i
grep -rn "BuildConfig\." <jadx_output>/sources/ --include="*.java"
grep -rn "AIza\|AKIA\|sk_live\|pk_live\|SG\.\|eyJ\|hooks\.slack\.com\|BEGIN.*PRIVATE KEY" <jadx_output>/sources/ --include="*.java"
grep -rn "password\|secret\|token\|key" <apktool_output>/res/values/strings.xml -i

# === ALL URLS (hardcoded, concatenated, all schemes) ===
grep -rn "http://\|https://\|ws://\|wss://\|ftp://" <jadx_output>/sources/ --include="*.java"
grep -rn "http://\|https://" <apktool_output>/res/ -r
grep -rn "http://\|https://" <apktool_output>/assets/ -r
grep -rn "\.firebaseio\.com\|\.amazonaws\.com\|\.blob\.core\.windows\.net\|storage\.googleapis\.com" <jadx_output>/sources/ --include="*.java"
grep -rn "staging\.\|dev\.\|qa\.\|test\.\|uat\.\|sandbox\.\|preprod\.\|localhost\|127\.0\.0\.1" <jadx_output>/sources/ --include="*.java" -i
grep -rn "10\.\d\+\.\d\+\.\d\+\|192\.168\.\|172\.16\.\|172\.17\.\|172\.18\." <jadx_output>/sources/ --include="*.java"
# React Native bundle
grep -o 'https\?://[^"'\'' >]*' <apktool_output>/assets/index.android.bundle 2>/dev/null | sort -u

# === CRYPTO ===
grep -rn "Cipher\.getInstance\|SecretKeySpec\|IvParameterSpec\|MessageDigest\.getInstance\|KeyGenerator\|KeyPairGenerator\|SecureRandom\|new Random()\|Math\.random" <jadx_output>/sources/ --include="*.java"
grep -rn "DES\|RC4\|MD5\|SHA-1\|SHA1\|AES/ECB\|AES\|RSA" <jadx_output>/sources/ --include="*.java"

# === NETWORK TRUST CONFIG ===
grep -rn "TrustManager\|X509TrustManager\|HostnameVerifier\|SSLContext\|checkClientTrusted\|checkServerTrusted\|onReceivedSslError\|ALLOW_ALL\|setHostnameVerifier" <jadx_output>/sources/ --include="*.java"
grep -rn "CertificatePinner\|pin=sha256\|TrustKit" <jadx_output>/sources/ --include="*.java"

# === STORAGE ===
grep -rn "getSharedPreferences\|EncryptedSharedPreferences\|SQLiteOpenHelper\|getExternalFilesDir\|getExternalStorageDirectory\|openFileOutput\|MODE_WORLD" <jadx_output>/sources/ --include="*.java"
grep -rn "CookieManager\|setCookie\|FLAG_SECURE\|Log\.d\|Log\.v\|Log\.i\|Log\.w\|Log\.e\|System\.out\.print" <jadx_output>/sources/ --include="*.java"

# === WEBVIEW ===
grep -rn "setJavaScriptEnabled\|addJavascriptInterface\|setAllowFileAccess\|setAllowUniversalAccessFromFileURLs\|setAllowFileAccessFromFileURLs\|loadUrl\|onReceivedSslError\|MIXED_CONTENT_ALWAYS_ALLOW" <jadx_output>/sources/ --include="*.java"

# === INJECTION ===
grep -rn "rawQuery\|execSQL\|Runtime\.exec\|ProcessBuilder\|openFile" <jadx_output>/sources/ --include="*.java"

# === IPC ===
grep -rn "PendingIntent\|FLAG_MUTABLE\|sendBroadcast\|startActivity\|DexClassLoader\|PathClassLoader\|loadLibrary" <jadx_output>/sources/ --include="*.java"

# === DEVELOPER ARTIFACTS ===
grep -rn "TODO\|FIXME\|HACK\|XXX\|TEMP\|DEBUG\|test@\|admin\|password123" <jadx_output>/sources/ --include="*.java" -i

# === NATIVE LIBS (run for each .so) ===
# rabin2 -zz <so_file> | grep -E 'http|https|key|secret|token|pass|AUTH|BEGIN'
```

Check ALL of the following file types you may not have read yet:
- `google-services.json`, `firebase_app_id_file.json`
- `res/xml/network_security_config.xml`, `res/xml/file_paths.xml`
- `res/values/strings.xml`, `res/raw/*`, `assets/*`
- All `.properties`, `.json`, `.pem`, `.crt`, `.p12`, `.jks`, `.keystore` files
- `BuildConfig.java` (every field — DEBUG, VERSION, API_KEY, URL, TOKEN, etc.)
- React Native: `assets/index.android.bundle` (full string scan)
- Flutter: `libapp.so` strings

**Step 2 — Triage Existing Findings**

For each previously identified finding:
1. **Re-read in full context** — verify it's production code, not test/library/dead code
2. **Kill false positives:**
   - XML namespace declarations are not vulns
   - Localhost/loopback are not cleartext transmission risks
   - Non-security hashing (cache keys, ETags) is not a crypto weakness
   - Empty/null credential variables are not hardcoded secrets
   - No realistic attack scenario → drop or downgrade
3. **Require evidence:** exact file path, line numbers, code snippet, realistic exploit scenario
4. **Consolidate duplicates** into single findings with all affected locations
5. **Merge MobSF findings** (if used): matching → Source: Both; new → revalidate then add as Source: MobSF; false positive → drop

Output triage summary:
```
Revalidation: Dropped [N] FP | Downgraded [N] | Consolidated [N] | MobSF: [N] merged, [N] new, [N] dropped
Final: [C] Critical | [H] High | [M] Medium | [L] Low | [I] Info
```

---

## Output Files

Generate **two** files in the output directory:

| File | Purpose |
|------|---------|
| `security_report.md` | Findings + positive observations + remediation |
| `attack_surface.md` | Endpoints, keys, SDKs, cloud, auth intel, IPC, crypto inventory, data flows |

---

## File 1: `security_report.md`

```markdown
# Android Security Assessment Report

## Application Information
| Field | Value |
|-------|-------|
| Application Name | |
| Package Name | |
| Version Name / Code | |
| Min SDK / Target SDK | |
| Technology Stack | |
| APK Signing Scheme | |
| Certificate Subject | |
| Certificate Validity | |
| MobSF Security Score | N/A or X/100 |
| MobSF Average CVSS | N/A or X.X |

## Executive Summary
[2-3 sentences on overall security posture and critical issues.]

**Overall Risk Level: [CRITICAL / HIGH / MEDIUM / LOW]**

| Severity | Count |
|----------|-------|
| 🔴 Critical | |
| 🟠 High | |
| 🟡 Medium | |
| 🔵 Low | |
| ⚪ Info | |

> 📎 **See also:** [attack_surface.md](attack_surface.md)

---

## Findings Summary

| ID | Name | Severity | Exploitability | Category |
|----|------|----------|----------------|----------|
| FINDING-001 | | | Easy/Medium/Hard/Theoretical | MASVS-* |

---

## Detailed Findings

### [FINDING-001] [Title]
| Field | Value |
|-------|-------|
| **Severity** | |
| **Exploitability** | |
| **Category** | MASVS-* |
| **Source** | Manual / MobSF / Both |

**Description:** [What and why it matters]

**Evidence:**
```
[file:line]
[code snippet]
```

**Impact:** [Realistic attack outcome]

**Recommendation:** [Specific fix with code example if helpful]

---

## Positive Observations

### [POS-001] [Title]
**What:** [Good practice identified]
**Evidence:** `[file:line]`
```

---

## File 2: `attack_surface.md`

```markdown
# Attack Surface & Reconnaissance Intelligence

> Companion to [security_report.md](security_report.md). Starting point for dynamic testing and API pentesting.
> Items marked ⚠️ MANUAL VERIFY require hands-on pentester investigation during dynamic testing.

## Application
| Field | Value |
|-------|-------|
| Package Name | |
| Version | |
| Technology Stack | |
| Min/Target SDK | |
| Signing Scheme | |

---

## 🎯 Priority Targets

| # | Target | Type | Why Interesting | Next Step |
|---|--------|------|----------------|-----------|
| 1 | | Endpoint / Key / Service | | |

---

## Hardcoded URLs — Complete Inventory

> Every URL found in the app regardless of scheme. Populate from Phase 3 grep results. Nothing is excluded.

### Production API Endpoints
| # | URL / Pattern | Method (if known) | Auth Required | Parameters Observed | Found In | Context |
|---|--------------|-------------------|--------------|---------------------|----------|---------|
| 1 | | | | | [file:line] | |

### Staging / Dev / QA / UAT URLs
| # | URL | Environment | Found In | Notes |
|---|-----|-------------|----------|-------|
| 1 | | staging/dev/qa/uat/sandbox | [file:line] | |

### Internal / Private Network URLs
| # | URL / IP | Network Type | Found In | Notes |
|---|----------|--------------|----------|-------|
| 1 | | 10.x / 192.168.x / 172.16-31.x / localhost | [file:line] | |

### CDN / Asset / Static URLs
| # | URL | Found In | Notes |
|---|-----|----------|-------|

### WebSocket URLs
| # | URL (ws:// or wss://) | Found In | Notes |
|---|----------------------|----------|-------|

### OAuth / SSO / Auth Endpoints
| # | URL | Flow | Found In | Notes |
|---|-----|------|----------|-------|

### Payment / Third-Party Service URLs
| # | URL | Service | Found In | Notes |
|---|-----|---------|----------|-------|

### Firebase / Cloud Storage URLs
| # | URL | Service | Test: append `/.json`? | Found In |
|---|-----|---------|------------------------|----------|

### Deep Links & Custom URL Schemes
| # | Scheme / Host / Path | Handler Activity | Parameters | Input Validated? | Notes |
|---|---------------------|-----------------|------------|-----------------|-------|

### GraphQL Endpoints
| # | URL | Introspection Enabled? | Found In | Notes |
|---|-----|------------------------|----------|-------|

---

## API Keys & Hardcoded Secrets

| # | Type | Value (first 8 chars + ...) | Location | Status | Risk |
|---|------|-----------------------------|----------|--------|------|
| 1 | | | [file:line] | Active / Test / Unknown | |

---

## Third-Party SDKs

| # | SDK / Package | Version | Purpose | Data Collected | Known CVEs |
|---|--------------|---------|---------|---------------|------------|

---

## Cloud Services

| # | Service | Identifier / Bucket / URL | Publicly Accessible? | Test Result |
|---|---------|--------------------------|---------------------|--------------|

---

## Auth & Session Intelligence

| Item | Details |
|------|---------|
| Auth mechanism | |
| Login endpoint | |
| Token format | JWT / custom / opaque |
| Token storage location | |
| Refresh endpoint | |
| Logout endpoint | |
| Session expiry (access) | |
| Session expiry (refresh) | |
| MFA implementation | |
| Biometric binding | Crypto-backed (KeyStore) / Boolean / None |
| Password reset endpoint | |
| OAuth client ID exposed | |
| OAuth client secret exposed | |
| OAuth scopes requested | |
| Certificate pinning | Yes / No / Partial |

---

## IPC Attack Surface

### Exported Activities
| # | Activity | Permission | Intent Filters | Deep Link? | Input Validated? |
|---|----------|-----------|----------------|------------|------------------|

### Exported Services
| # | Service | Permission | Binding? | Notes |
|---|---------|-----------|---------|-------|

### Exported Broadcast Receivers
| # | Receiver | Permission | Actions | Notes |
|---|----------|-----------|---------|-------|

### Content Providers
| # | Authority / URI | Exported | readPermission | writePermission | Notes |
|---|----------------|---------|---------------|----------------|-------|

### PendingIntents
| # | Type | Mutable? | Explicit? | Location |
|---|------|---------|---------|----------|

### Custom Intent Actions
| # | Action | Source | Receiver | Notes |
|---|--------|--------|---------|-------|

---

## Crypto Inventory

| # | Operation | Algorithm / Mode / Padding | Key Source | Key Size | IV/Nonce Source | Location |
|---|-----------|---------------------------|-----------|---------|-----------------|----------|

---

## Data Flow Traces

| Data Type | Entry Point | In-Memory Storage | Persistent Storage | Transmitted To | Exit / Cleared? |
|-----------|-------------|-------------------|--------------------|----------------|-----------------|
| Credentials | Login UI | | | | |
| Session token | Auth response | | SharedPrefs / DB | API headers | |
| Payment data | Input / API | | | | |
| PII (name, email) | Registration | | | | |
| Device ID | System API | | | analytics? | |
| Biometric result | BiometricPrompt | | | | |
| Location | GPS | | | backend + ads? | |

---

## Developer Artifacts

| # | Item | Location | Notes |
|---|------|----------|-------|
| 1 | TODO / FIXME / HACK | | |
| 2 | Test credentials | | |
| 3 | Internal IPs / hostnames | | |
| 4 | Developer emails | | |
| 5 | Feature flags / kill switches | | |
| 6 | BuildConfig fields (all non-standard) | | |

---

## ⚠️ Manual Verification Required

> These items CANNOT be confirmed by static analysis alone. A pentester must validate each during dynamic testing or API testing.

### Network & TLS
| # | Item | Static Observation | What to Verify |
|---|------|--------------------|----------------|
| 1 | Certificate validation | TrustManager impl found | Intercept with Burp — does app accept self-signed cert? |
| 2 | Hostname verification | HostnameVerifier impl found | Does app accept mismatched hostname? |
| 3 | Certificate pinning active? | Pin config found / not found | Can Burp intercept after bypassing trust? |
| 4 | TLS version & cipher suite | Not determinable statically | Use SSLLABS or Wireshark during runtime |
| 5 | HTTP URLs in prod traffic | http:// found in code | Confirm if actual requests are HTTP or upgraded |
| 6 | Staging URL accessible | Staging URL found | Is staging environment reachable from internet? |

### Auth & Session
| # | Item | Static Observation | What to Verify |
|---|------|--------------------|----------------|
| 1 | Token replay after logout | Token stored in SharedPrefs | Log out → reuse captured token → still valid? |
| 2 | Session expiry enforced | Expiry field in JWT / code | Token still valid after stated expiry? |
| 3 | Client-side auth bypass | Boolean flag / local pref check | Flip flag via Frida — is access granted without server? |
| 4 | Biometric is crypto-backed | BiometricPrompt present | Is actual crypto operation tied to biometric unlock? |
| 5 | MFA rate limiting | OTP code present | Send repeated OTP attempts — rate limited? |
| 6 | Password reset token | Reset endpoint found | Predictable token? Reusable after use? |
| 7 | OAuth scope over-permission | Scopes in config | Do granted scopes match what app actually needs? |

### API Endpoints
| # | Endpoint | Method | What to Verify |
|---|----------|--------|----------------|
| 1 | [all endpoints from URL inventory] | | IDOR — swap user IDs in parameters |
| 2 | Auth endpoints | POST | Brute force protection / account lockout? |
| 3 | Admin/internal paths found | | Accessible without auth? |
| 4 | Staging/dev endpoints | | Active and serving real data? |
| 5 | GraphQL endpoint | POST | Is introspection enabled (`{__schema{types{name}}}`)? |
| 6 | File upload endpoints | | Path traversal, unrestricted file type? |
| 7 | Payment endpoints | | Amount/price parameter tampering? |

### Android-Specific Runtime
| # | Item | Static Observation | What to Verify |
|---|------|--------------------|----------------|
| 1 | Root detection effectiveness | Root check code found | Bypass with Magisk/Frida — does app still run? |
| 2 | Emulator detection effectiveness | Emulator check code found | Bypass — does app run on emulator? |
| 3 | Debugger detection | isDebuggerConnected check found | Attach debugger — is it detected? |
| 4 | App integrity check | Signature / hash check found | Repackage app — does integrity check trigger? |
| 5 | Exported component input validation | Component exported | Send malformed intent payloads — crash or auth bypass? |
| 6 | Content provider SQL injection | rawQuery / selection used | Inject SQL via content:// URI |
| 7 | Deep link parameter injection | Deep link handler found | What happens with malformed / overlong / injected values? |
| 8 | WebView JS interface | addJavascriptInterface found | Can JS call sensitive Java methods? XSS via URL? |
| 9 | Screenshot protection | FLAG_SECURE present / absent | Can recent apps screen / ADB screenshot capture sensitive data? |
| 10 | Clipboard sensitive data | Sensitive inputs identified | Does copy work on password/card fields in keyboard? |

### Secrets & Data Verification
| # | Item | Static Observation | What to Verify |
|---|------|--------------------|----------------|
| 1 | API keys active | Key found in source | Test key against its API — does it return valid response? |
| 2 | Firebase RTDB open | Firebase URL found | `GET https://<project>.firebaseio.com/.json` — 200 or permission denied? |
| 3 | S3 / GCS bucket public | Bucket URL found | `aws s3 ls s3://<bucket>` or public URL GET — accessible? |
| 4 | Hardcoded credentials valid | Creds found in source | Try against login endpoint — active? |
| 5 | Internal IP reachable | Internal IP found | Accessible from external network / VPN pivot? |
| 6 | Sensitive data in logs | Log.* calls found | Runtime: `adb logcat` during app use — what is logged? |
| 7 | SharedPrefs data exposure | getSharedPreferences found | `adb shell run-as <pkg> cat shared_prefs/*.xml` — sensitive data? |
| 8 | Crash/analytics PII | Analytics SDK present | Trigger crash — does report contain PII / secrets? |
```

---

## References

- [references/CHECKLIST.md](references/CHECKLIST.md) — OWASP MASVS v2 checklist
- [references/RECONNAISSANCE.md](references/RECONNAISSANCE.md) — Intelligence extraction patterns
