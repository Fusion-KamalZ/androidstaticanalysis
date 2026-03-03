---
name: androidstaticanalysis
description: Android APK static security analysis with optional MobSF. Covers OWASP MASVS v2 (Storage, Crypto, Auth, Network, Platform, Code, Resilience, Privacy). Produces security_report.md + attack_surface.md.
compatibility: Java 8+, Python 3.6+, Windows x64.
metadata:
  author: antigravity-user
  version: "8.0"
---

# Android Static Analysis Skill

Decompile the APK, analyze everything, produce two output files. Think like a penetration tester — assess severity, exploitability, and risk from full context. No false positives.

> **Important Note for Windows Users & AI Agents**:
> All command examples in this guide are provided in Windows **PowerShell** syntax.
> - **AI Agents:** Do NOT run these PowerShell scripts using `run_command` as they can be slow. ALWAYS translate these searches and use your built-in `grep_search`, `find_by_name`, and `list_dir` tools directly.
> - **Human Pentester:** You can copy-paste these PowerShell commands, but for maximum speed, it is highly recommended to install `ripgrep` (`choco install ripgrep`) and use `rg` instead of `Select-String`.

---

## Tools

Skill directory: `c:\Users\admin\.gemini\antigravity\skills\androidstaticanalysis\`

```
<skill_dir>/tools/jadx/bin/jadx.bat          # DEX → Java
<skill_dir>/tools/apktool/apktool.jar        # APK → manifest, resources, smali, assets
<skill_dir>/tools/radare2/bin/rabin2.exe     # Native .so analysis
<skill_dir>/tools/blutter/blutter.py         # Dart AOT decompilation (Flutter)
<skill_dir>/tools/hermes-dec/hbc-decompiler  # Hermes bytecode decompilation (React Native)
<skill_dir>/scripts/mobsf_scan.py            # MobSF REST API helper
```

```powershell
# Decompile
<jadx> -d <out>\jadx_output <apk>
java -jar <apktool> d -f -o <out>\apktool_output <apk>

# Native libs
<rabin2> -I <so>    # protection flags
<rabin2> -i <so>    # imports
<rabin2> -zz <so>   # strings
```

Run both jadx and apktool for every analysis.

---

## Phase 0: Tool Setup (ALWAYS RUN FIRST)

**Before anything else**, run the prerequisite setup script to ensure all tools are installed:

```bash
python <skill_dir>/scripts/setup_tools.py
```

- Checks each tool (apktool, jadx, radare2, blutter, hermes-dec) — **downloads only if missing**, skips if already installed. Also checks for Semgrep.
- If the script exits with a **non-zero code**, stop and report the error to the user — do not proceed.
- Pass `--force` to re-download all tools regardless of current state.

> **Java requirement:** apktool and jadx both require **Java 8+** on the system PATH. If `setup_tools.py` warns that `java` is not found, ask the user to install the JDK before continuing.

---

## Analysis Phases

Work through every phase. Collect intelligence (endpoints, keys, SDKs, cloud services) into `attack_surface.md` throughout.

### Phase 1: Reconnaissance

Before decompiling, determine:

```powershell
# Quick APK structure overview — run before anything else
tar -tf <apk> | Select-String -Pattern "\.so$|assets/|flutter_assets|index\.android\.bundle|assemblies/|classes.*\.dex"

# APK size
(Get-Item <apk>).Length / 1MB
```

**Technology stack detection (from file listing):**

| Indicator File | Stack |
|----------------|-------|
| `assets/index.android.bundle` | React Native (Check for `libhermes.so` — indicates Hermes bytecode) |
| `lib/*/libflutter.so` + `lib/*/libapp.so` | Flutter (Requires Blutter for Dart AOT decompilation) |
| `assets/www/index.html` | Cordova / Ionic |
| `assemblies/*.dll` | Xamarin |
| `lib/*/libil2cpp.so` | Unity |
| Only `classes.dex` | Native Java/Kotlin |
| Multiple `classes2.dex`, `classes3.dex` | Large app / multidex |

**APK signing check:**
- Scheme v1 only → strip attack risk (flag it)
- Test / debug cert → never ship to prod
- Cert validity, issuer, algorithm (flag SHA1 or RSA < 2048)

**SDK versions:**
- `minSdk < 21` → no TLS 1.2 by default
- `targetSdk < 30` → `requestLegacyExternalStorage` loophole
- `targetSdk < 31` → implicit PendingIntents allowed

### Phase 1.5: Optional Scanners (Semgrep & MobSF)

**Semgrep (Highly Recommended):**
Run Semgrep to catch data-flow vulnerabilities like Intent Redirection and ZipSlip efficiently.
```bash
semgrep --config "p/android" <out>/jadx_output/sources
```

**MobSF:**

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

### Phase 2: Decompile

```bash
# Always run both — they complement each other
<jadx> -d <out>/jadx_output <apk>
java -jar <apktool> d -f -o <out>/apktool_output <apk>
```

Confirm both succeeded (check for `ERROR` lines / `classes.dex` present in output). Then assess obfuscation level before diving in:

```powershell
# Count classes with single/double-char names (ProGuard/R8 signature)
Get-ChildItem -Path <out>\jadx_output\sources -Filter "*.java" -Recurse | Select-String -Pattern "^public class [a-z][a-z]? " | Measure-Object

# List top-level source packages — single-char packages = heavy obfuscation
Get-ChildItem -Path <out>\jadx_output\sources\
```

| Obfuscation | Signs | Adapt Analysis By |
|-------------|-------|-------------------|
| **None** | Full package/class/method names | Standard analysis, full coverage |
| **Partial (ProGuard)** | Some renamed classes, logic intact | Trace by method signatures + data types |
| **Full (R8 + minify)** | Single-char names everywhere | Focus on manifest, assets, native libs, MobSF |
| **Reflection-heavy** | `Class.forName`, `getDeclaredMethod` | Flag dynamic loading; trace at runtime |

Record obfuscation level in report Application Information table.


### Phase 2.5: Framework-Specific Decompilation

Based on the technology stack detected in Phase 1, extract framework-specific logic before further analysis:

**If React Native (Hermes engine detected):**
If `lib/*/libhermes.so` is present, `index.android.bundle` is likely compiled Hermes bytecode rather than plain JavaScript.
```bash
# Decompile Hermes bytecode to readable JS
<skill_dir>/tools/hermes-dec/hbc-decompiler <out>/apktool_output/assets/index.android.bundle <out>/hermes_output/
```
*Note: Use the decompiled JS in `<out>/hermes_output/` to inspect strings, endpoints, and logic instead of grep-ing the binary bundle.* 

**If Flutter:**
If `lib/*/libflutter.so` and `libapp.so` are present, `libapp.so` contains compiled Dart AOT code.
```bash
# Identify architecture (e.g., arm64-v8a)
# Run Blutter on the directory containing libapp.so and libflutter.so
python <skill_dir>/tools/blutter/blutter.py <out>/apktool_output/lib/<architecture> <out>/blutter_output/
```
*Note: Blutter extracts Dart classes, object definitions, and strings. Browse `<out>/blutter_output/` for API endpoints, hardcoded credentials, and business logic.*

### Phase 3: Manifest Analysis

Read `apktool_output/AndroidManifest.xml` fully. Assess:
- Debug mode (`android:debuggable="true"`), backup (`android:allowBackup="true"`), cleartext traffic flags
- Network security config (read the referenced XML for `<certificates src="user" />` or `<base-config cleartextTrafficPermitted="true">`)
- Min/target SDK versions
- All exported components (activities, services, receivers, providers) — check permissions
- Requested permissions — flag unnecessary ones
- Deep links, URL schemes, and **Android App Links** (check for `android:autoVerify="true"` inside intent filters) — hijacking risk. Note to verify `assetlinks.json` later.
- Launch mode (`singleInstance`, `singleTask`) + `taskAffinity` — task hijacking / StrandHogg vulnerability risk.
- Content provider URI permissions scope.
- `<meta-data>` tags — check for hardcoded API keys or secrets directly in the manifest.

### Phase 4: Source Code Analysis

Browse jadx output. Start with auth, crypto, network, security, API, storage packages.

| Area | Key Focus |
|------|-----------|
| **4a. Secrets** | Hardcoded API keys, tokens, passwords, certs, encoded credentials. Base64-decode suspicious strings. Verify each is real before flagging. |
| **4b. Crypto** | Algorithms, modes, padding (`ECB` = instant flag), key sizes, hardcoded keys/IVs, `new Random()` for security, `MD5`/`SHA-1` for integrity, custom crypto. |
| **4c. Network** | TLS everywhere, read full `TrustManager`/`HostnameVerifier` impls (not just grep — check if check is bypassed), cert pinning presence, cleartext token in URLs/logs. |
| **4d. Storage** | `SharedPreferences` vs `EncryptedSharedPreferences`, SQLite encryption (`SQLCipher`?), external storage writes, `openFileOutput(MODE_WORLD_READABLE)`, cache/temp files, backup flag. |
| **4e. WebView** | `setJavaScriptEnabled(true)`, `addJavascriptInterface` (bridge name + methods), `setAllowFileAccess`/`setAllowUniversalAccessFromFileURLs`, user-controlled `loadUrl`, `onReceivedSslError` ignoring errors. |
| **4f. Auth** | Session management, client-side bypass (`isLoggedIn` boolean), biometric (KeyStore-backed `CryptoObject` or boolean-only?), JWT `alg:none` / weak secret, token expiry enforced server-side? |
| **4g. Leakage & UI** | `Log.d/v/i/w/e` with credentials/tokens, clipboard access on sensitive fields, `inputType` on EditTexts, missing `FLAG_SECURE`, Tapjacking (`filterTouchesWhenObscured="true"` / `SYSTEM_ALERT_WINDOW`), crash reporter (Sentry/Firebase) capturing PII. |
| **4h. Injection** | `rawQuery`/`execSQL` with string concatenation, `SimpleSQLiteQuery`/`SupportSQLiteQuery` with dynamic arguments (Room DB SQLi), content provider `selection` params, `Runtime.exec`/`ProcessBuilder` with user input, path traversal in `File()` constructors, unprotected `ZipInputStream` (ZipSlip checking for `../`). |
| **4i. IPC & URIs** | Implicit intents carrying sensitive extras, `FLAG_MUTABLE` PendingIntents, unprotected `sendBroadcast`, deep-link handlers not validating host/path/params. **Intent Redirection:** `getParcelableExtra(..., Intent.class)` passed directly to `startActivity`. **URI Theft:** `FLAG_GRANT_READ_URI_PERMISSION` mishandling on intents. **Android 13+ Broadcasts:** Using `registerReceiver` without `RECEIVER_EXPORTED` flags. |
| **4j. Runtime Protection** | Root (`RootBeer`/manual check), emulator (`Build.FINGERPRINT`), debugger (`isDebuggerConnected`), APK signature check, Play Integrity / SafetyNet attestation. Absence = finding for financial apps. |
| **4k. Third-Party SDKs** | SDK versions in `build.gradle` — check against known CVEs. Analytics (Firebase, Amplitude, Mixpanel) — what data is sent? Advertising SDKs — permissions scope? |
| **4l. Kotlin Specifics** | `companion object` or `object` storing secrets as `const val`. `lazy {}` initialising crypto with insecure params. `GlobalScope.launch` for network calls (lifecycle leak). `@Serializable` data classes logging PII via `toString()`. `runBlocking` on main thread (crash risk). |


### Phase 5: Native Libraries

For **every** `.so` file found under `apktool_output/lib/` (all ABI folders: `arm64-v8a`, `armeabi-v7a`, `x86`, `x86_64`):

#### 5a. Binary Protection Flags
```bash
rabin2 -I <so_file>
```
| Flag | Secure Value | Risk if Missing |
|------|-------------|------------------|
| `pic` / PIE | true | Predictable load address, ROP chains easier |
| `canary` | true | Stack smashing undetected |
| `nx` | true | Stack/heap shellcode execution |
| `relro` | full | GOT overwrite attacks possible |
| `stripped` | true | Symbol names help attackers |

Flag every library where `pic=false`, `canary=false`, `nx=false`, or `relro=none/partial`.

#### 5b. Dangerous Imports
```powershell
rabin2 -i <so_file> | Select-String -Pattern "(?i)system|exec|popen|dlopen|gets|strcpy|strcat|sprintf|scanf|memcpy|memmove|fork"
```
Focus on:
- `system()`, `popen()`, `execve()` / `execl*()` — command injection risk
- `dlopen()` / `dlsym()` — dynamic loading, hooking surface
- `gets()`, `strcpy()`, `sprintf()` — classic buffer overflow sinks
- `JNI_OnLoad` — entry point, look for suspicious init logic

#### 5c. Exported Symbols & JNI Registration
```powershell
rabin2 -E <so_file> | Select-String -Pattern "(?i)Java_"
```
List all JNI method exports (`Java_<package>_<class>_<method>`). Cross-reference with Java source to confirm each native method's purpose and identify undocumented native calls.

#### 5d. String Extraction (Full)
```bash
# All strings (including wide/unicode)
rabin2 -zz <so_file>

# Fallback if rabin2 unavailable
strings -n 6 <so_file>
```
Search output for:
```powershell
rabin2 -zz <so_file> | Select-String -Pattern "(?i)http|https|ftp|ws://|api|key|secret|token|pass|auth|BEGIN|-----|\.pem|debug|frida|xposed|substrate|root|su "
```
Flag: URLs, API endpoints, base64 blobs, embedded certificates, security tool references (Frida, Xposed, Substrate), root/jailbreak strings, debug backdoors.

#### 5e. Embedded Certificates & Keys
```powershell
rabin2 -zz <so_file> | Select-String -Pattern "BEGIN (CERTIFICATE|PRIVATE KEY|PUBLIC KEY|RSA)"
# Also check for base64 blobs >= 100 chars
rabin2 -zz <so_file> | Where-Object { $_.Line.Length -gt 100 }
```

#### 5f. Framework-Specific
- **Flutter** (`libapp.so`) — Use Blutter output from Phase 2.5 for logic mapping. Fallback to `rabin2 -zz` only if Blutter fails.
- **React Native** (`libjsi.so`, `libhermes.so`) — If Hermes is used, rely on `hermes-dec` output from Phase 2.5; otherwise, analyze the plaintext `assets/index.android.bundle`.
- **Unity** (`libil2cpp.so`) — IL2CPP metadata strings. Use `rabin2 -zz` and look for API endpoints, encryption keys in metadata.
- **Xamarin** (`libmonodroid.so`, `libmono*.so`) — note presence; actual .NET assemblies are in `assemblies/`.

### Phase 5.5: Resources & Assets

- `res/values/strings.xml`, `res/xml/network_security_config.xml`, `res/xml/file_paths.xml`
- `res/raw/`, `assets/`, `google-services.json`
- Any `.properties`, `.json`, `.pem`, `.crt`, `.p12`, `.jks`, `.keystore` files
- React Native: `assets/index.android.bundle` — search for secrets, endpoints, debug gates
- Cordova: `assets/www/config.xml` + JS source
- Xamarin: `assemblies/` — note presence, flag that full analysis needs additional tooling
- `res/layout/` EditText fields — check `inputType` for sensitive inputs

### Phase 6: Attack Surface Compilation

> Consolidate **all intelligence gathered across every phase** into `attack_surface.md`. This is the document the pentester takes into dynamic testing. Every item here must be actionable.

#### 6a. Endpoint & URL Inventory
For every URL found across all phases:

```powershell
# Collect all URLs from source + assets + resources in one pass
Get-ChildItem -Path <jadx_output>\sources -Filter *.java -Recurse | Select-String -Pattern "http://|https://|ws://|wss://|ftp://" | Select-Object -ExpandProperty Line -Unique
Get-ChildItem -Path <apktool_output>\res, <apktool_output>\assets -File -Recurse | Select-String -Pattern "http://|https://" | Select-Object -ExpandProperty Line -Unique
# For React Native plaintext bundle
Select-String -Path <apktool_output>\assets\index.android.bundle -Pattern "https?://[^\"' >]*" -AllMatches | Select-Object -ExpandProperty Matches | Select-Object -ExpandProperty Value -Unique
# For Hermes / Flutter (search decompiled output directory if used)
Get-ChildItem -Path <out>\hermes_output, <out>\blutter_output -File -Recurse -ErrorAction SilentlyContinue | Select-String -Pattern "http://|https://" | Select-Object -ExpandProperty Line -Unique
rabin2 -zz <so_file> | Select-String -Pattern "https?://[^ ]+" -AllMatches | Select-Object -ExpandProperty Matches | Select-Object -ExpandProperty Value -Unique
```

Categorise every URL:
| Category | Examples | Pentester Action |
|----------|---------|------------------|
| Production API | `api.example.com/v2/` | IDOR, auth bypass, rate limit |
| Staging / Dev / QA | `staging.`, `dev.`, `qa.`, `uat.`, `sandbox.` | Often no auth, real data |
| Internal / Private IP | `10.x`, `192.168.x`, `172.16-31.x` | Pivot from compromised device |
| Firebase / RTDB | `.firebaseio.com` | `GET /.json` — open read? |
| S3 / GCS / Azure Blob | `.amazonaws.com`, `storage.googleapis.com`, `.blob.core.windows.net` | Public bucket listing? |
| OAuth / SSO | `/oauth`, `/authorize`, `/token` | Token leakage, PKCE bypass |
| Payment / Fintech | stripe, braintree, razorpay | Amount tampering |
| WebSocket | `ws://`, `wss://` | Message injection, no auth? |
| GraphQL | `/graphql` | Introspection enabled? |
| Deep Link | custom scheme handlers | Parameter injection |

#### 6b. Secrets & Keys to Verify
For each hardcoded key or credential found:
| Type | Static Finding | Dynamic Verification |
|------|---------------|---------------------|
| Google API key | `AIza...` | `curl "https://maps.googleapis.com/maps/api/geocode/json?address=test&key=<KEY>"` |
| AWS key / Cognito Pool | `AKIA...` or Cognito ID | `aws sts get-caller-identity`, check IAM roles/permissions using tools like `pacu` |
| Firebase key | API key or firebaseio URL | Check read/write access and over-privileged scoped access to IAM/RTDB/Firestore |
| Stripe key | `sk_live_...` | `curl https://api.stripe.com/v1/charges -u <KEY>:` |
| JWT secret | static signing key | Forge token, change claims |
| Hardcoded creds | username/password | Try against login endpoint |
| SSL pinning key | cert hash in code | Burp + SSL Kill Switch |

#### 6c. IPC Attack Surface
List every exported component:
- **Exported Activities** — send crafted intents, check for auth bypass or data exfiltration
- **Exported Services** — bind without permission, inject commands
- **Broadcast Receivers** — send spoofed broadcasts, check for privilege escalation
- **Content Providers** — query `content://<authority>/` directly via `adb shell content query`
- **Deep Links** — trigger with malformed / overlong values, check for open redirect
- **PendingIntents** — FLAG_MUTABLE without explicit intent → hijackable

```bash
# ADB: test exported activity directly
adb shell am start -n <package>/<activity>
# Test content provider
adb shell content query --uri content://<authority>/
# Send deep link
adb shell am start -a android.intent.action.VIEW -d "<scheme>://<host>/<path>?param=../../../etc"
```

#### 6d. Auth & Session Intel
Record for use in dynamic testing:
- Login endpoint + method + request format
- Token format (JWT? Parse header/payload — note `alg`, claims, expiry)
- Token storage location (SharedPrefs file name, DB table, EncryptedSharedPrefs?)
- Refresh + logout endpoints
- MFA mechanism (TOTP? SMS? Biometric?)
- Password reset flow + token predictability
- OAuth client ID / secret exposed?
- Certificate pinning present? (note pin hash + library used)

#### 6e. Crypto Inventory for Dynamic Verification
For each crypto primitive found statically:
- Algorithm + mode + padding (flag ECB, CBC without integrity, MD5, SHA1)
- Key source (hardcoded? derived? KeyStore?)
- IV/nonce source (static? random? counter?)
- Verify at runtime: does the app actually use these, or are they dead code?

#### 6f. Data Flows to Trace
Priority items a pentester must trace at runtime:
| Data | Where to Intercept | What to Look For |
|------|-------------------|------------------|
| Login credentials | Burp on POST to auth endpoint | Plaintext? Weak encoding? |
| Session token | Auth response headers / body | JWT? Opaque? Expiry? |
| PII (name, email, DOB) | API responses | Over-sharing? IDOR? |
| Payment data | Payment endpoint | Amount param tampering? |
| Device fingerprint | Registration / telemetry | PII in analytics? |
| File uploads | Upload endpoint | Path traversal? MIME unrestricted? |
| Logs | `adb logcat` during use | Tokens, PII, stack traces? |
| SharedPrefs | `adb shell run-as <pkg>` | Sensitive data unencrypted? |

#### 6g. Runtime Security Checks
| Check | Tool | Commands |
|-------|------|----------|
| Root detection bypass | Magisk + MagiskHide / Shamiko | Install app on rooted device |
| SSL pinning bypass | Frida + `ssl-kill-switch2` | Intercept traffic in Burp |
| Debugger attach | `adb jdwp` + jdb | Attach after `android:debuggable=true` repack |
| Emulator bypass | Frida hook `Build` fields | Run on emulator |
| Integrity / attestation bypass | Frida hook `PackageManager` | Repackaged app still runs? |
| Biometric bypass | Frida hook `BiometricPrompt` | Skip to success callback |
| Clipboard sniff | ADB + manual | Copy password field → paste elsewhere |
| Screenshot test | Recent apps screen | FLAG_SECURE enforced? |

### Phase 7: Revalidation (MANDATORY)

**Step 1 — Full Re-Scan (do this before reviewing any previous findings)**

Re-sweep every area from scratch. Do not rely on memory — run fresh greps. Missing a finding here means it is missed forever.

```powershell
$sources = Get-ChildItem -Path <jadx_output>\sources -Filter *.java -Recurse
$res = Get-ChildItem -Path <apktool_output>\res -File -Recurse

# === SECRETS & HARDCODED VALUES ===
$sources | Select-String -Pattern "(?i)password|passwd|secret|api_key|apikey|token|credential|private_key|access_key"
$sources | Select-String -Pattern "BuildConfig\."
$sources | Select-String -Pattern "AIza|AKIA|sk_live|pk_live|SG\.|eyJ|hooks\.slack\.com|BEGIN.*PRIVATE KEY"
Select-String -Path <apktool_output>\res\values\strings.xml -Pattern "(?i)password|secret|token|key"

# === ALL URLS (hardcoded, concatenated, all schemes) ===
$sources | Select-String -Pattern "http://|https://|ws://|wss://|ftp://"
$res | Select-String -Pattern "http://|https://"
Get-ChildItem -Path <apktool_output>\assets -File -Recurse | Select-String -Pattern "http://|https://"
$sources | Select-String -Pattern "\.firebaseio\.com|\.amazonaws\.com|\.blob\.core\.windows\.net|storage\.googleapis\.com"
$sources | Select-String -Pattern "(?i)staging\.|dev\.|qa\.|test\.|uat\.|sandbox\.|preprod\.|localhost|127\.0\.0\.1"
$sources | Select-String -Pattern "10\.\d+\.\d+\.\d+|192\.168\.|172\.16\.|172\.17\.|172\.18\."
# React Native bundle
Select-String -Path <apktool_output>\assets\index.android.bundle -Pattern "https?://[^\"' >]*" -AllMatches | Select-Object -ExpandProperty Matches | Select-Object -ExpandProperty Value -Unique

# === CRYPTO ===
$sources | Select-String -Pattern "Cipher\.getInstance|SecretKeySpec|IvParameterSpec|MessageDigest\.getInstance|KeyGenerator|KeyPairGenerator|SecureRandom|new Random\(\)|Math\.random"
$sources | Select-String -Pattern "DES|RC4|MD5|SHA-1|SHA1|AES/ECB|AES|RSA"

# === NETWORK TRUST CONFIG ===
$sources | Select-String -Pattern "TrustManager|X509TrustManager|HostnameVerifier|SSLContext|checkClientTrusted|checkServerTrusted|onReceivedSslError|ALLOW_ALL|setHostnameVerifier"
$sources | Select-String -Pattern "CertificatePinner|pin=sha256|TrustKit"

# === STORAGE & LEAKAGE (TAPJACKING) ===
$sources | Select-String -Pattern "getSharedPreferences|EncryptedSharedPreferences|SQLiteOpenHelper|getExternalFilesDir|getExternalStorageDirectory|openFileOutput|MODE_WORLD"
$sources | Select-String -Pattern "CookieManager|setCookie|FLAG_SECURE|Log\.d|Log\.v|Log\.i|Log\.w|Log\.e|System\.out\.print|filterTouchesWhenObscured|SYSTEM_ALERT_WINDOW|CryptoObject"

# === WEBVIEW & WEAK URL VALIDATION ===
$sources | Select-String -Pattern "setJavaScriptEnabled|addJavascriptInterface|setAllowFileAccess|setAllowUniversalAccessFromFileURLs|setAllowFileAccessFromFileURLs|loadUrl|onReceivedSslError|MIXED_CONTENT_ALWAYS_ALLOW"
$sources | Select-String -Pattern "shouldOverrideUrlLoading|startsWith\(`"http|contains\(`"http"

# === INJECTION & ZIPSLIP ===
$sources | Select-String -Pattern "rawQuery|execSQL|SimpleSQLiteQuery|SupportSQLiteQuery|Runtime\.exec|ProcessBuilder|openFile"
$sources | Select-String -Pattern "ZipInputStream|ZipEntry|getCanonicalPath"

# === IPC, INTENT REDIRECTION & URI THEFT ===
$sources | Select-String -Pattern "PendingIntent|FLAG_MUTABLE|sendBroadcast|startActivity|DexClassLoader|PathClassLoader|loadLibrary|registerReceiver"
$sources | Select-String -Pattern "getParcelableExtra|getExtras\(\)\.get\(Intent\.EXTRA_INTENT\)|startActivity\(Intent\)|FLAG_GRANT_READ_URI_PERMISSION|RECEIVER_EXPORTED"

# === MANIFEST SECRETS & HIJACKING ===
Select-String -Path <apktool_output>\AndroidManifest.xml -Pattern "<meta-data|taskAffinity|launchMode=`"single|allowBackup=`"true|debuggable=`"true"

# === DEVELOPER ARTIFACTS ===
$sources | Select-String -Pattern "(?i)TODO|FIXME|HACK|XXX|TEMP|DEBUG|test@|admin|password123"

# === NATIVE LIBS — re-run for every .so in all ABI folders ===
$soFiles = Get-ChildItem -Path <apktool_output>\lib -Filter *.so -Recurse
foreach ($so in $soFiles) {
    Write-Host "=== $($so.FullName) ==="
    rabin2 -zz $so.FullName | Select-String -Pattern "(?i)http|https|key|secret|token|pass|auth|BEGIN|frida|xposed|substrate|root|su "
}

# Binary protection flags summary across all libs
foreach ($so in $soFiles) {
    Write-Host "=== $($so.FullName) ==="
    rabin2 -I $so.FullName | Select-String -Pattern "pic|canary|nx|relro|stripped"
}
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
