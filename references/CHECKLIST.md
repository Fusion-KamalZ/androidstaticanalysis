# OWASP MAS Security Checklist

Aligned with **MASVS v2.x / MASTG v1-v2**. Reference: [OWASP MAS](https://mas.owasp.org/checklists/)

---

## MASVS-STORAGE

| # | Check | MASTG Test | L1 | L2 | Look For |
|---|-------|-----------|:--:|:--:|----------|
| S-01 | No sensitive data in plaintext SharedPreferences | 0001 | ✓ | ✓ | `getSharedPreferences()` — use EncryptedSharedPreferences for creds/tokens/PII |
| S-02 | No sensitive data in unencrypted SQLite | 0002 | ✓ | ✓ | `SQLiteOpenHelper`, Room — use SQLCipher |
| S-03 | No sensitive data on external storage | 0003 | ✓ | ✓ | `getExternalFilesDir()`, `getExternalStorageDirectory()` |
| S-04 | Encrypted at rest via Keystore | 0004 | ✓ | ✓ | `AndroidKeyStore`, `EncryptedFile`, `EncryptedSharedPreferences` |
| S-05 | No sensitive data in backups | 0005 | ✓ | ✓ | `allowBackup`, `fullBackupContent`, `dataExtractionRules` |
| S-06 | No hardcoded secrets | 0006 | ✓ | ✓ | API keys, tokens, passwords in source/resources/BuildConfig/google-services.json |
| S-07 | No secrets in assets/res/raw | 0007 | ✓ | ✓ | `.pem`, `.crt`, `.p12`, `.jks`, `.properties`, config files |
| S-08 | WebView cache/localStorage cleared | 0008 | | ✓ | `clearCache()`, `setDomStorageEnabled()` |
| S-09 | No plaintext cookies/session files | 0009 | ✓ | ✓ | `CookieManager`, cookie files |
| S-10 | No world-readable/writable files | 0010 | ✓ | ✓ | `MODE_WORLD_READABLE`, `MODE_WORLD_WRITEABLE` |
| S-11 | No sensitive data in logs | 0011 | ✓ | ✓ | `Log.*`, `System.out`, `printStackTrace()` |
| S-12 | Keyboard cache disabled for sensitive inputs | 0012 | ✓ | ✓ | `inputType`: textNoSuggestions/textPassword |
| S-13 | Clipboard disabled for sensitive fields | 0013 | ✓ | ✓ | Custom `ActionMode.Callback`, `longClickable=false` |
| S-14 | Screenshot protection on sensitive screens | 0014 | | ✓ | `FLAG_SECURE` |
| S-15 | No PII in analytics/crash SDKs | 0015 | ✓ | ✓ | Crashlytics, Sentry, analytics payloads |
| S-16 | No content provider data leakage | 0016 | ✓ | ✓ | Exported ContentProvider without permission checks |
| S-17 | Notifications sanitized | 0017 | | ✓ | `VISIBILITY_PRIVATE`/`VISIBILITY_SECRET` |
| S-18 | Autofill disabled for sensitive fields | 0018 | | ✓ | `importantForAutofill="no"` |

---

## MASVS-CRYPTO

| # | Check | MASTG Test | L1 | L2 | Look For |
|---|-------|-----------|:--:|:--:|----------|
| C-01 | No weak/deprecated algorithms | 0013 | ✓ | ✓ | DES, 3DES, RC4, MD5, SHA-1 for signatures |
| C-02 | No ECB mode | 0014 | ✓ | ✓ | `AES/ECB/*` — use CBC/GCM/CTR |
| C-03 | Adequate key lengths | 0015 | ✓ | ✓ | AES 128+, RSA 2048+, ECC 256+ |
| C-04 | No hardcoded encryption keys | 0016 | ✓ | ✓ | Byte arrays/hex/base64 in SecretKeySpec |
| C-05 | No hardcoded IVs/nonces | 0017 | ✓ | ✓ | Static IvParameterSpec |
| C-06 | SecureRandom for security ops | 0018 | ✓ | ✓ | `java.util.Random`, `Math.random()` for tokens/keys |
| C-07 | Authenticated encryption | 0019 | | ✓ | CBC without HMAC — prefer AES-GCM |
| C-08 | No custom crypto | 0020 | ✓ | ✓ | Hand-rolled XOR, custom hash |
| C-09 | Proper KDF for passwords | 0021 | | ✓ | Passwords as keys — use PBKDF2/Argon2/scrypt |
| C-10 | Unique salts in hashing | 0022 | ✓ | ✓ | Unsalted/static salts |
| C-11 | Keys in Android Keystore | 0023 | | ✓ | Hardware-backed keystore |
| C-12 | Key access controls | 0024 | | ✓ | `setUserAuthenticationRequired`, purpose restrictions |
| C-13 | Key attestation | 0025 | | ✓ | `setAttestationChallenge()` |
| C-14 | Key lifecycle management | 0026 | ✓ | ✓ | Rotation, revocation, memory cleanup |
| C-15 | No key material in logs/crashes | 0027 | ✓ | ✓ | Keys in log/exception messages |

---

## MASVS-AUTH

| # | Check | MASTG Test | L1 | L2 | Look For |
|---|-------|-----------|:--:|:--:|----------|
| A-01 | Biometric tied to CryptoObject | 0028 | | ✓ | `BiometricPrompt` with keystore-backed key, not boolean |
| A-02 | No client-side-only auth bypass | 0029 | ✓ | ✓ | Boolean flags, local pref checks gating access |
| A-03 | Token validation server-side | 0030 | ✓ | ✓ | JWT signature, expiry, refresh rotation |
| A-04 | No client-side access control | 0031 | ✓ | ✓ | Role/permission checks without server enforcement |
| A-05 | Re-auth for sensitive ops | 0032 | | ✓ | Payments, profile changes without step-up auth |
| A-06 | Biometric enrollment invalidates keys | 0033 | | ✓ | `setInvalidatedByBiometricEnrollment(true)` |

---

## MASVS-NETWORK

| # | Check | MASTG Test | L1 | L2 | Look For |
|---|-------|-----------|:--:|:--:|----------|
| N-01 | All traffic over TLS | 0034 | ✓ | ✓ | HTTP URLs, `usesCleartextTraffic=true` |
| N-02 | Strong TLS config | 0035 | | ✓ | Weak ciphers, TLS 1.0/1.1 |
| N-03 | Cert validation not disabled | 0036 | ✓ | ✓ | TrustManager accepting all certs |
| N-04 | Hostname verification not disabled | 0037 | ✓ | ✓ | HostnameVerifier returning true |
| N-05 | WebView SSL errors not bypassed | 0038 | ✓ | ✓ | `onReceivedSslError` → `handler.proceed()` |
| N-06 | Network Security Config correct | 0039 | ✓ | ✓ | base-config, domain-config, trust-anchors |
| N-07 | Cert/key pinning implemented | 0040 | | ✓ | `<pin-set>`, CertificatePinner, TrustKit |
| N-08 | Pinning covers critical domains | 0041 | | ✓ | Auth, API, payment endpoints |
| N-09 | Backup pins + expiry set | 0042 | | ✓ | At least one backup pin |
| N-10 | No cleartext on sensitive domains | 0043 | ✓ | ✓ | `cleartextTrafficPermitted=true` for API domains |

---

## MASVS-PLATFORM

| # | Check | MASTG Test | L1 | L2 | Look For |
|---|-------|-----------|:--:|:--:|----------|
| P-01 | Minimum permissions only | 0044 | ✓ | ✓ | Every `<uses-permission>` justified |
| P-02 | Dangerous permissions justified | 0045 | ✓ | ✓ | CONTACTS, LOCATION, CAMERA, PHONE_STATE, SMS, AUDIO |
| P-03 | Custom permissions use signature level | 0046 | ✓ | ✓ | Not normal/dangerous for sensitive ops |
| P-04 | Exported components protected | 0047 | ✓ | ✓ | `exported=true` without permission |
| P-05 | Intent data validated | 0048 | ✓ | ✓ | External extras used unsanitized |
| P-06 | No implicit intents for sensitive data | 0049 | ✓ | ✓ | Sensitive data interceptable |
| P-07 | PendingIntent uses FLAG_IMMUTABLE | 0050 | ✓ | ✓ | Mutable PendingIntents |
| P-08 | ContentProvider SQL injection prevented | 0051 | ✓ | ✓ | selection from intents in query() |
| P-09 | ContentProvider path traversal prevented | 0052 | ✓ | ✓ | `openFile()` without URI validation |
| P-10 | Broadcast receivers protected | 0053 | ✓ | ✓ | Permission attr, LocalBroadcastManager, RECEIVER_NOT_EXPORTED |
| P-11 | Task hijacking prevented | 0054 | ✓ | ✓ | taskAffinity + singleTask |
| P-12 | Tapjacking protection | 0055 | | ✓ | `filterTouchesWhenObscured` |
| P-13 | Deep link validation | 0056 | ✓ | ✓ | URL params validated, App Links autoVerify |
| P-14 | WebView JS disabled unless needed | 0057 | ✓ | ✓ | `setJavaScriptEnabled(true)` |
| P-15 | JS interface secured | 0058 | ✓ | ✓ | `addJavascriptInterface()` — no sensitive ops exposed |
| P-16 | WebView file access restricted | 0059 | ✓ | ✓ | setAllowFileAccess, setAllowUniversalAccessFromFileURLs |
| P-17 | No mixed content | 0060 | ✓ | ✓ | `MIXED_CONTENT_ALWAYS_ALLOW` |
| P-18 | No user-controlled WebView URLs | 0061 | ✓ | ✓ | `loadUrl()` with untrusted intent data |

---

## MASVS-CODE

| # | Check | MASTG Test | L1 | L2 | Look For |
|---|-------|-----------|:--:|:--:|----------|
| Q-01 | Valid signing cert | 0062 | ✓ | ✓ | v2+ scheme, not test/debug cert, RSA 2048+/EC |
| Q-02 | Debug mode disabled | 0063 | ✓ | ✓ | `debuggable=true` |
| Q-03 | Debug symbols stripped | 0064 | | ✓ | `rabin2 -I` — stripped=true |
| Q-04 | Libraries up-to-date | 0065 | ✓ | ✓ | Known CVEs in detected versions |
| Q-05 | SDKs configured securely | 0066 | ✓ | ✓ | Analytics/ad data collection, crash PII |
| Q-06 | Force update mechanism | 0067 | | ✓ | Play In-App Updates or custom version check |
| Q-07 | No remote code loading without integrity | 0068 | ✓ | ✓ | DexClassLoader, PathClassLoader, external loadLibrary |
| Q-08 | SQL injection prevented | 0069 | ✓ | ✓ | String concat in rawQuery/execSQL/Room SimpleSQLiteQuery |
| Q-09 | No command injection | 0070 | ✓ | ✓ | Runtime.exec, ProcessBuilder with user input |
| Q-10 | Input validation | 0071 | ✓ | ✓ | Untrusted data in file paths, HTML, intents, reflection |
| Q-11 | Exception handling sanitized | 0072 | ✓ | ✓ | Stack traces with internal paths/SQL/keys |
| Q-12 | ProGuard/R8 applied | 0073 | | ✓ | Readable class names = no obfuscation |

---

## MASVS-RESILIENCE

| # | Check | MASTG Test | L1 | L2 | Look For |
|---|-------|-----------|:--:|:--:|----------|
| R-01 | App integrity verification | 0074 | | ✓ | Signature check, dex checksum, Play Integrity |
| R-02 | Runtime integrity checks | 0075 | | ✓ | Repackaging, Magisk/Xposed detection |
| R-03 | Root detection | 0076 | | ✓ | su binary, Superuser, test-keys, system props |
| R-04 | Emulator detection | 0077 | | ✓ | Build.FINGERPRINT/MODEL, IMEI, sensors |
| R-05 | Debugger detection | 0078 | | ✓ | `isDebuggerConnected()`, TracerPid, ptrace |
| R-06 | Device attestation | 0079 | | ✓ | PlayIntegrityClient, SafetyNet — server-side check |
| R-07 | Hook detection | 0080 | | ✓ | Port 27042, /proc/self/maps, native hook detection |
| R-08 | Code obfuscation | 0081 | | ✓ | R8/ProGuard, string encryption, control-flow |
| R-09 | Native anti-reversing | 0082 | | ✓ | Symbol stripping, OLLVM, custom packing |

---

## MASVS-PRIVACY

| # | Check | MASTG Test | L1 | L2 | Look For |
|---|-------|-----------|:--:|:--:|----------|
| PR-01 | Minimal data collection | 0083 | ✓ | ✓ | Permissions match app purpose |
| PR-02 | Device IDs handled properly | 0084 | ✓ | ✓ | ANDROID_ID, IMEI, MAC — prefer advertising/instance IDs |
| PR-03 | Location data handling | 0085 | ✓ | ✓ | Fine vs coarse, background access, in logs/analytics |
| PR-04 | User consent for collection | 0086 | ✓ | ✓ | Privacy policy, consent dialogs |
| PR-05 | Third-party tracker data sharing | 0087 | ✓ | ✓ | Firebase, Facebook, AppsFlyer — what data shared |
| PR-06 | User data deletion capability | 0088 | | ✓ | Account deletion, cache clearing, token revocation |

---

## Native Library Security

| # | Check | Tool | Look For |
|---|-------|------|----------|
| NL-01 | Binary protections | `rabin2 -I` | PIE, canary, NX, full RELRO |
| NL-02 | No dangerous imports | `rabin2 -i` | system(), exec*, popen(), dlopen(), gets, strcpy, sprintf |
| NL-03 | No embedded secrets | `rabin2 -zz` | Keys, URLs, credentials, debug strings |
| NL-04 | Symbols stripped | `rabin2 -I` | stripped=true |
| NL-05 | Security tool refs = detection not integration | `rabin2 -zz` | Frida, Xposed, Substrate strings |

---

## APK Signing & Build

| # | Check | Look For |
|---|-------|----------|
| SB-01 | APK Signing v2+ | v1-only = Janus vuln (CVE-2017-13156) |
| SB-02 | Valid cert + strong algo | RSA 2048+/EC 256+, SHA-256+, not expired |
| SB-03 | Target SDK ≥ 31 | Lower misses security defaults |
| SB-04 | Min SDK appropriate | < 24 = devices without critical patches |

---

## Severity Guide

| Severity | Examples |
|----------|----------|
| 🔴 Critical | RCE, auth bypass, exposed private keys, disabled cert validation |
| 🟠 High | Hardcoded API keys with access, SQL injection, unprotected sensitive exports |
| 🟡 Medium | Weak crypto (CBC no MAC), exported components with limited sensitivity, unencrypted token storage |
| 🔵 Low | Debug flags, verbose logging, deprecated APIs, missing obfuscation |
| ⚪ Info | Missing pinning on non-critical endpoints, FLAG_SECURE on non-sensitive screens |

---

## MobSF Cross-Reference

| MobSF Category | Checklist Section |
|----------------|-------------------|
| manifest_analysis | P-01–P-18, SB-01–SB-04 |
| code_analysis | S-01–S-18, C-01–C-15, Q-08–Q-12 |
| network_security | N-01–N-10 |
| permissions | P-01–P-03, PR-01–PR-03 |
| binary_analysis | NL-01–NL-05 |
| file_analysis | S-06, S-07 |
