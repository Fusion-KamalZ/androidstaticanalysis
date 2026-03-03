# Reconnaissance & Intelligence Extraction

What to extract during static analysis that fuels further investigation. Collect into `attack_surface.md`.

---

## 1. Domains & Endpoints

| Item | Where to Look |
|------|---------------|
| API base URLs | Retrofit, OkHttpClient, HttpURLConnection, BuildConfig, string constants |
| WebSocket URLs | `ws://`, `wss://` schemes |
| CDN / asset URLs | Glide, Picasso, assets/, resource strings |
| Firebase URLs | `<project>.firebaseio.com` — test with `.json` suffix |
| GraphQL | `/graphql`, `/gql`, `query {` — check if introspection enabled |
| Deep links | `<data android:scheme>` in manifest |
| OAuth/SSO | `/oauth/`, `/authorize`, `/token` |
| Staging/dev | `staging.`, `dev.`, `qa.`, `test.`, `uat.`, `sandbox.`, `preprod.` |
| Admin/internal | `/admin`, `/debug`, `/swagger`, `/api-docs`, `/actuator` |
| Payment gateways | Stripe, Razorpay, PayPal, Adyen endpoints |

**Search:** `Select-String -Pattern "http://|https://|ws://|wss://"`, `\.firebaseio\.com`, `/api/|/v1/|/v2/|/graphql`, `staging\.|dev\.|test\.`

**MobSF fields:** `urls`, `domains`, `firebase_urls`

---

## 2. API Keys & Secrets

| Pattern | Type |
|---------|------|
| `AIza[0-9A-Za-z_-]{35}` | Google API key |
| `AKIA[0-9A-Z]{16}` | AWS access key |
| `sk_live_` / `pk_live_` | Stripe keys |
| `SG\.[a-zA-Z0-9_-]{22}` | SendGrid API key |
| `-----BEGIN.*PRIVATE KEY-----` | Private key |
| `eyJ[A-Za-z0-9_-]+\.eyJ` | JWT token |
| `hooks\.slack\.com/services` | Slack webhook |
| `[0-9]+-[a-z0-9]+\.apps\.googleusercontent\.com` | Google OAuth Client ID |
| `AAAA[A-Za-z0-9_-]{7}:[A-Za-z0-9_-]{140}` | Firebase server key |
| 32+ char hex/base64 constants | Generic high-entropy secrets |

**Also check:** `google-services.json`, `BuildConfig`, `.properties` files

**MobSF fields:** `secrets`, `firebase_urls`, `file_analysis`

---

## 3. Cloud & Infrastructure

| Indicator | Service | Test |
|-----------|---------|------|
| `s3.amazonaws.com/<bucket>` | AWS S3 | `aws s3 ls s3://<bucket>` |
| `<acct>.blob.core.windows.net` | Azure Blob | Public container access |
| `storage.googleapis.com/<bucket>` | GCP Storage | Public access |
| `<project>.firebaseio.com` | Firebase RTDB | Append `/.json` |
| `firestore.googleapis.com` | Firestore | Security rules check |
| `<key>@sentry.io/<id>` | Sentry DSN | Extract org/project |
| FCM server keys, OneSignal app ID | Push services | Arbitrary notification send |
| `UA-XXXXX-X`, `AW-XXXXX` | Analytics IDs | Digital footprint |

---

## 4. Auth & Session Intelligence

| Item | Where | Why |
|------|-------|-----|
| OAuth scopes | Auth URL params | Over-scoped = excessive access |
| Client ID/Secret | OAuth config, BuildConfig | Secret in mobile = public |
| Session cookies | CookieManager, HTTP headers | Token replay |
| Token refresh | Interceptors, refresh endpoints | Reuse after logout |
| PIN/biometric | BiometricPrompt, KeyguardManager | Crypto-backed or boolean? |
| MFA | OTP generation, TOTP libs | Bypass, rate limiting |
| Password reset | Reset token generation | Predictability, reuse |

---

## 5. Third-Party SDKs

| Category | Examples | Risk |
|----------|----------|------|
| Analytics | Firebase, Mixpanel, Amplitude, AppsFlyer | PII leakage |
| Ads | AdMob, Facebook Ads, Unity Ads | Permission escalation |
| Crash | Crashlytics, Sentry, Bugsnag | Sensitive stack traces |
| Payment | Stripe, Braintree, Razorpay | Amount tampering |
| Social login | Facebook, Google, Apple Sign-In | Token handling |
| Push | FCM, OneSignal, Pusher | Notification spoofing |
| Database | Realm, ObjectBox, Couchbase | Encryption status |
| Network | OkHttp, Retrofit versions | Known CVEs |
| Security | ThreatMetrix, Promon, DexGuard | Defense mapping |

**Identify via:** package names in `jadx_output/sources/com/`, `io/`, `org/`

---

## 6. Developer & Build Intelligence

| Item | Where | Why |
|------|-------|-----|
| Developer emails | Signing cert, google-services.json | Social engineering targets |
| Internal hostnames | Comments, logs, errors | Infrastructure mapping |
| Build variant | `BuildConfig.DEBUG`, BUILD_TYPE, FLAVOR | Verify production build |
| ProGuard status | Class name readability | Obfuscation effectiveness |
| TODO/FIXME/HACK | Source comments | Known issues, shortcuts |
| Test credentials | `test@`, `admin/admin`, `password123` | May be active in prod |
| Internal IPs | `10.x`, `172.16-31.x`, `192.168.x` | Network mapping |
| Feature flags | Remote config, SharedPrefs, BuildConfig | Hidden features, kill switches |
| Database schemas | Room @Entity, CREATE statements | Sensitive columns |

**Search:** `Select-String -Pattern "(?i)TODO|FIXME|HACK|XXX"`, `10\.\d+\.\d+\.\d+`, `BuildConfig\.(DEBUG|API|KEY|SECRET|URL|TOKEN)`

---

## 7. IPC Intelligence

| Item | Where | Action |
|------|-------|--------|
| Custom intent actions | Manifest `<intent-filter>` | Craft triggering intents |
| Content provider URIs | `content://` in code | Query for data exfil |
| Broadcast actions | registerReceiver, sendBroadcast | Intercept/spoof |
| FileProvider paths | `res/xml/file_paths.xml` | Overly broad = file access |
| Implicit intents + data | `new Intent(action)` + putExtra | Data interception |
| PendingIntent targets | getActivity/Service/Broadcast | Hijacking |

---

## 8. Crypto Details

| Extract | From | Why |
|---------|------|-----|
| All `Cipher.getInstance()` calls | Algorithm/Mode/Padding | Catalogue crypto usage |
| All `MessageDigest.getInstance()` | Hash algorithm | Security vs non-security use |
| All `SecretKeySpec` constructions | Key source | Trace key material origin |
| All KeyGenerator/KeyPairGenerator | Algorithm, key size | Verify parameters |
| All KeyStore access | Store type, aliases | Map keystore entries |
| Cert pinning config | Pins, domains, expiry | Verify against prod certs |
| TLS config | Custom SSLContext, TrustManager | Full TLS posture |

---

## 9. Data Flows

Trace sensitive data: entry → storage → transmission → exit.

| Data Type | Track |
|-----------|-------|
| Credentials | Login UI → storage → auth endpoint → token return |
| Session token | Auth response → memory/file/DB → headers → logout |
| Payment card | Input UI → tokenized? → gateway → receipt |
| PII | Registration → DB → endpoints → analytics? |
| Biometric | Android API → keystore? → crypto result |
| Location | GPS → cache/DB → backend + analytics → ads? |
| Device ID | System APIs → SharedPrefs → backend + analytics |

---

## 10. MobSF Report Fields

```
urls                  → Add to §1
domains               → Add to §1
emails                → Add to §6
firebase_urls         → Add to §3 (test with .json)
trackers              → Add to §5
secrets               → Add to §2
permissions           → Cross-ref checklist
manifest_analysis     → Cross-ref checklist
code_analysis         → By severity
binary_analysis       → Cross-ref NL-01–NL-05
file_analysis         → Flagged content
exported_activities   → Add to §7
browsable_activities  → Add to §1 and §7
network_security      → Cross-ref N-01–N-10
certificate_analysis  → Add to §6
average_cvss          → Risk metric
security_score        → Overall score
```
