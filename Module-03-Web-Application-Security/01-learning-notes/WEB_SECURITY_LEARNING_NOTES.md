# Web Application Security: Learning Notes

| | |
|---|---|
| **Programme** | Cybersecurity & Ethical Hacking Virtual Internship, **Codomax Digital Solutions** |
| **Module** | 03: Web Application Security |
| **Deliverable** | Learning Notes |
| **Intern** | _Your Name_ |
| **References** | OWASP Top 10 (2021), OWASP Cheat Sheet Series, MDN Web Docs, RFC 9110 / 9111 / 6265 / 6797 / 7519 |

> ⚖️ **Ethics note:** every attack example in these notes is for understanding defences. Practise only in local sandboxes (`127.0.0.1`, DVWA, this module's Flask lab) or with explicit written authorisation.

---

## Contents

1. [HTTP & HTTPS Fundamentals](#1-http--https-fundamentals)
2. [Status Codes](#2-status-codes)
3. [Security Headers & Cookie Attributes](#3-security-headers--cookie-attributes)
4. [Sessions: Stateful vs. Stateless (Session IDs vs. JWTs)](#4-sessions-stateful-vs-stateless)
5. [Authentication vs. Authorization](#5-authentication-vs-authorization)
6. [OWASP Top 10 (2021): Deep Dive](#6-owasp-top-10-2021-deep-dive)
7. [Cross-Site Scripting (Reflected, Stored, DOM)](#7-cross-site-scripting-xss)
8. [Cross-Site Request Forgery (CSRF)](#8-cross-site-request-forgery-csrf)
9. [Quick-Reference Summary](#9-quick-reference-summary)

---

## 1. HTTP & HTTPS Fundamentals

### 1.1 The request/response lifecycle

```
 Browser                                                       Server
   │  1. DNS lookup          shop.example → 93.184.215.14          │
   │  2. TCP 3-way handshake  SYN → SYN/ACK → ACK                  │
   │  3. TLS handshake (HTTPS) ClientHello → ServerHello + cert    │
   │     → key exchange (ECDHE) → Finished  (TLS 1.3: 1 RTT)       │
   │  4. HTTP request  ───────────────────────────────────────────▶│
   │                                       5. Routing, auth,      │
   │                                          business logic, DB  │
   │  6. HTTP response ◀───────────────────────────────────────────│
   │  7. Browser parses HTML → fetches sub-resources → runs JS    │
```

HTTP is **stateless**: each request stands alone. Applications add state with **cookies** and **tokens**, which is why session management is so security-critical.

### 1.2 Request anatomy

```http
POST /login HTTP/1.1                                   ← method, path, version (request line)
Host: 127.0.0.1:5001                                   ← required; virtual-host routing
User-Agent: Mozilla/5.0 (X11; Linux x86_64) ...        ← client identity (spoofable)
Accept: text/html,application/xhtml+xml
Content-Type: application/x-www-form-urlencoded        ← body encoding
Content-Length: 72
Cookie: session=eyJjc3JmX3Rva2VuIjoi...               ← state (sent automatically!)
Origin: http://127.0.0.1:5001                          ← used for CSRF/CORS checks
Referer: http://127.0.0.1:5001/
                                                       ← blank line separates headers/body
csrf_token=6lkGLBcplBpOUw0c8yt...&username=alice&password=alice123
```

| Method | Purpose | Safe?* | Idempotent? | Security note |
|--------|---------|:-----:|:-----------:|---------------|
| GET | Read | ✅ | ✅ | Never change state with GET. Parameters end up in logs, history and `Referer` |
| POST | Create / action | ❌ | ❌ | Needs CSRF protection |
| PUT | Replace | ❌ | ✅ | Check authorisation per object |
| PATCH | Partial update | ❌ | ❌ | Watch for mass-assignment |
| DELETE | Remove | ❌ | ✅ | Authorisation + CSRF |
| OPTIONS | CORS preflight / capabilities | ✅ | ✅ | Don't reflect arbitrary origins |
| HEAD / TRACE | Headers only / echo | ✅ | ✅ | Disable TRACE (Cross-Site Tracing) |

\*Safe = should not change server state (RFC 9110).

### 1.3 Response anatomy

```http
HTTP/1.1 302 FOUND                                     ← status line
Location: /                                            ← redirect target
Set-Cookie: session=.eJyrVoov...; Expires=...; HttpOnly; Path=/; SameSite=Lax
Content-Security-Policy: default-src 'self'; script-src 'self'; frame-ancestors 'none'
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
Strict-Transport-Security: max-age=31536000; includeSubDomains
Content-Type: text/html; charset=utf-8
Cache-Control: no-store
```

### 1.4 HTTPS: what TLS does and doesn't give you

| TLS provides | TLS does **not** provide |
|--------------|--------------------------|
| **Confidentiality**: traffic encrypted in transit | Protection from app bugs (SQLi, XSS, IDOR) |
| **Integrity**: tampering detected (AEAD ciphers) | Protection of data at rest |
| **Server authentication**: certificate chain → trusted CA | Proof that the site is benign (phishing sites have valid certs) |
| Forward secrecy (ECDHE) | Protection once the endpoint is compromised |

Best practice: TLS 1.2+ (prefer 1.3), disable SSLv3/TLS 1.0/1.1 and weak ciphers (RC4, 3DES, CBC-SHA1 where possible), redirect HTTP→HTTPS, and enable **HSTS**.

---

## 2. Status Codes

| Class | Code | Meaning | Security relevance |
|-------|------|---------|--------------------|
| 1xx | 101 | Switching Protocols | WebSocket upgrade. Auth must be checked here too |
| 2xx | 200 | OK | Success. A 200 on `/admin` for a normal user is a finding |
| | 201 / 204 | Created / No Content | |
| 3xx | 301 / 302 | Moved / Found | **Open redirect** if `Location` comes from user input |
| | 304 | Not Modified | Caching. Sensitive pages need `Cache-Control: no-store` |
| 4xx | 400 | Bad Request | Used for failed CSRF/validation |
| | **401** | Unauthorized → really *unauthenticated* | "Who are you?" |
| | **403** | Forbidden → *unauthorised* | "I know who you are, and the answer is no" |
| | 404 | Not Found | Some apps return 404 instead of 403 to hide that a resource exists |
| | 405 | Method Not Allowed | Verb tampering tests |
| | 429 | Too Many Requests | Rate limiting / brute-force defence |
| 5xx | 500 | Internal Server Error | Stack traces and SQL errors here mean information disclosure (A05) |
| | 502 / 503 | Bad Gateway / Unavailable | Reverse-proxy issues, DoS indicators |

**Testing tip:** differences in status code, response length or timing between a valid and an invalid username are a **username enumeration** oracle.

---

## 3. Security Headers & Cookie Attributes

### 3.1 Response headers

| Header | Example value | Defends against | Notes |
|--------|---------------|-----------------|-------|
| **Content-Security-Policy (CSP)** | `default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'` | XSS, data injection, clickjacking | Avoid `'unsafe-inline'` / `'unsafe-eval'` in `script-src`. Use nonces/hashes for inline scripts. Roll out with `Content-Security-Policy-Report-Only` |
| **Strict-Transport-Security (HSTS)** | `max-age=31536000; includeSubDomains; preload` | SSL stripping, cookie theft over HTTP | Only honoured over HTTPS. `preload` → browser hard-coded list |
| **X-Frame-Options** | `DENY` / `SAMEORIGIN` | Clickjacking | Legacy. CSP `frame-ancestors` supersedes it, but send both |
| **X-Content-Type-Options** | `nosniff` | MIME sniffing (e.g. an uploaded `.txt` run as script) | |
| **Referrer-Policy** | `strict-origin-when-cross-origin` / `no-referrer` | Token/URL leakage via `Referer` | |
| **Permissions-Policy** | `camera=(), microphone=(), geolocation=()` | Abuse of powerful browser features | |
| **Cache-Control** | `no-store` | Sensitive pages cached on shared machines/proxies | |
| **Cross-Origin-Opener-Policy** | `same-origin` | Cross-window attacks (XS-Leaks, Spectre) | |
| ~~X-XSS-Protection~~ | `0` | (deprecated) | Old auditor removed from browsers. Set to `0` or omit |
| `Server` / `X-Powered-By` | *(remove)* | Fingerprinting | e.g. `Server: Werkzeug/3.1.9 Python/3.13` |

### 3.2 Cookie attributes

```http
Set-Cookie: session=abc123; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=1800
Set-Cookie: __Host-session=abc123; Path=/; Secure; HttpOnly; SameSite=Strict
```

| Attribute | Purpose |
|-----------|---------|
| **Secure** | Only sent over HTTPS |
| **HttpOnly** | Not readable via `document.cookie`. Limits XSS session theft |
| **SameSite=Strict** | Never sent on cross-site requests. Strongest, but breaks inbound links into logged-in pages |
| **SameSite=Lax** | Sent on top-level cross-site **GET** navigations only. Blocks cross-site POST CSRF. Browser default in Chromium |
| **SameSite=None** | Always sent cross-site. **Requires `Secure`**. Needed for third-party embeds |
| **Domain** | Omit to scope to the exact host. Setting it widens scope to subdomains |
| **Path** | Narrows scope (not a security boundary) |
| **Max-Age / Expires** | Persistent vs. session cookie |
| **`__Host-` prefix** | Browser enforces `Secure`, `Path=/`, no `Domain`, which prevents subdomain cookie injection |

---

## 4. Sessions: Stateful vs. Stateless

### 4.1 Stateful: server-side session IDs

```
Login OK ─▶ server creates record  sessions["f3a9…"] = {user_id: 2, role: "user", exp: …}
         ─▶ Set-Cookie: sid=f3a9…   (random, ≥128 bits of entropy, meaningless by itself)
Each request: Cookie sid=f3a9… ─▶ server looks up record ─▶ user context
Logout: server deletes record ─▶ token is dead immediately
```

### 4.2 Stateless: JSON Web Tokens (JWT)

```
eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9 . eyJzdWIiOiIyIiwicm9sZSI6InVzZXIiLCJleHAiOjE3NjQ1MTIwMDB9 . 4Jx…sig
└──────────── header ───────────────┘   └──────────────────── payload (claims) ───────────────────┘   └ signature ┘
{"alg":"HS256","typ":"JWT"}              {"sub":"2","role":"user","exp":1764512000}                    HMAC-SHA256(key, h.p)
```

The payload is **Base64URL-encoded, not encrypted**. Anyone can read it, and only the signature stops tampering.

### 4.3 Comparison

| Aspect | Session ID (stateful) | JWT (stateless) |
|--------|----------------------|-----------------|
| Where state lives | Server store (memory, Redis, DB) | Inside the token (client-held) |
| Revocation / logout | ✅ Immediate (delete record) | ❌ Hard. Valid until `exp`. Needs a denylist or short expiry + refresh tokens |
| Scalability | Needs a shared store across nodes | No lookup. Good for microservices/APIs |
| Size | Small (~32 bytes) | Larger (hundreds of bytes+) |
| Data exposure | None (opaque) | Claims readable by anyone |
| Typical transport | Cookie (`HttpOnly`) | `Authorization: Bearer` header or cookie |
| CSRF exposure | Yes if in a cookie | Not if sent in a header. Yes if stored in a cookie |
| XSS exposure | Low with `HttpOnly` | **High** if stored in `localStorage` |

> Flask's default `session` is a hybrid: a **signed client-side cookie** (like a JWT). It's tamper-evident but readable, and it depends entirely on the secrecy of `SECRET_KEY`.

### 4.4 Common session & JWT flaws

| Flaw | Example | Fix |
|------|---------|-----|
| Predictable IDs | `sid=1001`, `1002` | CSPRNG, ≥128 bits |
| **Session fixation** | Attacker plants a known sid before the victim logs in | **Regenerate the session ID on login** and on privilege change |
| No expiry | Session valid forever | Idle (~15–30 min) + absolute timeouts |
| Logout doesn't invalidate | Only the cookie is deleted client-side | Destroy the server record |
| Token in URL | `?sid=…` leaks via Referer/logs | Cookies or headers only |
| JWT `alg: none` | Signature stripped and accepted | Allow-list the algorithm server-side |
| JWT alg confusion | RS256 public key used as HS256 secret | Pin the algorithm per key |
| Weak HS256 secret | `secret`, `changeme` → cracked offline (hashcat -m 16500) | ≥256-bit random secret, rotation |
| Missing claim checks | `exp`, `aud`, `iss` not validated | Validate all registered claims |

---

## 5. Authentication vs. Authorization

| | **Authentication (AuthN)** | **Authorization (AuthZ)** |
|---|---|---|
| Question | *Who are you?* | *What are you allowed to do?* |
| Happens | First (login) | On **every** request, for **every** object |
| Mechanisms | Passwords + MFA, passkeys/WebAuthn, OAuth2/OIDC login, certificates | RBAC, ABAC, ACLs, ownership checks, OAuth2 scopes |
| Failure code | 401 | 403 (or 404 to hide existence) |
| OWASP category | A07 Identification & Authentication Failures | A01 Broken Access Control |
| Lab example | `admin' -- ` bypasses login (VULN-01) | alice reads `/api/profile/1` (VULN-04) |

**Key principle:** being authenticated says nothing about what you're authorised to do. VULN-04 in the lab checks `"user_id" in session` (AuthN) and stops there.

```python
# AuthN only (vulnerable)               # AuthN + AuthZ (patched)
if "user_id" not in session:            if "user_id" not in session:
    return 401                              return 401
return profile(user_id)                 if session["user_id"] != user_id and session["role"] != "admin":
                                            return 403
                                        return profile(user_id)
```

---

## 6. OWASP Top 10 (2021): Deep Dive

| Rank | Category | Covered below |
|------|----------|:---:|
| A01 | Broken Access Control | ✅ |
| A02 | Cryptographic Failures | ✅ |
| A03 | Injection (incl. XSS) | ✅ |
| A04 | Insecure Design | ✅ |
| A05 | Security Misconfiguration | ✅ |
| A06 | Vulnerable & Outdated Components | summary |
| A07 | Identification & Authentication Failures | ✅ |
| A08 | Software & Data Integrity Failures | summary |
| A09 | Security Logging & Monitoring Failures | summary |
| A10 | Server-Side Request Forgery (SSRF) | summary |

---

### A01: Broken Access Control

**What:** users can act outside their intended permissions. It's the #1 category: 94% of apps tested had some form of it.

| Variant | Example |
|---------|---------|
| **IDOR** (horizontal) | `GET /api/profile/1` as user 2 |
| Vertical privilege escalation | Normal user reaches `/admin/deleteUser` |
| Forced browsing | Unlinked pages like `/backup.zip`, `/admin/` |
| Parameter/cookie tampering | `role=admin` hidden field, `isAdmin=true` cookie |
| Missing function-level checks | API enforces AuthZ in the UI only, not on the endpoint |
| CORS misconfiguration | `Access-Control-Allow-Origin` reflects any origin with credentials |
| Path traversal | `?file=../../etc/passwd` |

**Testing:** use two accounts (A and B) and replay A's requests with B's session (Burp **Autorize** extension). Iterate IDs in Intruder. Remove or alter role parameters. Try other HTTP verbs.

**Prevention:**
- **Deny by default.** Enforce on the server in one central place (decorator/middleware/policy).
- Check **ownership** of every object (`WHERE id = ? AND owner_id = ?`).
- Use non-sequential identifiers (UUIDs) as defence in depth, **never** as the only control.
- Log access-control failures and alert on repeats. Rate-limit APIs.

---

### A02: Cryptographic Failures

**What:** sensitive data exposed because crypto is missing, weak or misused (formerly "Sensitive Data Exposure").

| Failure | Example | Fix |
|---------|---------|-----|
| Cleartext transport | Login over HTTP, FTP, Telnet | TLS 1.2+/1.3 everywhere + HSTS |
| Plaintext password storage | `password = 'alice123'` (lab VULN-05) | **Argon2id**, scrypt or bcrypt (salted, slow, memory-hard) |
| Fast/unsalted hashes | `MD5(password)`, `SHA1(password)` | Same. Never use general-purpose hashes for passwords |
| Weak algorithms/modes | DES, RC4, AES-ECB (pattern leakage) | AES-256-GCM / ChaCha20-Poly1305 |
| Hard-coded/leaked keys | `SECRET_KEY="dev-secret-key"` in Git | Secrets manager / env vars, rotation |
| Insecure randomness | `random.random()` for tokens | `secrets` module / CSPRNG |
| Missing cert validation | `verify=False` in `requests` | Always validate. Pin where appropriate |
| Over-exposure | `SELECT *` returned to client | Data minimisation, classification |

```python
# Python: password hashing done right
from werkzeug.security import generate_password_hash, check_password_hash
h = generate_password_hash("alice123")        # 'scrypt:32768:8:1$<salt>$<hash>'
check_password_hash(h, "alice123")            # True (constant-time comparison)
```

---

### A03: Injection

**What:** untrusted data is sent to an interpreter as part of a command or query. Covers SQL, NoSQL, OS command, LDAP, XPath, template (SSTI), header/CRLF injection, and since 2021 **XSS** as well.

#### SQL injection types

| Type | How data comes back | Lab/DVWA payload example |
|------|---------------------|--------------------------|
| **In-band: error-based** | DB error messages | `'` → `unrecognized token` |
| **In-band: UNION-based** | Results merged into page output | `' UNION SELECT id, username, password FROM users-- ` |
| **Blind: boolean** | Page differs for true/false | `1' AND 1=1-- ` vs `1' AND 1=2-- ` |
| **Blind: time-based** | Response delay | MySQL `1' AND SLEEP(5)-- ` |
| **Out-of-band** | DNS/HTTP to attacker server | `LOAD_FILE('\\\\attacker\\x')` (MSSQL/MySQL on Windows) |
| **Auth bypass** | Logic short-circuit | `admin' -- ` · `' OR '1'='1' -- ` |

```python
# ❌ Vulnerable: string building
cur.execute(f"SELECT * FROM users WHERE name = '{name}'")
# ❌ Still vulnerable: "escaping" by hand / % formatting
cur.execute("SELECT * FROM users WHERE name = '%s'" % name.replace("'", "''"))
# ✅ Parameterised (DB driver binds values separately from SQL text)
cur.execute("SELECT * FROM users WHERE name = ?", (name,))
# ✅ ORM (SQLAlchemy) also parameterises
User.query.filter_by(name=name).first()
```

**OS command injection:** `ping -c1 {ip}` with `ip=127.0.0.1; id` (DVWA *Command Injection*). Fix: avoid shells (`subprocess.run(["ping", "-c1", ip], shell=False)`) and validate input (`ipaddress.ip_address(ip)`).

**Prevention summary:** parameterised queries/prepared statements → allow-list input validation → least-privilege DB account → escape only as a last resort → WAF as defence in depth (never the fix itself).

---

### A04: Insecure Design

**What:** flaws in the *design*, i.e. missing or ineffective security controls, as opposed to implementation bugs. You can't patch your way out of a design that never included the control.

| Example | Design gap |
|---------|------------|
| Password reset via "security questions" | Answers are guessable or researchable via OSINT |
| Unlimited login / OTP attempts | No rate-limit requirement. 6-digit OTPs fall to brute force |
| Coupon/discount reusable without limit | Business-logic abuse case not modelled |
| Cinema booking with no deposit for large groups | Lets a bot reserve all seats (DoS of inventory) |
| Trusting client-side price or role fields | Trust boundary drawn in the wrong place |
| DVWA cookie `security=low` decides protection level | Security state controlled by the client |

**Prevention:**
- **Threat modelling** (STRIDE, data-flow diagrams) at design time.
- Write **abuse cases / misuse stories** next to user stories ("As an attacker, I want to…").
- Secure design patterns and reference architectures (OWASP ASVS, SAMM).
- Plausibility checks and rate limits on every business flow. Segregate tenants.

---

### A05: Security Misconfiguration

**What:** insecure defaults, incomplete configuration, verbose errors, unnecessary features.

| Example | Lab/DVWA evidence |
|---------|-------------------|
| Debug mode in production | Flask `debug=True` → Werkzeug console → **RCE** |
| Verbose errors | Lab VULN-06 prints SQL query + DB error |
| Default credentials | DVWA `admin/password`, Tomcat `tomcat/tomcat` |
| Missing security headers | No CSP/XFO/nosniff on vulnerable app |
| Directory listing | `/dvwa/docs/` |
| Unnecessary services/methods | TRACE enabled, sample apps, phpinfo.php |
| Insecure cookie flags | No `HttpOnly`/`SameSite`/`Secure` |
| Cloud storage | Public S3 bucket |
| Hard-coded secret key | `SECRET_KEY="dev-secret-key"` → forgeable sessions |

**Prevention:** a repeatable hardening process (CIS Benchmarks), minimal platforms, identical config across dev/stage/prod with different secrets, automated config scanning (e.g. ZAP baseline in CI), and patching (overlaps with A06).

---

### A06–A10 Summary

| Category | One-liner | Key control |
|----------|-----------|-------------|
| **A06** Vulnerable & Outdated Components | Known-CVE libraries/frameworks (Log4Shell, Struts) | SBOM, `pip-audit`, Dependabot, patch SLAs |
| **A08** Software & Data Integrity Failures | Unsigned updates, insecure deserialisation (`pickle.loads` on user data), poisoned CI/CD | Signatures, SRI for CDNs, safe formats (JSON), pipeline hardening |
| **A09** Logging & Monitoring Failures | Breaches go unnoticed (median dwell time is weeks) | Log auth/AuthZ failures with context, alerting, tamper-proof storage. Never log secrets |
| **A10** SSRF | Server fetches attacker-supplied URLs (`http://169.254.169.254/` cloud metadata) | Allow-list destinations, block internal ranges, disable redirects, network segmentation |

---

### A07: Identification & Authentication Failures

**What:** weaknesses in confirming identity and managing sessions.

| Weakness | Example | Fix |
|----------|---------|-----|
| Credential stuffing / brute force | No throttling on `/login` | Rate limiting, lockout/back-off (lab: 429 after 5 failures), CAPTCHA, breached-password checks |
| Weak/default passwords | `admin/password` | NIST SP 800-63B: ≥8 (better 12+) chars, deny-list common passwords, no forced composition rules |
| Missing MFA | Password-only admin login | TOTP / WebAuthn passkeys, especially for privileged users |
| User enumeration | "User not found" vs "Wrong password", timing differences | Generic messages, constant-time checks (lab uses a dummy hash) |
| Session fixation | Session ID not rotated on login | `session.clear()` / regenerate on login |
| Session doesn't expire | Never times out, logout is client-only | Idle + absolute timeouts, server-side invalidation |
| Credentials in URL | `?password=...` | POST bodies over TLS |
| Weak recovery | Knowledge-based questions | Time-limited, single-use, random reset tokens sent out-of-band |

---

## 7. Cross-Site Scripting (XSS)

XSS = attacker-controlled script runs **in the victim's browser, in the vulnerable site's origin**. It can read the DOM, make authenticated requests, steal non-HttpOnly cookies, log keystrokes and deface pages. OWASP 2021 groups it under **A03 Injection**.

| Type | Where the payload lives | Trigger | Lab/DVWA example |
|------|------------------------|---------|------------------|
| **Reflected** | In the request (URL/form), echoed back immediately | Victim clicks a crafted link | `/search?q=<script>alert(document.cookie)</script>` (lab VULN-03) · DVWA *XSS (Reflected)* |
| **Stored (persistent)** | Saved server-side (comments, profile, logs) | Every visitor to the page | DVWA *XSS (Stored)* guestbook: `<script>alert('stored')</script>` |
| **DOM-based** | Never reaches the server. Client JS writes a source (`location.hash`) into a sink (`innerHTML`) | Crafted URL fragment | DVWA *XSS (DOM)*: `?default=<script>alert(1)</script>` |

```
Reflected:  Attacker ──link──▶ Victim ──GET ?q=<script>──▶ Server ──echoes <script>──▶ Victim browser executes
Stored:     Attacker ──POST comment <script>──▶ Server DB ──every page view──▶ All victims execute
```

### Context matters for encoding

| Output context | Example | Required encoding |
|----------------|---------|-------------------|
| HTML body | `<p>{{ q }}</p>` | HTML entity (`<` → `&lt;`). Jinja2 autoescape does this |
| HTML attribute | `<input value="{{ q }}">` | Attribute encoding + **always quote** attributes |
| JavaScript | `<script>var x = "{{ q }}"</script>` | JS string escaping, or better `{{ q\|tojson }}` |
| URL | `<a href="{{ url }}">` | URL-encode + allow-list scheme (block `javascript:`) |
| CSS | `style="color: {{ c }}"` | Avoid. Strict allow-list |

### Prevention (layered)
1. **Contextual output encoding** by default (template auto-escaping). Never use `|safe` / `Markup()` / `innerHTML` with user data.
2. **Sanitise** when HTML input is a feature (rich text): allow-list sanitiser such as `nh3`/`bleach` (Python) or DOMPurify (JS).
3. **CSP** without `'unsafe-inline'`, so injected inline scripts are blocked.
4. **HttpOnly** cookies to limit session theft.
5. Input validation (type/length/charset) as defence in depth.
6. Safe DOM APIs: `textContent` instead of `innerHTML`.

---

## 8. Cross-Site Request Forgery (CSRF)

CSRF makes a logged-in victim's browser send a **state-changing** request the victim didn't intend. It works because browsers attach cookies automatically.

```html
<!-- hosted on attacker.example; victim is logged into the vulnerable app -->
<form action="http://127.0.0.1:5000/change-email" method="POST" id="f">
  <input type="hidden" name="email" value="attacker@evil.example">
</form>
<script>document.getElementById('f').submit()</script>

<!-- GET-based state change: even simpler -->
<img src="http://127.0.0.1/dvwa/vulnerabilities/csrf/?password_new=hacked&password_conf=hacked&Change=Change">
```

| Condition for CSRF | Breaks it |
|--------------------|-----------|
| Cookie-based session sent cross-site | `SameSite=Lax/Strict` |
| Predictable request (no secret parameter) | **Anti-CSRF token** (synchroniser or double-submit) |
| State change via GET | Use POST/PUT/DELETE for state changes |
| No re-authentication for sensitive actions | Require current password / MFA for password and email changes |

**Prevention:**
- **Synchroniser token pattern:** a random per-session token in a hidden field, compared server-side in constant time (implemented in `patched_app.py`: missing/invalid token → `400`). Framework option: Flask-WTF `CSRFProtect`.
- `SameSite=Lax` (default) or `Strict` cookies as defence in depth.
- Verify `Origin` / `Referer` headers for sensitive endpoints.
- Note: **XSS defeats CSRF tokens**, because script on the page can read them. Fix XSS first.

| | XSS | CSRF |
|---|---|---|
| Exploits | The user's trust in the **site** | The site's trust in the **user's browser** |
| Attacker can read responses? | ✅ Yes | ❌ No (blind, write-only) |
| Primary defence | Output encoding + CSP | Anti-CSRF tokens + SameSite |

---

## 9. Quick-Reference Summary

| Topic | Remember this |
|-------|---------------|
| HTTP | Stateless. Cookies/tokens add state, so protect them |
| HTTPS | Protects transit, not application logic |
| Headers | CSP, HSTS, `frame-ancestors`/XFO, `nosniff`, Referrer-Policy |
| Cookies | `Secure; HttpOnly; SameSite=Lax`, `__Host-` prefix |
| Sessions | Random IDs, regenerate on login, idle + absolute timeouts, server-side logout |
| JWT | Readable not secret. Pin `alg`, validate `exp/aud/iss`, short-lived |
| AuthN vs AuthZ | 401 vs 403. Check AuthZ on **every object, every request** |
| A01 | Deny by default, ownership checks server-side |
| A02 | TLS everywhere, Argon2id/scrypt/bcrypt, no hard-coded secrets |
| A03 | Parameterised queries, contextual output encoding |
| A04 | Threat-model, abuse cases, rate-limit business flows |
| A05 | No debug, generic errors, hardened defaults, headers |
| A07 | MFA, throttling, generic errors, no enumeration |
| XSS | Auto-escape + CSP + HttpOnly |
| CSRF | Tokens + SameSite + no state-changing GETs |

### Further reading
- OWASP Top 10 2021: <https://owasp.org/Top10/>
- OWASP Cheat Sheet Series: <https://cheatsheetseries.owasp.org/> (SQL Injection Prevention, XSS Prevention, CSRF Prevention, Session Management, Authentication, Password Storage)
- OWASP ASVS 4.0.3: <https://owasp.org/www-project-application-security-verification-standard/>
- PortSwigger Web Security Academy (free labs): <https://portswigger.net/web-security>
- MDN HTTP headers: <https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers>
- NIST SP 800-63B: Digital Identity Guidelines (Authentication)

<sub>Module 03 · Codomax Digital Solutions Cybersecurity & Ethical Hacking Virtual Internship · Educational use only.</sub>
