# 🕸️ Web Proxies: Burp Suite & OWASP ZAP

> **Target:** DVWA at `http://192.168.56.101/dvwa/` (Metasploitable2, host-only network).
> Default DVWA credentials: `admin` / `password`. Security level set to **low** for learning, then **high** for comparison.
> ⚠️ Intercepting or actively scanning web apps you don't own or have written permission to test is illegal.

---

## 1. How an Intercepting Proxy Works

```
 ┌─────────┐   HTTP(S)   ┌───────────────────────┐   HTTP(S)   ┌────────────────────┐
 │ Browser │ ──────────▶ │ Burp / ZAP            │ ──────────▶ │ DVWA               │
 │         │ ◀────────── │ 127.0.0.1:8080 / 8081 │ ◀────────── │ 192.168.56.101:80  │
 └─────────┘             │ intercept · log · edit│             └────────────────────┘
                         └───────────────────────┘
```

The proxy sits between browser and server as a man-in-the-middle **you control**. For HTTPS it presents its own CA-signed certificate, which is why you install its CA in the **testing browser only**.

---

## 2. Browser Proxy Configuration

Use a **dedicated testing browser profile** so you don't proxy (and log) your personal browsing.

### Option A — Burp's embedded Chromium (simplest)
Burp ▸ **Proxy ▸ Intercept ▸ Open browser**. It's pre-configured and trusts Burp's CA.

### Option B — Firefox + FoxyProxy

| Setting | Burp Suite | OWASP ZAP |
|---------|------------|-----------|
| Proxy host | `127.0.0.1` | `127.0.0.1` |
| Port | `8080` | `8081` (change ZAP's default 8080 if both run at once: *Tools ▸ Options ▸ Network ▸ Local Servers/Proxies*) |
| FoxyProxy URL pattern | `*192.168.56.*` | `*192.168.56.*` |

> Firefox doesn't proxy `localhost`/`127.0.0.1` by default. Set `network.proxy.allow_hijacking_localhost = true` in `about:config` if you test a local app.

### Install the CA certificate (HTTPS targets)
- **Burp:** browse to `http://burpsuite` ▸ *CA Certificate* ▸ Firefox ▸ Settings ▸ Certificates ▸ Import ▸ trust for websites.
- **ZAP:** *Tools ▸ Options ▸ Network ▸ Server Certificates ▸ Save*, then import the same way.
- 🔐 Remove the CA when you're done testing. Anyone with that private key can impersonate any site to that browser.

### Scope (Burp ▸ Target ▸ Scope settings)

```
Include:  Protocol: HTTP   Host: ^192\.168\.56\.101$   Port: ^80$   File: ^/dvwa/.*
Proxy ▸ Options ▸ "Don't send items to Proxy history or live tasks, if out of scope" ✔
```

Scope keeps history clean and stops tools from touching anything out of bounds.

---

## 3. Burp Suite — Intercept & Modify

### 3.1 Capture the login
1. Proxy ▸ Intercept **On**.
2. Log in to DVWA as `admin` / `password`.
3. Burp holds the request:

```http
POST /dvwa/login.php HTTP/1.1
Host: 192.168.56.101
User-Agent: Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0
Content-Type: application/x-www-form-urlencoded
Content-Length: 44
Cookie: security=high; PHPSESSID=9c1e8f6a2b3d4e5f6a7b8c9d0e1f2a3b
Connection: close

username=admin&password=password&Login=Login
```

🔎 Credentials travel in **cleartext over HTTP** (this matches the Wireshark finding).

4. **Forward** to send it, or **Drop** to discard it.

### 3.2 Modifying a request in flight
Navigate to **DVWA Security**. While intercepting, change the cookie value:

```diff
- Cookie: security=high; PHPSESSID=9c1e8f6a2b3d4e5f6a7b8c9d0e1f2a3b
+ Cookie: security=low;  PHPSESSID=9c1e8f6a2b3d4e5f6a7b8c9d0e1f2a3b
```

🔎 The app trusts a **client-controlled cookie** to decide its security level. Lesson: never trust client-side state.

---

## 4. Burp Repeater — Manual Testing

Repeater replays and edits one request as often as you like. It's the main tool for manual validation.

1. Proxy ▸ HTTP history ▸ right-click a request ▸ **Send to Repeater** (`Ctrl+R`).
2. Edit ▸ **Send** ▸ compare responses side by side.

### Example: DVWA *SQL Injection* module (security = low)

**Baseline request**

```http
GET /dvwa/vulnerabilities/sqli/?id=1&Submit=Submit HTTP/1.1
Host: 192.168.56.101
Cookie: security=low; PHPSESSID=9c1e8f6a2b3d4e5f6a7b8c9d0e1f2a3b
```

**Baseline response (excerpt)**

```html
<pre>ID: 1<br />First name: admin<br />Surname: admin</pre>
```

**Test 1: single quote, to check for an error-based indicator**

```http
GET /dvwa/vulnerabilities/sqli/?id=1'&Submit=Submit HTTP/1.1
```

```text
HTTP/1.1 200 OK
...
You have an error in your SQL syntax; check the manual that corresponds to your MySQL server
version for the right syntax to use near ''1''' at line 1
```

**Test 2: boolean logic, to confirm the injection**

```http
GET /dvwa/vulnerabilities/sqli/?id=1'+OR+'1'='1&Submit=Submit HTTP/1.1
```

```html
<pre>ID: 1' OR '1'='1<br />First name: admin<br />Surname: admin</pre>
<pre>ID: 1' OR '1'='1<br />First name: Gordon<br />Surname: Brown</pre>
<pre>ID: 1' OR '1'='1<br />First name: Hack<br />Surname: Me</pre>
<pre>ID: 1' OR '1'='1<br />First name: Pablo<br />Surname: Picasso</pre>
<pre>ID: 1' OR '1'='1<br />First name: Bob<br />Surname: Smith</pre>
```

🔎 **Confirmed SQL injection:** the `id` parameter is concatenated straight into the query. Validation stopped at proof of concept. No data was extracted beyond the demo users.

| Security level | Result of `1' OR '1'='1` |
|----------------|--------------------------|
| low | All rows returned (vulnerable) |
| medium | Input moved to POST + `mysql_real_escape_string`. Numeric injection still possible |
| high | Value set via a session page + `LIMIT 1`. Harder, still not parameterised |
| impossible | PDO prepared statements + anti-CSRF token. **Not vulnerable** |

**Remediation:** parameterised queries / prepared statements, input type validation (`id` must be an integer), least-privilege DB account, generic error pages.

### Other Burp tools used
| Tool | Use in this lab |
|------|-----------------|
| **Decoder** | Base64/URL-decode cookies and parameters |
| **Comparer** | Diff two responses (e.g. valid vs. invalid login) |
| **Intruder** (CE, rate-limited) | Small wordlist against the DVWA *Brute Force* module (lab only) |

---

## 5. OWASP ZAP — Automated Baseline Scan

### 5.1 GUI workflow
1. Launch ZAP ▸ choose **"No, I do not want to persist this session"** (or persist to an encrypted disk).
2. Set mode to **Standard** (not *ATTACK*), and define a **Context**: *Include in context* `http://192.168.56.101/dvwa.*`
3. **Authentication** (so the spider reaches logged-in pages): Context ▸ Authentication ▸ *Form-based*
   - Login URL: `http://192.168.56.101/dvwa/login.php`
   - POST data: `username={%username%}&password={%password%}&Login=Login`
   - Logged-in indicator regex: `\Qlogout.php\E`
   - User: `admin` / `password`
   - Exclude `logout.php` and `setup.php` from the context, otherwise the spider logs out or **resets the DB**.
4. **Spider** ▸ then **AJAX Spider** for JS-driven links.
5. **Passive scan** runs automatically on all proxied/spidered traffic.
6. **Active Scan** ▸ policy *Default* ▸ only against the context (lab).
7. **Report** ▸ *Generate Report* ▸ HTML/Markdown.

### 5.2 Baseline scan via Docker (passive only, CI-friendly)

The **baseline** scan spiders for one minute and runs **passive rules only**, without sending attack payloads.

```bash
docker run --rm --network host -v "$(pwd)/zap-reports:/zap/wrk:rw" \
  ghcr.io/zaproxy/zaproxy:stable zap-baseline.py \
  -t http://192.168.56.101/dvwa/ \
  -r dvwa-baseline.html -J dvwa-baseline.json -I
```

**Sample console output (abridged)**

```text
Total of 38 URLs
PASS: Vulnerable JS Library (Powered by Retire.js) [10003]
PASS: Cookie Without Secure Flag [10011] (not applicable: HTTP)
...
WARN-NEW: Cookie No HttpOnly Flag [10010] x 2
	http://192.168.56.101/dvwa/login.php (200 OK)
WARN-NEW: Cookie without SameSite Attribute [10054] x 2
WARN-NEW: Missing Anti-clickjacking Header [10020] x 9
	http://192.168.56.101/dvwa/login.php (200 OK)
WARN-NEW: X-Content-Type-Options Header Missing [10021] x 14
WARN-NEW: Server Leaks Version Information via "Server" HTTP Response Header Field [10036] x 16
WARN-NEW: Server Leaks Information via "X-Powered-By" HTTP Response Header Field(s) [10037] x 9
	X-Powered-By: PHP/5.2.4-2ubuntu5.10
WARN-NEW: Content Security Policy (CSP) Header Not Set [10038] x 9
WARN-NEW: Absence of Anti-CSRF Tokens [10202] x 4
WARN-NEW: Directory Browsing [0] x 1
	http://192.168.56.101/dvwa/docs/
FAIL-NEW: 0	FAIL-INPROG: 0	WARN-NEW: 9	WARN-INPROG: 0	INFO: 3	IGNORE: 0	PASS: 47
```

### 5.3 Active scan highlights (lab, security=low)

| Alert | Risk | Confidence | Example URL |
|-------|------|------------|-------------|
| SQL Injection – MySQL | 🔴 High | Medium | `/dvwa/vulnerabilities/sqli/?id=` |
| Remote OS Command Injection | 🔴 High | Medium | `/dvwa/vulnerabilities/exec/` (`ip` param) |
| Cross Site Scripting (Reflected) | 🔴 High | Medium | `/dvwa/vulnerabilities/xss_r/?name=` |
| Path Traversal | 🔴 High | Medium | `/dvwa/vulnerabilities/fi/?page=` |
| Absence of Anti-CSRF Tokens | 🟠 Medium | Low | `/dvwa/vulnerabilities/csrf/` |
| Missing Anti-clickjacking Header | 🟠 Medium | Medium | site-wide |
| Cookie No HttpOnly Flag | 🟡 Low | Medium | `PHPSESSID`, `security` |
| Server Leaks Version (Apache/2.2.8, PHP/5.2.4) | 🟡 Low | High | site-wide |

> ⚠️ Automated scanners produce **false positives and negatives**. Every High/Medium was manually re-validated in Burp Repeater before going into the report.

---

## 6. Burp vs. ZAP — When to Use Which

| Aspect | Burp Suite Community | OWASP ZAP |
|--------|----------------------|-----------|
| Licence | Free (Pro is paid) | Free & open source (Apache 2.0) |
| Manual testing (Repeater) | ⭐ Excellent | Good (Requester / Manual Request Editor) |
| Automated active scanning | Pro only | ✅ Included |
| CI/CD automation | Pro / Enterprise | ✅ Docker baseline/full/API scans, Automation Framework |
| Intruder / fuzzing | Throttled in CE | Fuzzer, not throttled |
| Extensibility | BApp Store | Marketplace add-ons, scripting |

**Workflow used here:** ZAP for broad automated coverage and reporting, Burp Repeater for manual confirmation and proof-of-concept.

<sub>Module 02 — Codomax Digital Solutions Cybersecurity & Ethical Hacking Virtual Internship.</sub>
