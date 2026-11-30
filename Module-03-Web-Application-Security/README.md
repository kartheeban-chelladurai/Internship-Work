# Module 03: Web Application Security

![Internship](https://img.shields.io/badge/Internship-Codomax%20Digital%20Solutions-0a66c2)
![Track](https://img.shields.io/badge/Track-Cybersecurity%20%26%20Ethical%20Hacking-critical)
![Module](https://img.shields.io/badge/Module-03-informational)
![OWASP](https://img.shields.io/badge/OWASP-Top%2010%202021-000000)
![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB)
![Flask](https://img.shields.io/badge/Flask-3.x-000000)
![Scope](https://img.shields.io/badge/Lab-localhost%20only-success)

> **Cybersecurity & Ethical Hacking Virtual Internship at Codomax Digital Solutions**
> Module 03 portfolio: HTTP and session security, OWASP Top 10 analysis, and a runnable **Identify → Test → Fix → Document** lab built on a local Flask sandbox.

---

## ⚠️ Ethical & Legal Disclaimer

**This repository is for education and authorised testing only.**

- `vulnerable_app.py` is **insecure on purpose**. It binds only to **`127.0.0.1`**, uses an **in-memory** database with **fictitious** accounts, and must never be deployed, port-forwarded or exposed to any network.
- Every payload in this repo (SQL injection, XSS, IDOR) is aimed **only** at:
  - this module's local Flask sandbox (`127.0.0.1:5000` / `:5001`), or
  - a local **DVWA** instance you run yourself.
- Using these techniques against systems without the owner's **explicit written permission** is illegal in most jurisdictions (e.g. the US CFAA, UK Computer Misuse Act 1990, India IT Act 2000 §43/§66) and may breach contracts and terms of service.
- The author and Codomax Digital Solutions accept no liability for misuse. **No permission means no testing.**

---

## 🎯 Module 03 Objectives

| # | Objective | Evidence in this repo |
|---|-----------|-----------------------|
| 1 | **HTTP lifecycle & session security**: request/response anatomy, status codes, security headers, cookie flags, session IDs vs. JWTs, AuthN vs. AuthZ | [Learning Notes §1–5](01-learning-notes/WEB_SECURITY_LEARNING_NOTES.md) |
| 2 | **OWASP Top 10 (2021) analysis**: A01, A02, A03, A04, A05, A07 in depth, plus Reflected/Stored/DOM XSS and CSRF | [Learning Notes §6–8](01-learning-notes/WEB_SECURITY_LEARNING_NOTES.md) |
| 3 | **Secure Web Application Lab: Identify → Test → Fix → Document**: a runnable vulnerable app, a hardened twin, and a reproducible walkthrough | [`02-secure-web-app-lab/`](02-secure-web-app-lab/) |
| 4 | **Remediation practices**: parameterised SQL, auto-escaping, CSP, secure cookies, server-side authorisation, password hashing, CSRF tokens, throttling | [`patched_app.py`](02-secure-web-app-lab/patched_app.py) · [Report §4–6](03-owasp-vulnerability-report/VULNERABILITY_ASSESSMENT_REPORT.md) |

---

## 🗂️ Repository Navigation

| Path | Type | Description |
|------|------|-------------|
| [`01-learning-notes/`](01-learning-notes/) | 📘 Deliverable | Study notes |
| └─ [`WEB_SECURITY_LEARNING_NOTES.md`](01-learning-notes/WEB_SECURITY_LEARNING_NOTES.md) | Notes | HTTP/HTTPS, status codes, headers, cookies, sessions/JWT, AuthN vs AuthZ, OWASP Top 10, XSS, CSRF |
| [`02-secure-web-app-lab/`](02-secure-web-app-lab/) | 🧪 Lab | Local Flask sandbox |
| ├─ [`vulnerable_app.py`](02-secure-web-app-lab/vulnerable_app.py) | Script | Intentionally vulnerable app (`127.0.0.1:5000`): SQLi ×2, reflected XSS, IDOR, plaintext passwords, misconfig |
| ├─ [`patched_app.py`](02-secure-web-app-lab/patched_app.py) | Script | Hardened app (`127.0.0.1:5001`): every flaw fixed, plus CSRF tokens, throttling and security headers |
| ├─ [`requirements.txt`](02-secure-web-app-lab/requirements.txt) | Config | `flask>=3.0,<4.0` |
| └─ [`LAB_WALKTHROUGH.md`](02-secure-web-app-lab/LAB_WALKTHROUGH.md) | Guide | Exact curl/browser inputs, vulnerable responses, code diffs, verified patched behaviour |
| [`03-owasp-vulnerability-report/`](03-owasp-vulnerability-report/) | 📄 Deliverable | Formal report |
| └─ [`VULNERABILITY_ASSESSMENT_REPORT.md`](03-owasp-vulnerability-report/VULNERABILITY_ASSESSMENT_REPORT.md) | Report | Executive summary, methodology, 9 findings with CVSS v3.1, PoCs, code-level fixes, secure coding checklist |
| [`.gitignore`](.gitignore) | Config | Python caches, venvs, `.env`, cookie jars, scanner output, OS files |

---

## 🚀 Quick Start

```bash
git clone https://github.com/kartheeban-chelladurai/Internship-Work.git
cd Internship-Work/Module-03-Web-Application-Security/02-secure-web-app-lab

python3 -m venv venv && source venv/bin/activate      # Windows: venv\Scripts\activate
pip install -r requirements.txt

python vulnerable_app.py     # http://127.0.0.1:5000  (terminal 1)
python patched_app.py        # http://127.0.0.1:5001  (terminal 2)
```

Test accounts (fake): `alice / alice123` · `bob / bob123` · `admin / Adm1n!LabOnly`

### 60-second demo

```bash
# SQL injection login bypass: vulnerable → 302 (logged in as admin)
curl -s -o /dev/null -w "%{http_code}\n" -X POST http://127.0.0.1:5000/login \
     --data-urlencode "username=admin' -- " -d password=x

# Reflected XSS: vulnerable reflects raw <script>, patched encodes it
curl -s -G http://127.0.0.1:5000/search --data-urlencode "q=<script>alert(1)</script>" | grep searched
curl -s -G http://127.0.0.1:5001/search --data-urlencode "q=<script>alert(1)</script>" | grep searched
```

➡️ The full step-by-step is in [`LAB_WALKTHROUGH.md`](02-secure-web-app-lab/LAB_WALKTHROUGH.md).

---

## 🔁 Lab Lifecycle: Identify → Test → Fix → Document

```
┌────────────┐     ┌────────────┐     ┌────────────┐     ┌──────────────┐
│  IDENTIFY  │ ──▶ │    TEST    │ ──▶ │    FIX     │ ──▶ │   DOCUMENT   │
│ code review│     │ curl/Burp  │     │ patched_   │     │ walkthrough +│
│ VULN-xx    │     │ PoC payload│     │ app.py     │     │ OWASP report │
│ tags       │     │            │     │ FIX-xx tags│     │ re-test proof│
└────────────┘     └────────────┘     └────────────┘     └──────────────┘
```

| Flaw | OWASP 2021 | Vulnerable (:5000) | Patched (:5001) | Fix |
|------|------------|--------------------|-----------------|-----|
| SQLi: login | A03 | `admin' -- ` → admin session | 401 | Parameterised query + hash check |
| SQLi: search | A03 | `UNION SELECT` dumps passwords | 0 results | Bound `LIKE ?` value |
| Reflected XSS | A03 | `<script>` executes | `&lt;script&gt;` | Jinja2 auto-escape + CSP |
| IDOR `/api/profile/<id>` | A01 | Reads any user | 403 | Owner/admin check server-side |
| Plaintext passwords | A02 | Stored & returned in API | scrypt hashes, never returned | `werkzeug.security` + explicit columns |
| Misconfiguration | A05 | Hard-coded key, no cookie flags, SQL errors | Random key, `HttpOnly`+`SameSite=Lax`, generic errors, headers | Config + handlers |
| Auth/CSRF | A07 | Unlimited guesses, GET logout, no tokens | 429 throttle, POST logout, CSRF tokens | Session regeneration + tokens |

---

## 🧰 Tech & Tools

| Tool | Use |
|------|-----|
| Python 3.10+ / Flask 3.x / SQLite (in-memory) | Sandbox apps |
| Jinja2 · Werkzeug | Auto-escaping templates · password hashing |
| curl | Reproducible PoCs |
| Burp Suite Community | Proxy, Repeater, Intruder (IDOR enumeration) |
| OWASP ZAP | Baseline scan of the patched app (optional) |
| DVWA (local) | Extra practice for the XSS/CSRF/SQLi notes |

---

## 📚 Key Takeaways

1. **Data must never become code.** Parameterised queries and contextual output encoding remove whole classes of injection.
2. **Authentication isn't authorisation.** Check every object, on every request, on the server.
3. **Defaults are attack surface.** Secrets, cookie flags, headers and error pages are security controls.
4. **Defence in depth works.** CSP + HttpOnly limit XSS damage, and SameSite + CSRF tokens back each other up.
5. **A fix only counts once it's re-tested.** Every patch in this lab is verified with the same PoC that proved the flaw.

---

## 👤 Author

**Intern:** _Your Name_, Cybersecurity & Ethical Hacking Virtual Intern, **Codomax Digital Solutions**
**Module:** 03: Web Application Security
**Connect:** [LinkedIn](https://www.linkedin.com/in/your-profile) · [GitHub](https://github.com/kartheeban-chelladurai)

---

<sub>All testing in this module was performed against applications running on 127.0.0.1 with fictitious data. Educational use only.</sub>
