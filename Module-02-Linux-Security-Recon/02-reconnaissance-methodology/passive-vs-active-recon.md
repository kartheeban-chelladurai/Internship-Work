# 🔍 Passive vs. Active Reconnaissance

> Reconnaissance is the first phase of any authorised assessment (PTES "Intelligence Gathering", MITRE ATT&CK **TA0043 – Reconnaissance**). Good recon shapes everything after it.
>
> **Scope used in this module:** passive examples use `example.com` (IANA-reserved, RFC 2606). Active examples target only the isolated lab network `192.168.56.0/24`.

---

## 1. Definitions

| | **Passive Reconnaissance** | **Active Reconnaissance** |
|---|---|---|
| **Definition** | Gathering information **without touching** the target's infrastructure. Data comes from third parties and public sources. | Gathering information by **sending traffic to** the target and observing its responses. |
| **Target awareness** | None. The target cannot see it. | Detectable. Shows up in firewall, IDS/IPS, WAF and application logs. |
| **Legal exposure** | Low. Public data. Still subject to privacy law and ToS. | **Requires explicit written authorisation** (scope + rules of engagement). |
| **Typical sources/tools** | WHOIS/RDAP, public DNS resolvers, crt.sh, Shodan/Censys, search engines (dorks), LinkedIn, GitHub, Wayback Machine, theHarvester (passive sources) | Nmap, masscan, ping sweeps, banner grabbing (`nc`), Nikto, Gobuster/ffuf, DNS zone transfer attempts, Burp/ZAP spidering |
| **Data quality** | May be stale or incomplete | Current, accurate state of the target |
| **Noise level** | Silent | Low (single TCP connect) to very loud (full port + vuln scan) |
| **Output** | Domains, subdomains, IP ranges, emails, employees, technologies, leaked creds | Live hosts, open ports, service versions, OS, web paths, vulnerabilities |
| **ATT&CK examples** | T1593 Search Open Websites/Domains, T1596 Search Open Technical Databases | T1595 Active Scanning (.001 IP blocks, .002 Vulnerability Scanning) |

> **Grey area — "semi-passive":** querying the target's *own* authoritative DNS servers or browsing its public website like a normal user. The traffic looks legitimate, but it still reaches infrastructure the target controls and may be logged.

---

## 2. OSINT Workflow (Passive)

```
 ┌───────────┐   ┌──────────────┐   ┌──────────────┐   ┌──────────────┐   ┌──────────────┐
 │ 1. Scope  │──▶│ 2. Registrar │──▶│ 3. DNS       │──▶│ 4. Cert      │──▶│ 5. Correlate │
 │ & RoE     │   │ WHOIS / RDAP │   │ dig/nslookup │   │ Transparency │   │ & Document   │
 └───────────┘   └──────────────┘   └──────────────┘   └──────────────┘   └──────────────┘
                                                                              │
                                                                              ▼
                                                                   Attack-surface map →
                                                                   input to ACTIVE phase
```

### Step 1 — Confirm scope & rules of engagement
- What domains, IP ranges and assets are in scope? What is explicitly **out**?
- Are third-party hosted assets (CDN, SaaS) included? They usually need separate permission.
- Testing windows, emergency contacts, data-handling rules.

### Step 2 — WHOIS / RDAP

```bash
whois example.com
# Modern, structured alternative (JSON):
curl -s https://rdap.org/domain/example.com | jq '.events, .nameservers[].ldhName'
```

```text
   Domain Name: EXAMPLE.COM
   Registry Domain ID: 2336799_DOMAIN_COM-VRSN
   Registrar WHOIS Server: whois.iana.org
   Updated Date: 2024-08-14T07:01:34Z
   Creation Date: 1995-08-14T04:00:00Z
   Registry Expiry Date: 2025-08-13T04:00:00Z
   Registrar: RESERVED-Internet Assigned Numbers Authority
   Name Server: A.IANA-SERVERS.NET
   Name Server: B.IANA-SERVERS.NET
   DNSSEC: signedDelegation
```

**What to extract:** registrar, creation/expiry dates (an expiring domain is a takeover risk), name servers (in-house vs. managed DNS), DNSSEC status, registrant org (often redacted under GDPR), and abuse contacts.

For IP ownership: `whois 93.184.215.14` returns the ASN and netblock owner. This tells you whether an asset is self-hosted or sits with a cloud/CDN provider.

### Step 3 — DNS (via public resolvers)

```bash
dig example.com ANY +noall +answer @1.1.1.1   # many resolvers now refuse ANY (RFC 8482)
dig example.com A +short
dig example.com MX +short
dig example.com TXT +short                     # SPF, DMARC, domain-verification tokens
dig _dmarc.example.com TXT +short
nslookup -type=NS example.com 8.8.8.8
```

TXT records often reveal the **SaaS stack** (e.g. `google-site-verification`, `MS=ms…`, `atlassian-domain-verification`). SPF `include:` statements reveal **mail providers**.
➡️ Full annotated examples: [`dns-enumeration-notes.md`](dns-enumeration-notes.md)

### Step 4 — Certificate Transparency (CT) logs

Every publicly trusted TLS certificate is logged in append-only CT logs (RFC 6962). Searching them reveals subdomains **without ever touching the target**.

```bash
# crt.sh JSON API — unique names on certificates for example.com
curl -s "https://crt.sh/?q=%25.example.com&output=json" \
  | jq -r '.[].name_value' | tr '[:upper:]' '[:lower:]' | sed 's/^\*\.//' | sort -u
```

```text
example.com
www.example.com
```

> In a real (authorised) engagement this often returns dozens of hosts like `vpn.`, `dev.`, `staging.`, `jira.`. Forgotten dev/staging systems are high-value findings. Other CT sources include Censys and Google's Transparency Report.

### Step 5 — Correlate & document

| Asset | Source | IP / Provider | Notes | Verify actively? |
|-------|--------|---------------|-------|------------------|
| example.com | WHOIS, DNS | 93.184.215.14 / Edgecast | DNSSEC signed | Out of scope (IANA) |
| www.example.com | CT logs | same | Same cert SANs | Out of scope |

**Other passive sources:** search-engine dorks (`site:example.com filetype:pdf`), Wayback Machine (`waybackurls`), GitHub code search for leaked keys, Shodan/Censys (historical banners), job postings (tech stack), LinkedIn (naming convention → email format).

---

## 3. Active Reconnaissance (Lab Only)

All active work was performed against `192.168.56.0/24` (VirtualBox host-only):

| Goal | Command | Noise |
|------|---------|-------|
| Host discovery | `nmap -sn 192.168.56.0/24` | Low |
| Top ports | `sudo nmap -sS --top-ports 1000 192.168.56.101` | Medium |
| Service versions | `sudo nmap -sV -sC -p- 192.168.56.101` | High |
| Banner grab | `nc -nv 192.168.56.101 21` | Low |
| Web content | `gobuster dir -u http://192.168.56.101/ -w /usr/share/wordlists/dirb/common.txt` | High |
| Zone transfer test | `dig AXFR lab.internal @192.168.56.101` | Low |

➡️ See [`../03-security-tools-lab/nmap-scanning-guide.md`](../03-security-tools-lab/nmap-scanning-guide.md).

---

## 4. OPSEC Considerations

OPSEC protects the **assessor**, the **client** and the **integrity of the engagement**.

| Area | Consideration | Practice |
|------|---------------|----------|
| **Authorisation** | Active recon without permission is a crime | Signed scope/RoE before *any* packet; keep a copy at hand |
| **Attribution** | Your source IP, User-Agent and DNS queries identify you | Use the agreed, documented testing IP. Tell the client SOC if required. Don't hide from the client unless it's a red-team engagement |
| **Third-party exposure** | Scanning cloud/CDN IPs can hit other tenants | Verify IP ownership (WHOIS/ASN) before active testing |
| **Rate & timing** | Aggressive scans can crash fragile services (legacy/OT/IoT) | `-T3` or lower, `--max-rate`, avoid `-T5` on production. Respect test windows |
| **Passive leakage** | Searching a target name on some OSINT services makes the query public or cached | Prefer offline/self-hosted tools for sensitive engagements. Avoid uploading client data to public sandboxes |
| **DNS leakage** | Resolving target names through your ISP leaks intent | Use an agreed resolver. Note that semi-passive queries reach the target's authoritative NS |
| **Data handling** | PCAPs, screenshots and scan output contain sensitive data | Encrypt at rest, never commit raw captures (see [`.gitignore`](../.gitignore)), purge per contract |
| **Logging yourself** | You need to prove what you did and when | Timestamped logs (`script`, `nmap -oA`, Burp project files) |
| **Isolation** | Vulnerable lab VMs must not leak to real networks | Host-only adapters, snapshots, no bridged mode |

---

## 5. Key Takeaways

- **Passive first, active second.** Passive recon is free, silent and narrows the active phase.
- **Certificate Transparency** is one of the richest passive sources for subdomains.
- **Every active packet needs authorisation.** "It's just a ping scan" is not a legal defence.
- **Document as you go.** Recon output is evidence and goes straight into the report.

<sub>Module 02 — Codomax Digital Solutions Cybersecurity & Ethical Hacking Virtual Internship.</sub>
