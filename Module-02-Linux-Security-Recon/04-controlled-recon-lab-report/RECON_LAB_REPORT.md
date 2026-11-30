# Controlled Reconnaissance Lab Report

| | |
|---|---|
| **Engagement** | Module 02: Controlled Recon Lab |
| **Programme** | Cybersecurity & Ethical Hacking Virtual Internship, **Codomax Digital Solutions** |
| **Target** | Metasploitable2 VM (`192.168.56.101`), incl. DVWA at `/dvwa/` |
| **Assessor** | _Intern Name_ (Kali Linux, `192.168.56.10`) |
| **Assessment window** | 15 Nov 2025, 10:00–16:30 IST |
| **Report version** | 1.0 (Final) |
| **Classification** | Training / Lab — **Confidential if adapted for a real client** |

> ⚖️ **Authorisation & scope statement.** This assessment was performed **only** against an intentionally vulnerable virtual machine owned by the assessor, on an isolated VirtualBox host-only network (`192.168.56.0/24`) with no route to the internet or any production system. No third-party systems were scanned. Passive OSINT examples used the IANA-reserved `example.com` domain. The report is for educational purposes only.

---

## Table of Contents

1. [Executive Summary](#1-executive-summary)
2. [Scope, Rules of Engagement & Limitations](#2-scope-rules-of-engagement--limitations)
3. [Lab Topology](#3-lab-topology)
4. [Methodology](#4-methodology)
5. [Discovered Open Ports & Services](#5-discovered-open-ports--services)
6. [Risk Observations](#6-risk-observations)
7. [Remediation Recommendations](#7-remediation-recommendations)
8. [Conclusion](#8-conclusion)
9. [Appendices](#9-appendices)

---

## 1. Executive Summary

A controlled reconnaissance assessment of the lab host **192.168.56.101** (Metasploitable2) found an **extremely large and outdated attack surface**. The host exposes **23 TCP services in the default top-1,000 port range (30 across all 65,535 ports)**. Several of them are unauthenticated, use cleartext protocols, or run software versions with publicly known backdoors and remote-code-execution flaws.

The assessment was **reconnaissance and validation only**. Vulnerabilities were confirmed with non-destructive checks (version fingerprinting, NSE safe/vuln scripts, single proof-of-concept requests). No persistence was established and no data was exfiltrated.

### Risk overview

| Severity | Count | Examples |
|----------|:----:|----------|
| 🔴 **Critical** | 4 | vsftpd 2.3.4 backdoor, UnrealIRCd backdoor, unauthenticated root shell on 1524/tcp, Samba `usermap_script` RCE |
| 🟠 **High** | 5 | Cleartext auth (FTP/Telnet/HTTP), default credentials (Tomcat, MySQL root, PostgreSQL), r-services, DVWA SQL injection |
| 🟡 **Medium** | 4 | DNS zone transfer, NFS export of `/`, SMB signing disabled, outdated/EOL OS & services |
| 🔵 **Low** | 3 | Version disclosure in banners/headers, missing security headers, directory listing |

### Key business-level messages

1. **Immediate compromise is trivial.** At least four independent paths give an unauthenticated attacker **root-level access** in minutes.
2. **Credentials are exposed on the wire.** FTP, Telnet and the web login send passwords in plaintext (confirmed in Wireshark).
3. **The platform is end-of-life.** Ubuntu 8.04 and its bundled services haven't had security updates since 2013. Patching alone isn't enough; the host should be **rebuilt**.

> **Overall risk rating: 🔴 CRITICAL.** In a real environment the system should be isolated immediately and rebuilt on a supported OS with only required services.

---

## 2. Scope, Rules of Engagement & Limitations

| Item | Detail |
|------|--------|
| **In scope** | `192.168.56.101` (all TCP/UDP ports), `http://192.168.56.101/dvwa/`, lab DNS zone `lab.internal` |
| **Out of scope** | Any address outside `192.168.56.0/24`, VirtualBox host, internet resources (except passive DNS/CT lookups on `example.com`) |
| **Permitted** | Host discovery, port/service scanning, NSE `default`/`safe`/`vuln`, traffic capture on the lab segment, proxy interception, single PoC requests |
| **Not permitted** | Denial-of-service, destructive payloads, password spraying beyond 10 attempts/account, pivoting outside the subnet |
| **Snapshots** | Clean VM snapshot taken before testing and restored afterwards |
| **Limitations** | Point-in-time lab test. A single tester. Automated tools may have missed issues. Exploitation was limited to validation |

---

## 3. Lab Topology

```
                    ┌────────────────────────────────────────────┐
                    │   Physical host (VirtualBox 7.x)           │
                    │   vboxnet0  192.168.56.1/24 (host-only)    │
                    │   DHCP      192.168.56.100                 │
                    └───────────────────┬────────────────────────┘
                                        │  isolated L2 segment
                                        │  (NO NAT / NO bridge)
          ┌─────────────────────────────┼──────────────────────────────┐
          │                             │                              │
┌─────────▼──────────┐       ┌──────────▼───────────────┐   ┌──────────▼──────────┐
│ Kali Linux         │       │ Metasploitable2 (TARGET) │   │ dev-db (discovered) │
│ 192.168.56.10      │──────▶│ 192.168.56.101           │   │ 192.168.56.102      │
│ Nmap 7.95          │       │ Ubuntu 8.04 / kernel 2.6 │   │ powered off; noted, │
│ Wireshark 4.x      │       │ Apache 2.2.8 + DVWA      │   │ not tested          │
│ Burp Suite CE      │       │ BIND 9.4.2 (lab.internal)│   └─────────────────────┘
│ OWASP ZAP 2.15     │       └──────────────────────────┘
└────────────────────┘
```

| Host | IP | MAC | Role |
|------|----|-----|------|
| kali | 192.168.56.10 | 08:00:27:3D:4E:5F | Assessor workstation |
| metasploitable | 192.168.56.101 | 08:00:27:A1:B2:C3 | Target |
| dev-db | 192.168.56.102 | n/a | Learned from DNS zone transfer. Offline during test |

---

## 4. Methodology

Based on **PTES** (Intelligence Gathering → Threat Modelling → Vulnerability Analysis) and the **OWASP Web Security Testing Guide** for the web component. Each phase links to the supporting notes in this repository.

```
 Phase 1          Phase 2          Phase 3            Phase 4            Phase 5           Phase 6
 Linux setup ──▶  Passive recon ─▶ Active recon ───▶  Nmap deep-dive ─▶  Wireshark ──────▶ Burp / ZAP
 & hardening      (OSINT/DNS)      (discovery, DNS)   (-sV -O -sC vuln)  (traffic review)  (web app)
```

### Phase 1 — Assessor Linux setup & baseline
*Ref: [`linux-cheatsheet.md`](../01-linux-security-fundamentals/linux-cheatsheet.md), [`audit-script.sh`](../01-linux-security-fundamentals/audit-script.sh)*

1. Updated Kali and tools: `sudo apt update && sudo apt full-upgrade -y`.
2. Confirmed isolation: `ip -br addr` → `eth1 UP 192.168.56.10/24`. `ip route` shows **no default route via eth1**, and `ping -c1 1.1.1.1 -I eth1` fails as expected.
3. Created a working directory and session log for evidence:
   ```bash
   mkdir -p ~/engagements/m02/{scans,captures,screens} && cd ~/engagements/m02
   script -a -t 2>timing.log session.log   # full terminal transcript with timing
   ```
4. Ran `audit-script.sh` on the Kali VM to make sure the **assessor machine** itself isn't a weak point (no unexpected listeners, no world-writable PATH entries).

### Phase 2 — Passive reconnaissance
*Ref: [`passive-vs-active-recon.md`](../02-reconnaissance-methodology/passive-vs-active-recon.md), [`dns-enumeration-notes.md`](../02-reconnaissance-methodology/dns-enumeration-notes.md)*

Passive OSINT can't be done against a private lab VM, so the workflow was practised on `example.com`:

| Technique | Command | Result |
|-----------|---------|--------|
| WHOIS | `whois example.com` | Registrar IANA, created 1995, DNSSEC signed |
| DNS (public resolver) | `dig example.com A/AAAA/MX/TXT +short @1.1.1.1` | IPv4 + IPv6. Null MX. SPF `-all`. DMARC `p=reject` |
| Certificate Transparency | `curl -s "https://crt.sh/?q=%25.example.com&output=json"` | `example.com`, `www.example.com` |

**Outcome:** the full OSINT pipeline was validated. For the lab target, the "passive" equivalent was reviewing VirtualBox's DHCP lease table on the host to confirm the target IP without sending packets.

### Phase 3 — Active reconnaissance (discovery & DNS)

```bash
sudo nmap -sn 192.168.56.0/24 -oA scans/01-discovery
```
4 live hosts, target confirmed at `192.168.56.101` (VirtualBox OUI `08:00:27`).

```bash
dig @192.168.56.101 version.bind CHAOS TXT +short     # "9.4.2"
dig AXFR lab.internal @192.168.56.101                 # zone transfer SUCCEEDED
```
The zone transfer revealed 7 hostnames, including the previously unknown **`dev-db.lab.internal → 192.168.56.102`**. It was recorded and confirmed offline. Testing it would need a scope extension.

### Phase 4 — Nmap port & service enumeration
*Ref: [`nmap-scanning-guide.md`](../03-security-tools-lab/nmap-scanning-guide.md)*

| Step | Command | Purpose |
|------|---------|---------|
| 4.1 | `sudo nmap -sS -p- --min-rate 1000 192.168.56.101 -oA scans/02-allports` | All 65,535 TCP ports. **30 open** |
| 4.2 | `sudo nmap -sV -sC -O -p <open-ports> 192.168.56.101 -oA scans/03-services` | Versions, default scripts, OS |
| 4.3 | `sudo nmap -sU --top-ports 50 192.168.56.101 -oA scans/04-udp` | UDP 53, 69, 111, 137, 2049 open |
| 4.4 | `sudo nmap --script vuln -p 21,80,139,445,6667 192.168.56.101 -oA scans/05-vuln` | Vulnerability confirmation |
| 4.5 | `showmount -e 192.168.56.101` | NFS exports: `/ *` |

OS fingerprint: **Linux 2.6.9 – 2.6.33**. Service banners identify **Ubuntu 8.04 LTS (Hardy)**.

### Phase 5 — Traffic analysis with Wireshark
*Ref: [`wireshark-packet-analysis.md`](../03-security-tools-lab/wireshark-packet-analysis.md)*

1. Capture on `eth1` with capture filter `host 192.168.56.101`, saved to `captures/m02.pcapng` (git-ignored).
2. Generated legitimate logins with the default lab credentials: FTP (`ftp 192.168.56.101`), Telnet, DVWA web login, and Tomcat Manager on 8180.
3. Analysis:

| Filter | Finding |
|--------|---------|
| `ftp.request.command == "PASS"` | `msfadmin` password in cleartext |
| `telnet` → Follow TCP Stream | Full interactive session readable, incl. password |
| `http.request.method == "POST"` | DVWA `username=admin&password=password` |
| `http.authorization` | Tomcat Basic auth `tomcat:tomcat` (Base64 only) |
| `tcp.flags.syn==1 && tcp.flags.ack==0` | Phase 4 SYN scan clearly visible: ~65k SYNs from one source in ~70 s |

### Phase 6 — Web application testing with Burp Suite & OWASP ZAP
*Ref: [`web-proxies-burp-zap.md`](../03-security-tools-lab/web-proxies-burp-zap.md)*

1. Firefox testing profile → FoxyProxy → Burp `127.0.0.1:8080`. Scope set to `^192\.168\.56\.101$` `/dvwa/.*`.
2. **Burp Proxy:** captured the DVWA login. Changed the `security=high` cookie to `low`, and the app accepted the client-side downgrade.
3. **Burp Repeater:** `id=1'` → MySQL syntax error. `id=1' OR '1'='1` → all 5 user rows returned. **SQLi confirmed.**
4. **ZAP baseline** (`zap-baseline.py`, passive): 9 WARN categories, including missing CSP / X-Frame-Options / X-Content-Type-Options, cookies without HttpOnly/SameSite, `X-Powered-By: PHP/5.2.4`, directory browsing on `/dvwa/docs/`.
5. **ZAP active scan** (authenticated context, `logout.php` and `setup.php` excluded): SQLi, OS command injection, reflected XSS and path traversal flagged. All were manually re-validated in Repeater.

---

## 5. Discovered Open Ports & Services

Results of `sudo nmap -sS -sV -p- 192.168.56.101`, plus a UDP top-50 scan.

| Port | Proto | Service | Version | Notes | Risk |
|-----:|:-----:|---------|---------|-------|:----:|
| 21 | TCP | FTP | vsftpd 2.3.4 | **Backdoored release** (CVE-2011-2523). Anonymous login allowed | 🔴 |
| 22 | TCP | SSH | OpenSSH 4.7p1 Debian 8ubuntu1 | EOL. Password auth enabled. Weak DSA/RSA-1024 host keys | 🟠 |
| 23 | TCP | Telnet | Linux telnetd | Cleartext remote shell | 🟠 |
| 25 | TCP | SMTP | Postfix smtpd | `VRFY` enabled (user enumeration). STARTTLS with SSLv2 | 🟡 |
| 53 | TCP/UDP | DNS | ISC BIND 9.4.2 | EOL. Version disclosed. **AXFR allowed** | 🟡 |
| 69 | UDP | TFTP | — | Unauthenticated file transfer | 🟡 |
| 80 | TCP | HTTP | Apache 2.2.8 (Ubuntu) DAV/2, PHP 5.2.4 | DVWA, phpMyAdmin, TikiWiki, `phpinfo.php`, WebDAV | 🟠 |
| 111 | TCP/UDP | rpcbind | 2 (RPC #100000) | Exposes RPC service map | 🟡 |
| 139 | TCP | NetBIOS-SSN | Samba smbd 3.X | SMB signing disabled | 🟡 |
| 445 | TCP | SMB | Samba 3.0.20-Debian | **`usermap_script` RCE** (CVE-2007-2447) | 🔴 |
| 512 | TCP | rexec | netkit-rsh rexecd | Legacy r-service, cleartext | 🟠 |
| 513 | TCP | rlogin | OpenBSD/Solaris rlogind | Trust-based auth (`.rhosts`) | 🟠 |
| 514 | TCP | rsh | Netkit rshd | Trust-based auth (`.rhosts`) | 🟠 |
| 1099 | TCP | Java RMI | GNU Classpath grmiregistry | Insecure RMI registry, remote class loading | 🟠 |
| 1524 | TCP | ingreslock | Metasploitable root shell | **Unauthenticated root shell** (bind shell) | 🔴 |
| 2049 | TCP/UDP | NFS | 2–4 (RPC #100003) | Exports `/` to `*` (world) | 🟡 |
| 2121 | TCP | FTP | ProFTPD 1.3.1 | EOL | 🟡 |
| 3306 | TCP | MySQL | 5.0.51a-3ubuntu5 | Remote `root` with **empty password** | 🟠 |
| 3632 | TCP | distccd | distccd v1 (GNU 4.2.4) | Unauthenticated command execution (CVE-2004-2687) | 🟠 |
| 5432 | TCP | PostgreSQL | 8.3.0 – 8.3.7 | Default `postgres:postgres` | 🟠 |
| 5900 | TCP | VNC | protocol 3.3 | Weak password (`password`) | 🟠 |
| 6000 | TCP | X11 | access denied | Exposed X server | 🔵 |
| 6667 | TCP | IRC | UnrealIRCd 3.2.8.1 | **Backdoored source** (CVE-2010-2075) | 🔴 |
| 6697 | TCP | IRC (TLS) | UnrealIRCd | Same as above | 🔴 |
| 8009 | TCP | AJP13 | Apache Jserv 1.3 | Ghostcat-class exposure (AJP reachable externally) | 🟠 |
| 8180 | TCP | HTTP | Apache Tomcat/Coyote 1.1 (5.5) | Manager app with `tomcat:tomcat` (WAR deploy → RCE) | 🟠 |
| 8787 | TCP | DRb | Ruby DRb RMI (1.8) | Remote code execution via DRb | 🟠 |
| 3xxxx–5xxxx | TCP | RPC | mountd / nlockmgr / status | Dynamic RPC ports for NFS | 🔵 |

<sub>Totals: 23 open TCP ports in the top 1,000; 30 TCP ports across the full range. distccd is grouped with the other exposed management/RPC services under R-09.</sub>

---

## 6. Risk Observations

Risk rating = **Likelihood × Impact** (qualitative, aligned with CVSS v3.1 base scores where a CVE exists).

### 🔴 R-01 — vsftpd 2.3.4 backdoor (CVE-2011-2523, CVSS 9.8)
- **Evidence:** `nmap --script ftp-vsftpd-backdoor -p21` → `State: VULNERABLE (Exploitable)`, `uid=0(root)`.
- **Impact:** a username ending in `:)` opens a root bind shell on 6200/tcp. Full system compromise.
- **Likelihood:** very high. Public, automated exploit.

### 🔴 R-02 — Unauthenticated root shell on 1524/tcp
- **Evidence:** `nc 192.168.56.101 1524` → `root@metasploitable:/#`, and `id` returned `uid=0(root)`. Session closed immediately.
- **Impact:** instant root with no authentication.

### 🔴 R-03 — Samba 3.0.20 `usermap_script` (CVE-2007-2447, CVSS 10.0 v2)
- **Evidence:** version fingerprint `Samba 3.0.20-Debian`, matched against the vendor advisory.
- **Impact:** shell metacharacters in the SMB username give remote command execution as root.

### 🔴 R-04 — UnrealIRCd 3.2.8.1 backdoor (CVE-2010-2075)
- **Evidence:** `nmap --script irc-unrealircd-backdoor -p6667` → *Looks like trojaned version of unrealircd*.
- **Impact:** remote command execution.

### 🟠 R-05 — Cleartext authentication protocols (FTP, Telnet, HTTP, r-services, VNC)
- **Evidence:** Wireshark captures (Phase 5) show plaintext credentials for FTP, Telnet, the DVWA login and Tomcat Basic Auth.
- **Impact:** anyone with network position (ARP spoofing, compromised switch, shared Wi-Fi) can harvest credentials. **CWE-319.**

### 🟠 R-06 — Default / blank credentials
- **Evidence:** MySQL `root` with empty password, PostgreSQL `postgres:postgres`, Tomcat `tomcat:tomcat`, DVWA `admin:password`, VNC `password`, OS account `msfadmin:msfadmin`.
- **Impact:** direct authenticated access to databases and admin consoles. Tomcat Manager allows WAR upload, which means code execution. **CWE-1392 / CWE-521.**

### 🟠 R-07 — SQL injection in DVWA (`/dvwa/vulnerabilities/sqli/?id=`)
- **Evidence:** Burp Repeater. `id=1'` returns a MySQL error. `id=1' OR '1'='1` returns all user rows. ZAP active scan agrees.
- **Impact:** database read/write and possibly OS access via `INTO OUTFILE`. **OWASP A03:2021 Injection.**

### 🟠 R-08 — Trust-based r-services (rexec/rlogin/rsh)
- **Impact:** host-based trust (`.rhosts`/`hosts.equiv`) can be spoofed. All traffic is cleartext.

### 🟠 R-09 — Insecure management interfaces (Java RMI 1099, DRb 8787, AJP 8009, distccd 3632)
- **Impact:** multiple remote-code-execution paths. None of these services should be reachable from the network.

### 🟡 R-10 — DNS zone transfer permitted (AXFR) and BIND version disclosure
- **Evidence:** `dig AXFR lab.internal @192.168.56.101` returned the full zone (7 hosts, incl. `dev-db`).
- **Impact:** internal network map handed to an attacker. Speeds up targeting.

### 🟡 R-11 — NFS exports root filesystem to everyone
- **Evidence:** `showmount -e` → `/ *`.
- **Impact:** a remote client can mount `/`, read sensitive files, or write `~/.ssh/authorized_keys`.

### 🟡 R-12 — SMB message signing disabled
- **Evidence:** `smb-security-mode` → `message_signing: disabled`.
- **Impact:** NTLM relay and man-in-the-middle of SMB sessions.

### 🟡 R-13 — End-of-life operating system and services
- **Evidence:** Ubuntu 8.04 (EOL 2013), kernel 2.6.24, Apache 2.2.8, PHP 5.2.4, MySQL 5.0, OpenSSH 4.7.
- **Impact:** no vendor patches. Hundreds of public CVEs. Local privilege escalation (e.g. udev CVE-2009-1185) is also possible.

### 🔵 R-14 — Information disclosure (banners, headers, `phpinfo.php`)
- **Evidence:** `Server: Apache/2.2.8 (Ubuntu) DAV/2`, `X-Powered-By: PHP/5.2.4-2ubuntu5.10`, `/phpinfo.php` publicly reachable.

### 🔵 R-15 — Missing HTTP security headers & weak cookies
- **Evidence:** ZAP baseline. No CSP, X-Frame-Options or X-Content-Type-Options. `PHPSESSID` without HttpOnly/SameSite. Client-controlled `security` cookie.

### 🔵 R-16 — Directory listing enabled
- **Evidence:** `/dvwa/docs/`, `/doc/`, `/icons/`.

### Risk heat map

| Likelihood ↓ / Impact → | Low | Medium | High | Critical |
|---|---|---|---|---|
| **Very high** | R-14, R-16 | R-10 | R-05, R-06 | R-01, R-02, R-04 |
| **High** | R-15 | R-12 | R-07, R-08 | R-03 |
| **Medium** | | R-13 | R-09, R-11 | |

---

## 7. Remediation Recommendations

### 7.1 Prioritised action plan

| Priority | Timeline | Action | Addresses |
|:--------:|----------|--------|-----------|
| **P0** | Immediately (0–24 h) | **Isolate the host** from all networks. Treat it as compromised | All |
| **P0** | 0–24 h | Disable/remove backdoored & unnecessary services: vsftpd 2.3.4, UnrealIRCd, ingreslock (1524), distccd, r-services, Telnet, TFTP, RMI, DRb, VNC, X11 | R-01, R-02, R-04, R-05, R-08, R-09 |
| **P1** | ≤ 7 days | **Rebuild** on a supported LTS OS (e.g. Ubuntu 24.04 LTS) with a minimal package set. In-place upgrade isn't viable | R-03, R-13 |
| **P1** | ≤ 7 days | Change **all** default credentials. Enforce a strong password policy. Disable remote DB root login | R-06 |
| **P1** | ≤ 7 days | Replace cleartext protocols: FTP → SFTP, Telnet/r-services → SSH (key-only), HTTP → HTTPS with HSTS | R-05, R-08 |
| **P2** | ≤ 30 days | Fix the web app: parameterised queries, input validation, server-side security state, CSRF tokens | R-07, R-15 |
| **P2** | ≤ 30 days | DNS: `allow-transfer { <secondary>; };` + TSIG. `version "not disclosed";` | R-10 |
| **P2** | ≤ 30 days | NFS: export only the needed paths to specific hosts with `root_squash`, or disable NFS | R-11 |
| **P2** | ≤ 30 days | Samba: upgrade, `server signing = mandatory`, disable SMBv1 | R-03, R-12 |
| **P3** | ≤ 90 days | Harden headers and banners, remove `phpinfo.php`, disable directory listing | R-14, R-15, R-16 |
| **P3** | Ongoing | Host firewall (default-deny), centralised logging, IDS rule for port scans, quarterly authenticated vuln scans | Defence-in-depth |

### 7.2 Hardening snippets (for the rebuilt host)

**Host firewall: default deny, allow only SSH from the admin subnet and HTTPS**

```bash
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow from 192.168.56.0/24 to any port 22 proto tcp
sudo ufw allow 443/tcp
sudo ufw enable
```

**SSH (`/etc/ssh/sshd_config`)**

```text
PermitRootLogin no
PasswordAuthentication no
PubkeyAuthentication yes
MaxAuthTries 3
AllowGroups ssh-users
```

**BIND (`named.conf.options`)**

```text
options {
    version "not disclosed";
    allow-transfer { 192.168.56.53; };   // secondary only
    allow-recursion { 127.0.0.1; 192.168.56.0/24; };
};
```

**Apache**

```apache
ServerTokens Prod
ServerSignature Off
Options -Indexes
Header always set X-Frame-Options "DENY"
Header always set X-Content-Type-Options "nosniff"
Header always set Content-Security-Policy "default-src 'self'"
Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"
Header edit Set-Cookie ^(.*)$ "$1; HttpOnly; Secure; SameSite=Strict"
```

**PHP: parameterised query (fix for R-07)**

```php
$stmt = $pdo->prepare('SELECT first_name, last_name FROM users WHERE user_id = :id LIMIT 1');
$stmt->bindValue(':id', (int) $_GET['id'], PDO::PARAM_INT);
$stmt->execute();
```

**NFS (`/etc/exports`)**

```text
/srv/share  192.168.56.10(ro,root_squash,no_subtree_check)
```

### 7.3 Verification (re-test plan)

| Check | Expected result after remediation |
|-------|-----------------------------------|
| `sudo nmap -sS -p- 192.168.56.101` | Only `22/tcp` and `443/tcp` open |
| `dig AXFR lab.internal @192.168.56.101` | `; Transfer failed.` |
| `showmount -e 192.168.56.101` | No exports, or a restricted list |
| Wireshark during login | Only TLS / SSH encrypted payloads |
| Burp `id=1' OR '1'='1` | Single row or validation error, no SQL error |
| `zap-baseline.py` | No WARN for headers/cookies |
| `audit-script.sh` on host | No `[x]` high-risk items |

---

## 8. Conclusion

The target shows what an unmanaged, end-of-life server looks like: **dozens of exposed services, cleartext protocols, default credentials and known backdoors**. Using only reconnaissance and light validation, the assessment found several independent paths to full root compromise.

The exercise also showed the value of a layered methodology:
- **Linux fundamentals** to secure the assessor's own platform and to understand findings such as SUID files, world-writable NFS exports and listening sockets.
- **Passive → active recon** to build an accurate inventory. The DNS zone transfer alone revealed an unknown host.
- **Nmap** for *what* is exposed, **Wireshark** for *what crosses the wire*, and **Burp/ZAP** for *how the application behaves*. Each tool confirmed the others' results.

**Recommendation:** decommission and rebuild using the P0–P3 plan above, then re-test against the verification table.

---

## 9. Appendices

### Appendix A — Tools & versions

| Tool | Version | Purpose |
|------|---------|---------|
| Kali Linux | 2025.3 | Assessor OS |
| Nmap | 7.95 | Discovery, port/service/OS scanning, NSE |
| Wireshark / tshark | 4.4.x | Packet capture & analysis |
| Burp Suite Community | 2025.x | Proxy, Repeater, Decoder |
| OWASP ZAP | 2.16.x | Baseline & active scans |
| dig / nslookup / whois | BIND 9.19 utils | DNS & registration data |
| netcat, showmount, smbclient | distro | Manual validation |

### Appendix B — Evidence index (stored locally, git-ignored)

| ID | File | Description |
|----|------|-------------|
| E-01 | `scans/01-discovery.*` | Host discovery |
| E-02 | `scans/02-allports.*` | Full TCP port scan |
| E-03 | `scans/03-services.*` | `-sV -sC -O` results |
| E-04 | `scans/04-udp.*` | UDP top-50 |
| E-05 | `scans/05-vuln.*` | NSE vuln results |
| E-06 | `captures/m02.pcapng` | Lab traffic capture (contains credentials, **never commit**) |
| E-07 | `zap-reports/dvwa-baseline.html` | ZAP baseline report |
| E-08 | `screens/*.png` | Burp Repeater SQLi PoC, Wireshark Follow-Stream screenshots |
| E-09 | `session.log`, `timing.log` | Full terminal transcript |

### Appendix C — References

- PTES Technical Guidelines: <http://www.pentest-standard.org>
- OWASP Web Security Testing Guide v4.2: <https://owasp.org/www-project-web-security-testing-guide/>
- OWASP Top 10 (2021): <https://owasp.org/Top10/>
- MITRE ATT&CK TA0043 Reconnaissance: <https://attack.mitre.org/tactics/TA0043/>
- Nmap Reference Guide: <https://nmap.org/book/man.html>
- NIST SP 800-115, *Technical Guide to Information Security Testing and Assessment*
- Rapid7 Metasploitable2 Exploitability Guide: <https://docs.rapid7.com/metasploit/metasploitable-2-exploitability-guide/>
- RFC 2606 (Reserved TLDs / example.com), RFC 5936 (AXFR), RFC 6962 (Certificate Transparency), RFC 7505 (Null MX)

---

<sub>Prepared as part of Module 02, Cybersecurity & Ethical Hacking Virtual Internship, Codomax Digital Solutions. All activity was confined to an isolated, self-owned lab. Educational use only.</sub>
