# Module 02 — Linux, Security Tools & Reconnaissance

![Internship](https://img.shields.io/badge/Internship-Codomax%20Digital%20Solutions-0a66c2)
![Track](https://img.shields.io/badge/Track-Cybersecurity%20%26%20Ethical%20Hacking-critical)
![Module](https://img.shields.io/badge/Module-02-informational)
![Environment](https://img.shields.io/badge/Lab-Isolated%20Host--Only%20Network-success)
![License](https://img.shields.io/badge/Use-Educational%20Only-lightgrey)

> **Cybersecurity & Ethical Hacking Virtual Internship — Codomax Digital Solutions**
> Module 02 portfolio: Linux security fundamentals, reconnaissance methodology, security tooling and a controlled, end-to-end recon lab.

---

## ⚠️ Ethical & Legal Disclaimer

**Everything in this repository is for education inside an isolated lab I own and control.**

- Every active technique here (scanning, interception, enumeration) was run **only** against:
  - `localhost` / `127.0.0.1`
  - The VirtualBox **host-only** network `192.168.56.0/24` (no route to the internet)
  - Intentionally vulnerable VMs: **Metasploitable2** (`192.168.56.101`) and **DVWA**
- Passive/OSINT examples use the IANA-reserved documentation domain **`example.com`** (RFC 2606) or a private lab zone.
- Scanning, intercepting traffic or probing systems **without written authorisation** is illegal in most jurisdictions (e.g. the US CFAA, UK Computer Misuse Act 1990, India IT Act 2000 §43/§66) and violates most providers' terms of service.
- Do **not** expose Metasploitable2 or DVWA to a bridged or NAT network. They are deliberately insecure.
- The author and Codomax Digital Solutions accept no liability for misuse. **If you don't have permission, don't do it.**

---

## 🎯 Module 02 Objectives

| # | Objective | What was demonstrated |
|---|-----------|-----------------------|
| 1 | **Linux security fundamentals** | Filesystem navigation, permission model (incl. SUID/SGID/sticky bit), user & group admin, process/socket monitoring, local privilege auditing with a custom Bash script |
| 2 | **Passive vs. Active reconnaissance** | OSINT workflow (WHOIS, `dig`, `nslookup`, certificate transparency), DNS record enumeration, OPSEC trade-offs |
| 3 | **Security tooling** | Nmap (discovery, SYN, `-sV`, `-O`, NSE), Wireshark (display filters, stream following, credential & scan detection), Burp Suite (proxy, Repeater) and OWASP ZAP (baseline scan) |
| 4 | **Controlled recon lab** | A formal assessment report of `192.168.56.101` covering methodology, findings, risk rating and remediation |

---

## 🗂️ Repository Navigation

| Path | Description |
|------|-------------|
| [`01-linux-security-fundamentals/`](01-linux-security-fundamentals/) | Linux security basics |
| ├─ [`linux-cheatsheet.md`](01-linux-security-fundamentals/linux-cheatsheet.md) | Files, permissions (SUID/SGID), users/groups, processes, sockets, privilege auditing |
| └─ [`audit-script.sh`](01-linux-security-fundamentals/audit-script.sh) | Read-only local security & enumeration script |
| [`02-reconnaissance-methodology/`](02-reconnaissance-methodology/) | Recon theory & practice |
| ├─ [`passive-vs-active-recon.md`](02-reconnaissance-methodology/passive-vs-active-recon.md) | Comparison table, OSINT workflow, OPSEC |
| └─ [`dns-enumeration-notes.md`](02-reconnaissance-methodology/dns-enumeration-notes.md) | A / AAAA / MX / NS / TXT / SOA queries with annotated output |
| [`03-security-tools-lab/`](03-security-tools-lab/) | Hands-on tooling guides |
| ├─ [`nmap-scanning-guide.md`](03-security-tools-lab/nmap-scanning-guide.md) | Scan profiles and sample output vs. `192.168.56.101` |
| ├─ [`wireshark-packet-analysis.md`](03-security-tools-lab/wireshark-packet-analysis.md) | Display filters, Follow TCP Stream, credential & scan detection |
| └─ [`web-proxies-burp-zap.md`](03-security-tools-lab/web-proxies-burp-zap.md) | Proxy setup, Burp Repeater, ZAP baseline vs. DVWA |
| [`04-controlled-recon-lab-report/`](04-controlled-recon-lab-report/) | Deliverable |
| └─ [`RECON_LAB_REPORT.md`](04-controlled-recon-lab-report/RECON_LAB_REPORT.md) | Formal end-to-end recon assessment report |
| [`.gitignore`](.gitignore) | Keeps PCAPs, scan output and OS cruft out of Git |

---

## 🧪 Lab Environment

```
┌───────────────────────── Host machine (VirtualBox) ─────────────────────────┐
│                                                                             │
│   Host-only adapter vboxnet0 — 192.168.56.0/24 (no internet route)          │
│                                                                             │
│   ┌──────────────────────┐            ┌──────────────────────────────────┐  │
│   │ Kali Linux (attacker)│  ───────▶  │ Metasploitable2 (target)         │  │
│   │ 192.168.56.10        │            │ 192.168.56.101                   │  │
│   │ Nmap, Wireshark,     │            │ DVWA → http://192.168.56.101/dvwa│  │
│   │ Burp Suite CE, ZAP   │            │                                  │  │
│   └──────────────────────┘            └──────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────────────────────┘
```

| Component | Version used | Role |
|-----------|--------------|------|
| VirtualBox | 7.x | Hypervisor, host-only networking |
| Kali Linux | 2024.x+ | Attacker workstation |
| Metasploitable2 | 2.0.0 | Intentionally vulnerable target |
| DVWA | bundled with Metasploitable2 | Vulnerable web application |
| Nmap | 7.9x | Network discovery & service enumeration |
| Wireshark | 4.x | Packet capture & analysis |
| Burp Suite Community | 2024.x+ | Intercepting proxy |
| OWASP ZAP | 2.15+ | Automated web scanning |

---

## 🚀 Quick Start

```bash
git clone https://github.com/kartheeban-chelladurai/Internship-Work.git
cd Internship-Work/Module-02-Linux-Security-Recon

# Run the read-only audit script on your own Linux machine / lab VM
chmod +x 01-linux-security-fundamentals/audit-script.sh
./01-linux-security-fundamentals/audit-script.sh | tee audit-$(hostname).txt
```

> `audit-*.txt` files are git-ignored so local system details never get committed.

---

## 📚 Key Takeaways

1. **Least privilege is enforced in the filesystem.** One stray SUID bit or world-writable script can undo it.
2. **Passive recon comes first.** It leaves no footprint on the target and shapes a tighter, quieter active phase.
3. **Tools corroborate each other.** Nmap says *what* is listening, Wireshark shows *what is on the wire*, and Burp/ZAP show *how the application behaves*.
4. **A finding isn't finished until it's reported.** It needs a risk rating and a fix someone can act on.

---

## 👤 Author

**Intern:** _Your Name_ — Cybersecurity & Ethical Hacking Virtual Intern, **Codomax Digital Solutions**
**Module:** 02 — Linux, Security Tools & Reconnaissance
**Connect:** [LinkedIn](https://www.linkedin.com/in/your-profile) · [GitHub](https://github.com/kartheeban-chelladurai)

---

<sub>All targets referenced are intentionally vulnerable machines in a private, isolated lab. Content is provided for educational purposes only.</sub>
