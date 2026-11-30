# 🌐 DNS Enumeration Notes

> **Targets used:**
> - `example.com`: IANA-reserved documentation domain (public, safe to query through public resolvers).
> - `lab.internal`: a private zone served by a lab DNS server (BIND9 on Metasploitable2 / `192.168.56.101`) inside the host-only network `192.168.56.0/24`.
>
> Outputs below are representative. Live values for `example.com` (TTLs, serials, IPs) change over time.

---

## 1. Record Type Reference

| Type | Purpose | Recon value |
|------|---------|-------------|
| **A** | Hostname → IPv4 | Maps names to hosts / network ranges |
| **AAAA** | Hostname → IPv6 | IPv6 attack surface is often filtered less carefully than IPv4 |
| **MX** | Mail exchangers (with priority) | Mail provider (self-hosted vs. Google/Microsoft), phishing-defence posture |
| **NS** | Authoritative name servers | Who controls DNS. Zone-transfer test targets |
| **TXT** | Free text: SPF, DKIM, DMARC, verification tokens | SaaS stack, email-spoofing exposure |
| **SOA** | Start of Authority: primary NS, admin mailbox, serial, timers | Primary master, change frequency, admin email |
| **CNAME** | Alias → canonical name | Third-party services. **Subdomain-takeover** candidates |
| **PTR** | IP → hostname (reverse) | Naming convention, hidden hosts |
| **SRV** | Service location (`_ldap._tcp`) | Active Directory / VoIP / XMPP services |

---

## 2. Tool Cheat Sheet

```bash
# dig — the preferred tool
dig <name> <type> [@server] [+short | +noall +answer | +trace]

# nslookup — available on Windows + Linux
nslookup -type=<type> <name> [server]

# host — concise
host -t <type> <name> [server]
```

| Flag | Meaning |
|------|---------|
| `+short` | Answer data only |
| `+noall +answer` | Answer section only, with TTL/class/type |
| `+trace` | Walk the delegation from the root servers down |
| `+dnssec` | Request DNSSEC records (RRSIG) |
| `-x <ip>` | Reverse (PTR) lookup |
| `@<server>` | Query a specific resolver/authoritative server |

---

## 3. Annotated Queries — `example.com` (public, passive via resolver)

### 3.1 A record

```text
$ dig example.com A +noall +answer @1.1.1.1

example.com.            3172    IN      A       93.184.215.14
│                       │       │       │       └── IPv4 address
│                       │       │       └────────── record type
│                       │       └────────────────── class (IN = Internet)
│                       └────────────────────────── TTL in seconds (cached, counting down)
└────────────────────────────────────────────────── fully-qualified name (trailing dot = root)
```

🔎 **Analyst note:** `whois 93.184.215.14` shows the IP belongs to a CDN/hosting ASN. Before any *active* testing you'd need to confirm the IP is in scope and that the provider allows testing.

### 3.2 AAAA record

```text
$ dig example.com AAAA +short @1.1.1.1
2606:2800:21f:cb07:6820:80da:af6b:8b2c
```

🔎 IPv6 is reachable. Firewall rules must be checked for **both** stacks. A common miss is a host that's filtered on IPv4 but wide open on IPv6.

### 3.3 MX record

```text
$ dig example.com MX +noall +answer @1.1.1.1
example.com.            86400   IN      MX      0 .
```

🔎 `0 .` is a **"Null MX"** (RFC 7505): the domain explicitly **accepts no mail**. A typical corporate domain would instead show something like:

```text
corp.example.     3600  IN  MX  10 corp-example.mail.protection.outlook.com.   ← Microsoft 365
```

### 3.4 NS record

```text
$ nslookup -type=NS example.com 8.8.8.8
Server:         8.8.8.8
Address:        8.8.8.8#53

Non-authoritative answer:
example.com     nameserver = a.iana-servers.net.
example.com     nameserver = b.iana-servers.net.

Authoritative answers can be found from:
```

🔎 "Non-authoritative" means the answer came from Google's cache, not the zone owner. The NS hosts are the authoritative servers. In the lab these are the targets for zone-transfer tests (§4.3).

### 3.5 TXT record (SPF / DMARC)

```text
$ dig example.com TXT +short @1.1.1.1
"v=spf1 -all"
"_k2n1y4vw3qtb4skdx9e7dxt97qrmmq9"

$ dig _dmarc.example.com TXT +short @1.1.1.1
"v=DMARC1;p=reject;sp=reject;adkim=s;aspf=s"
```

| Value | Interpretation |
|-------|----------------|
| `v=spf1 -all` | **No** server is allowed to send mail for this domain. Hard fail. Strong anti-spoofing |
| random token | Domain-ownership verification string for some service |
| `p=reject` | DMARC: receivers should reject failing mail. Best-practice posture |

🔎 A domain with **no DMARC** or `p=none` is spoofable, which is worth recording as a phishing risk in an authorised assessment.

### 3.6 SOA record

```text
$ dig example.com SOA +noall +answer @1.1.1.1
example.com.   3600  IN  SOA  ns.icann.org. noc.dns.icann.org. 2024081462 7200 3600 1209600 3600
                              │             │                  │          │    │    │       └ negative-cache TTL
                              │             │                  │          │    │    └──────── expire (14 days)
                              │             │                  │          │    └───────────── retry
                              │             │                  │          └────────────────── refresh
                              │             │                  └───────────────────────────── serial (YYYYMMDDnn)
                              │             └──────────────────────────────────────────────── admin mailbox (noc@dns.icann.org)
                              └────────────────────────────────────────────────────────────── primary master NS
```

🔎 The serial follows the `YYYYMMDDnn` convention, which tells you when the zone last changed. The RNAME is an email address (first `.` → `@`).

### 3.7 Reverse lookup & delegation trace

```bash
dig -x 93.184.215.14 +short          # PTR lookup
dig example.com +trace               # root → .com → iana-servers.net delegation chain
```

---

## 4. Annotated Queries — Lab Zone `lab.internal` (active, 192.168.56.0/24 only)

Lab DNS server: **`192.168.56.101`** (BIND 9.4.2 on Metasploitable2).

### 4.1 Direct queries against the lab server

```text
$ dig @192.168.56.101 lab.internal SOA +noall +answer
lab.internal.  86400  IN  SOA  ns1.lab.internal. admin.lab.internal. 2025111501 604800 86400 2419200 86400

$ dig @192.168.56.101 lab.internal NS +short
ns1.lab.internal.

$ dig @192.168.56.101 metasploitable.lab.internal A +short
192.168.56.101

$ dig @192.168.56.101 kali.lab.internal A +short
192.168.56.10

$ host -t MX lab.internal 192.168.56.101
lab.internal mail is handled by 10 mail.lab.internal.
```

### 4.2 Version disclosure (CHAOS class)

```text
$ dig @192.168.56.101 version.bind CHAOS TXT +short
"9.4.2"
```

🔎 **Finding:** BIND discloses its version. 9.4.2 is long end-of-life and has known CVEs. Remediation: `version "not disclosed";` in `named.conf` options, and upgrade.

### 4.3 Zone transfer (AXFR) test

```text
$ dig AXFR lab.internal @192.168.56.101

; <<>> DiG 9.19.21 <<>> AXFR lab.internal @192.168.56.101
lab.internal.            86400 IN SOA   ns1.lab.internal. admin.lab.internal. 2025111501 604800 86400 2419200 86400
lab.internal.            86400 IN NS    ns1.lab.internal.
lab.internal.            86400 IN MX    10 mail.lab.internal.
ns1.lab.internal.        86400 IN A     192.168.56.101
mail.lab.internal.       86400 IN A     192.168.56.101
metasploitable.lab.internal. 86400 IN A 192.168.56.101
dvwa.lab.internal.       86400 IN CNAME metasploitable.lab.internal.
kali.lab.internal.       86400 IN A     192.168.56.10
dev-db.lab.internal.     86400 IN A     192.168.56.102
lab.internal.            86400 IN SOA   ns1.lab.internal. admin.lab.internal. 2025111501 604800 86400 2419200 86400
;; Query time: 2 msec
;; SERVER: 192.168.56.101#53(192.168.56.101) (TCP)
;; XFR size: 10 records (messages 1, bytes 312)
```

🔎 **Finding (Medium):** the server allows **unrestricted zone transfers**. One query reveals the whole internal namespace, including a host that wasn't known before: `dev-db.lab.internal → 192.168.56.102`.
**Remediation:** `allow-transfer { <secondary-NS-IP>; };` or `allow-transfer { none; };` plus TSIG keys between primary and secondary.

A secure server would answer:

```text
; Transfer failed.
```

### 4.4 Subdomain brute force (lab only)

```bash
dnsrecon -d lab.internal -n 192.168.56.101 -t brt -D /usr/share/wordlists/dnsmap.txt
# or
gobuster dns -d lab.internal -r 192.168.56.101:53 -w subdomains-top1million-5000.txt
```

---

## 5. Summary of DNS Findings

| # | Target | Observation | Risk |
|---|--------|-------------|------|
| 1 | example.com | SPF `-all`, DMARC `p=reject`, Null MX | ✅ Strong anti-spoofing posture |
| 2 | example.com | IPv4 + IPv6 published | ℹ️ Test both stacks when in scope |
| 3 | lab.internal | AXFR permitted to any host | 🟠 Medium: full internal namespace disclosure |
| 4 | lab.internal | BIND 9.4.2 version disclosed | 🟠 Medium: EOL software, version leak |
| 5 | lab.internal | Previously unknown host `dev-db` (192.168.56.102) | ℹ️ Added to scope for active scanning (lab) |

<sub>Module 02 — Codomax Digital Solutions Cybersecurity & Ethical Hacking Virtual Internship.</sub>
