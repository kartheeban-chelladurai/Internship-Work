# 🦈 Wireshark Packet Analysis

> Captures were taken on the Kali VM interface `eth1` (host-only, `192.168.56.0/24`) while generating lab traffic to Metasploitable2 (`192.168.56.101`).
> 🔒 PCAP files contain credentials and session data. They're **git-ignored** and never committed to this repo.

---

## 1. Capturing Safely

```bash
# Confirm the host-only interface
ip -br addr | grep 192.168.56

# Capture with dumpcap/tshark (ring buffer: 5 files × 20 MB) — only lab traffic
sudo dumpcap -i eth1 -f "net 192.168.56.0/24" -b filesize:20000 -b files:5 -w captures/lab.pcapng

# Or in the GUI: Capture ▸ Options ▸ eth1, capture filter: net 192.168.56.0/24
```

| Filter kind | Syntax engine | When applied | Example |
|-------------|---------------|--------------|---------|
| **Capture filter** | BPF (libpcap) | *Before* saving, which reduces file size | `host 192.168.56.101 and tcp port 80` |
| **Display filter** | Wireshark DFilter | *After* capture, for analysis | `ip.addr == 192.168.56.101 && http` |

---

## 2. Essential Display Filters

| Goal | Display filter |
|------|----------------|
| Only HTTP | `http` |
| HTTP requests / POSTs | `http.request` · `http.request.method == "POST"` |
| HTTP errors | `http.response.code >= 400` |
| DNS traffic | `dns` |
| DNS queries for a name | `dns.qry.name contains "lab.internal"` |
| DNS zone transfers | `dns.qry.type == 252` (AXFR) |
| Initial SYNs only (connection attempts) | `tcp.flags.syn == 1 && tcp.flags.ack == 0` |
| All SYN packets incl. SYN/ACK | `tcp.flags.syn == 1` |
| Resets | `tcp.flags.reset == 1` |
| ARP | `arp` |
| ARP replies only | `arp.opcode == 2` |
| Duplicate IP / ARP spoofing hint | `arp.duplicate-address-detected` |
| Traffic to/from target | `ip.addr == 192.168.56.101` |
| Exclude noise | `!(arp or mdns or ssdp or llmnr)` |
| Cleartext auth protocols | `ftp or telnet or pop or imap or http.authorization` |
| Specific port | `tcp.port == 21` |
| TCP problems | `tcp.analysis.flags` |
| Search payload for a string | `frame contains "password"` |

> 💡 Right-click any field in the packet details pane ▸ **Apply as Filter** to build filters without memorising syntax.

---

## 3. Following a TCP Stream

1. Pick any packet in the conversation (e.g. an HTTP `GET`).
2. **Analyze ▸ Follow ▸ TCP Stream** (shortcut `Ctrl+Alt+Shift+T`).
3. Client → server data is shown in **red**, server → client in **blue**.
4. The display filter becomes `tcp.stream eq N`. Change `N` to step through conversations.
5. "Show data as" ▸ *ASCII / Hex dump / Raw* lets you save the payload for evidence.

CLI equivalent:

```bash
tshark -r lab.pcapng -q -z follow,tcp,ascii,3
```

Other useful views: **Statistics ▸ Conversations** (who talked to whom, bytes, duration), **Statistics ▸ Protocol Hierarchy**, **Statistics ▸ Endpoints**, and **File ▸ Export Objects ▸ HTTP** (extract transferred files).

---

## 4. Detecting Unencrypted Credentials

### 4.1 FTP (vsftpd on 192.168.56.101:21)

Filter: `ftp.request.command == "USER" || ftp.request.command == "PASS"`

```text
No.  Time      Source          Destination      Protocol Info
412  14.2201   192.168.56.10   192.168.56.101   FTP      Request: USER msfadmin
414  15.8810   192.168.56.10   192.168.56.101   FTP      Request: PASS msfadmin
416  15.8915   192.168.56.101  192.168.56.10    FTP      Response: 230 Login successful.
```

Follow TCP Stream:

```text
220 (vsFTPd 2.3.4)
USER msfadmin
331 Please specify the password.
PASS msfadmin
230 Login successful.
SYST
215 UNIX Type: L8
```

### 4.2 Telnet (port 23)

Filter: `telnet`. Telnet sends **one character per packet**, so Follow TCP Stream is the easiest way to reassemble the login:

```text
metasploitable login: mmssffaaddmmiinn        ← characters echoed back by the server
Password: msfadmin                            ← not echoed, but visible in client→server packets
Last login: Sat Nov 15 00:21:07 EST 2025 from 192.168.56.10 on pts/1
msfadmin@metasploitable:~$
```

### 4.3 HTTP form login (DVWA)

Filter: `http.request.method == "POST" && http.request.uri contains "login"`

```text
POST /dvwa/login.php HTTP/1.1
Host: 192.168.56.101
Content-Type: application/x-www-form-urlencoded
Cookie: security=high; PHPSESSID=4a1f0c2d8e6b5a7c9d3e1f2a3b4c5d6e
Content-Length: 44

username=admin&password=password&Login=Login
```

### 4.4 HTTP Basic Auth

Filter: `http.authorization`. Wireshark decodes the Base64 for you:

```text
Authorization: Basic dG9tY2F0OnRvbWNhdA==
    Credentials: tomcat:tomcat               ← Tomcat manager on 8180
```

### 4.5 Built-in credential view

**Tools ▸ Credentials** (Wireshark 3.x+) lists every credential Wireshark can parse (FTP, HTTP Basic/NTLM, Telnet, POP, IMAP, SMTP AUTH…).

```bash
# CLI: dump FTP/HTTP creds from a pcap
tshark -r lab.pcapng -Y 'ftp.request.command in {"USER","PASS"}' -T fields -e ip.src -e ftp.request.arg
tshark -r lab.pcapng -Y 'http.authbasic' -T fields -e ip.src -e http.authbasic
```

**Takeaway:** anyone on the same network segment (or with a span port, compromised switch or ARP-spoofing position) can read these. **Remediation:** SFTP/FTPS instead of FTP, SSH instead of Telnet, HTTPS + HSTS for web apps.

---

## 5. Detecting Port Scans

### 5.1 SYN scan signature (`nmap -sS`)

Filter: `tcp.flags.syn == 1 && tcp.flags.ack == 0 && ip.src == 192.168.56.10`

```text
No.   Time     Source          Destination     Protocol  Info
1021  3.0012   192.168.56.10   192.168.56.101  TCP       54321 → 3389 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
1022  3.0013   192.168.56.10   192.168.56.101  TCP       54321 → 445  [SYN] Seq=0 Win=1024 Len=0 MSS=1460
1023  3.0013   192.168.56.10   192.168.56.101  TCP       54321 → 8080 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
1024  3.0014   192.168.56.101  192.168.56.10   TCP       3389 → 54321 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
1025  3.0014   192.168.56.101  192.168.56.10   TCP       445 → 54321 [SYN, ACK] Seq=0 Ack=1 Win=5840 Len=0 MSS=1460
1026  3.0015   192.168.56.10   192.168.56.101  TCP       54321 → 445  [RST] Seq=1 Win=0 Len=0
```

**Indicators:**

| Indicator | Why it's suspicious |
|-----------|---------------------|
| One source → many destination ports in under a second | Normal clients connect to a few well-known ports |
| **Same source port** (54321) for many SYNs, `Win=1024` | Default Nmap raw-packet fingerprint |
| SYN → SYN/ACK → **RST** (no ACK) | Half-open: handshake never completed |
| High volume of `RST, ACK` from target | Closed ports answering |

### 5.2 Quantifying with Statistics

- **Statistics ▸ Conversations ▸ TCP**: hundreds of 2-packet conversations from one IP.
- **Statistics ▸ Endpoints**: one source with a disproportionate packet count.
- **Statistics ▸ I/O Graph** with filter `tcp.flags.syn==1 && tcp.flags.ack==0`: a sharp spike.

```bash
# Top destination ports hit by SYNs from a single source
tshark -r lab.pcapng -Y 'tcp.flags.syn==1 && tcp.flags.ack==0' \
  -T fields -e ip.src -e tcp.dstport | sort | uniq | awk '{print $1}' | uniq -c | sort -rn
#   1000 192.168.56.10
```

### 5.3 Other scan types

| Scan | Display filter |
|------|----------------|
| NULL (`-sN`) | `tcp.flags == 0x000` |
| FIN (`-sF`) | `tcp.flags == 0x001` |
| Xmas (`-sX`) | `tcp.flags.fin==1 && tcp.flags.push==1 && tcp.flags.urg==1` |
| UDP (`-sU`) | `icmp.type == 3 && icmp.code == 3` (port unreachable replies) |
| Ping sweep | `icmp.type == 8` or `arp.opcode == 1` bursts |

---

## 6. ARP Analysis

Filter: `arp`

```text
192.168.56.10   ARP  Who has 192.168.56.101? Tell 192.168.56.10
192.168.56.101  ARP  192.168.56.101 is at 08:00:27:a1:b2:c3
```

🚩 **ARP-spoofing indicators:** gratuitous ARP replies nobody asked for, one MAC claiming several IPs, or Wireshark's expert info "duplicate use of 192.168.56.1 detected". Filter: `arp.duplicate-address-detected || arp.duplicate-address-frame`.

---

## 7. Lab Findings Summary

| # | Observation | Evidence (filter) | Risk |
|---|-------------|-------------------|------|
| 1 | FTP credentials in cleartext | `ftp.request.command == "PASS"` | 🔴 High |
| 2 | Telnet session fully readable | `telnet` + Follow TCP Stream | 🔴 High |
| 3 | DVWA login over HTTP (no TLS) | `http.request.method == "POST"` | 🔴 High |
| 4 | Tomcat Basic Auth with default creds | `http.authorization` | 🔴 High |
| 5 | Nmap SYN scan clearly visible | `tcp.flags.syn==1 && tcp.flags.ack==0` | ℹ️ Detection opportunity for IDS |

<sub>Module 02 — Codomax Digital Solutions Cybersecurity & Ethical Hacking Virtual Internship.</sub>
