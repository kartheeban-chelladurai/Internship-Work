# 🛰️ Nmap Scanning Guide

> **Scope:** isolated VirtualBox host-only network `192.168.56.0/24`.
> **Attacker:** Kali Linux `192.168.56.10` · **Target:** Metasploitable2 `192.168.56.101`
> ⚠️ Never point these commands at hosts you aren't explicitly authorised to test.

---

## 1. Scan Profiles at a Glance

| # | Profile | Command | Privileges | Noise |
|---|---------|---------|------------|-------|
| 1 | Host discovery | `nmap -sn 192.168.56.0/24` | user (root = ARP) | Low |
| 2 | SYN (half-open) scan | `sudo nmap -sS 192.168.56.101` | root | Medium |
| 3 | Full TCP port sweep | `sudo nmap -sS -p- --min-rate 1000 192.168.56.101` | root | High |
| 4 | Service/version detection | `sudo nmap -sV -p <ports> 192.168.56.101` | root | Medium |
| 5 | OS detection | `sudo nmap -O 192.168.56.101` | root | Medium |
| 6 | NSE default scripts | `sudo nmap -sC -sV 192.168.56.101` | root | Medium |
| 7 | NSE vuln scripts | `sudo nmap --script vuln -p <ports> 192.168.56.101` | root | **High** |
| 8 | UDP top ports | `sudo nmap -sU --top-ports 20 192.168.56.101` | root | Medium (slow) |
| 9 | All-in-one "aggressive" | `sudo nmap -A -T4 192.168.56.101` | root | High |

### Always save output

```bash
mkdir -p scans
sudo nmap -sC -sV -oA scans/msf2-default 192.168.56.101
#   -oA → .nmap (human), .gnmap (greppable), .xml (for tools / reports)
```

> `scans/` and `*.xml / *.gnmap / *.nmap` are listed in [`.gitignore`](../.gitignore).

---

## 2. Host Discovery (`-sn`)

```text
$ sudo nmap -sn 192.168.56.0/24
Starting Nmap 7.95 ( https://nmap.org ) at 2025-11-15 10:02 IST
Nmap scan report for 192.168.56.1
Host is up (0.00021s latency).
MAC Address: 0A:00:27:00:00:00 (Unknown)
Nmap scan report for 192.168.56.100
Host is up (0.00018s latency).
MAC Address: 08:00:27:5C:1A:3E (Oracle VirtualBox virtual NIC)
Nmap scan report for 192.168.56.101
Host is up (0.00042s latency).
MAC Address: 08:00:27:A1:B2:C3 (Oracle VirtualBox virtual NIC)
Nmap scan report for 192.168.56.10
Host is up.
Nmap done: 256 IP addresses (4 hosts up) scanned in 2.07 seconds
```

| IP | Identity |
|----|----------|
| 192.168.56.1 | VirtualBox host adapter |
| 192.168.56.100 | VirtualBox DHCP server |
| **192.168.56.101** | **Target: Metasploitable2** |
| 192.168.56.10 | Kali (self) |

🔎 On a local subnet with root privileges Nmap uses **ARP requests** (`-PR`), which are fast and reliable even when ICMP is blocked. Off-subnet it falls back to ICMP echo, TCP SYN/443, TCP ACK/80 and ICMP timestamp probes.

Useful variants: `-Pn` (skip discovery, treat every host as up), `-PS22,80,443` (TCP SYN ping), `--reason` (show why a host or port got its state).

---

## 3. SYN Scan (`-sS`)

```
Open port:    Kali ──SYN──▶ Target ──SYN/ACK──▶ Kali ──RST──▶   (never completes handshake)
Closed port:  Kali ──SYN──▶ Target ──RST/ACK──▶
Filtered:     Kali ──SYN──▶ (no response / ICMP unreachable)
```

```text
$ sudo nmap -sS 192.168.56.101
Starting Nmap 7.95 ( https://nmap.org ) at 2025-11-15 10:05 IST
Nmap scan report for 192.168.56.101
Host is up (0.00033s latency).
Not shown: 977 closed tcp ports (reset)
PORT     STATE SERVICE
21/tcp   open  ftp
22/tcp   open  ssh
23/tcp   open  telnet
25/tcp   open  smtp
53/tcp   open  domain
80/tcp   open  http
111/tcp  open  rpcbind
139/tcp  open  netbios-ssn
445/tcp  open  microsoft-ds
512/tcp  open  exec
513/tcp  open  login
514/tcp  open  shell
1099/tcp open  rmiregistry
1524/tcp open  ingreslock
2049/tcp open  nfs
2121/tcp open  ccproxy-ftp
3306/tcp open  mysql
5432/tcp open  postgresql
5900/tcp open  vnc
6000/tcp open  X11
6667/tcp open  irc
8009/tcp open  ajp13
8180/tcp open  unknown
MAC Address: 08:00:27:A1:B2:C3 (Oracle VirtualBox virtual NIC)

Nmap done: 1 IP address (1 host up) scanned in 0.41 seconds
```

🔎 The default scan covers the **top 1,000** ports. A full sweep (`-p-`) on Metasploitable2 finds more, e.g. `3632/tcp distccd`, `6697/tcp irc`, `8787/tcp drb` and high RPC ports.

---

## 4. Service & Version Detection (`-sV`)

```text
$ sudo nmap -sV -p 21,22,23,25,53,80,139,445,3306,5432,5900,6667,8180 192.168.56.101
PORT     STATE SERVICE     VERSION
21/tcp   open  ftp         vsftpd 2.3.4
22/tcp   open  ssh         OpenSSH 4.7p1 Debian 8ubuntu1 (protocol 2.0)
23/tcp   open  telnet      Linux telnetd
25/tcp   open  smtp        Postfix smtpd
53/tcp   open  domain      ISC BIND 9.4.2
80/tcp   open  http        Apache httpd 2.2.8 ((Ubuntu) DAV/2)
139/tcp  open  netbios-ssn Samba smbd 3.X - 4.X (workgroup: WORKGROUP)
445/tcp  open  netbios-ssn Samba smbd 3.0.20-Debian (workgroup: WORKGROUP)
3306/tcp open  mysql       MySQL 5.0.51a-3ubuntu5
5432/tcp open  postgresql  PostgreSQL DB 8.3.0 - 8.3.7
5900/tcp open  vnc         VNC (protocol 3.3)
6667/tcp open  irc         UnrealIRCd
8180/tcp open  http        Apache Tomcat/Coyote JSP engine 1.1
Service Info: Hosts:  metasploitable.localdomain, irc.Metasploitable.LAN; OSs: Unix, Linux; CPE: cpe:/o:linux:linux_kernel
```

Tuning: `--version-intensity 0-9` (default 7), `--version-all` (try every probe, slow).

🔎 **Version → risk mapping (lab):**

| Service | Version | Known issue |
|---------|---------|-------------|
| vsftpd | 2.3.4 | Backdoored release, CVE-2011-2523 (shell on 6200/tcp) |
| Samba | 3.0.20 | `usermap_script` command injection, CVE-2007-2447 |
| UnrealIRCd | 3.2.8.1 | Backdoored source, CVE-2010-2075 |
| OpenSSH | 4.7p1 | EOL; Debian weak-key era (CVE-2008-0166) |
| Apache | 2.2.8 | EOL; numerous CVEs |
| ISC BIND | 9.4.2 | EOL; cache-poisoning-era CVEs |

---

## 5. OS Detection (`-O`)

```text
$ sudo nmap -O 192.168.56.101
...
Device type: general purpose
Running: Linux 2.6.X
OS CPE: cpe:/o:linux:linux_kernel:2.6
OS details: Linux 2.6.9 - 2.6.33
Network Distance: 1 hop
OS detection performed. Please report any incorrect results at https://nmap.org/submit/ .
```

🔎 OS fingerprinting compares TCP/IP stack quirks (initial TTL, window size, TCP options order, IP ID sequence) to the `nmap-os-db`. It needs **at least one open and one closed port** to be accurate. Add `--osscan-guess` for fuzzy matches.

---

## 6. NSE — Default Scripts (`-sC`)

```text
$ sudo nmap -sC -sV -p 21,22,80,139,445 192.168.56.101
PORT    STATE SERVICE     VERSION
21/tcp  open  ftp         vsftpd 2.3.4
|_ftp-anon: Anonymous FTP login allowed (FTP code 230)
| ftp-syst:
|   STAT:
| FTP server status:
|      Connected to 192.168.56.10
|      Logged in as ftp
|      TYPE: ASCII
|      vsFTPd 2.3.4 - secure, fast, stable
|_End of status
22/tcp  open  ssh         OpenSSH 4.7p1 Debian 8ubuntu1 (protocol 2.0)
| ssh-hostkey:
|   1024 60:0f:cf:e1:c0:5f:6a:74:d6:90:24:fa:c4:d5:6c:cd (DSA)
|_  2048 56:56:24:0f:21:1d:de:a7:2b:ae:61:b1:24:3d:e8:f3 (RSA)
80/tcp  open  http        Apache httpd 2.2.8 ((Ubuntu) DAV/2)
|_http-title: Metasploitable2 - Linux
|_http-server-header: Apache/2.2.8 (Ubuntu) DAV/2
139/tcp open  netbios-ssn Samba smbd 3.X - 4.X (workgroup: WORKGROUP)
445/tcp open  netbios-ssn Samba smbd 3.0.20-Debian (workgroup: WORKGROUP)

Host script results:
| smb-os-discovery:
|   OS: Unix (Samba 3.0.20-Debian)
|   Computer name: metasploitable
|   NetBIOS computer name:
|   Domain name: localdomain
|   FQDN: metasploitable.localdomain
|_  System time: 2025-11-15T00:12:41-05:00
| smb-security-mode:
|   account_used: guest
|   authentication_level: user
|   challenge_response: supported
|_  message_signing: disabled (dangerous, but default)
|_nbstat: NetBIOS name: METASPLOITABLE, NetBIOS user: <unknown>, NetBIOS MAC: <unknown>
|_smb2-time: Protocol negotiation failed (SMB2)
```

🔎 Highlights: **anonymous FTP**, **SMB signing disabled** (enables NTLM relay) and SMBv1 only (SMB2 negotiation failed).

---

## 7. NSE — Vulnerability Scripts (`--script vuln`)

> ⚠️ Some `vuln` scripts are **intrusive** (category `intrusive`/`dos`). Run them only in the lab or with explicit approval.

```text
$ sudo nmap --script vuln -p 21,80,445 192.168.56.101
PORT    STATE SERVICE
21/tcp  open  ftp
| ftp-vsftpd-backdoor:
|   VULNERABLE:
|   vsFTPd version 2.3.4 backdoor
|     State: VULNERABLE (Exploitable)
|     IDs:  BID:48539  CVE:CVE-2011-2523
|       vsFTPd version 2.3.4 backdoor, this was reported on 2011-07-04.
|     Disclosure date: 2011-07-03
|     Exploit results:
|       Shell command: id
|       Results: uid=0(root) gid=0(root)
|     References:
|       https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2011-2523
|_      https://github.com/rapid7/metasploit-framework/blob/master/modules/exploits/unix/ftp/vsftpd_234_backdoor.rb
80/tcp  open  http
| http-enum:
|   /tikiwiki/: Tikiwiki
|   /test/: Test page
|   /phpinfo.php: Possible information file
|   /phpMyAdmin/: phpMyAdmin
|   /doc/: Potentially interesting directory w/ listing on 'apache/2.2.8 (ubuntu) dav/2'
|_  /icons/: Potentially interesting folder w/ listing on 'apache/2.2.8 (ubuntu) dav/2'
| http-slowloris-check:
|   VULNERABLE:
|   Slowloris DOS attack
|     State: LIKELY VULNERABLE
|     IDs:  CVE:CVE-2007-6750
|_      ...
|_http-csrf: Couldn't find any CSRF vulnerabilities.
445/tcp open  microsoft-ds

Host script results:
|_smb-vuln-ms10-054: false
|_smb-vuln-regsvr32-dll-injection: ERROR: Script execution failed (use -d to debug)
|_smb-vuln-ms10-061: false
```

Targeted script examples:

```bash
nmap --script-help "ftp-*"                          # read before you run
sudo nmap -p 445 --script smb-enum-shares,smb-enum-users 192.168.56.101
sudo nmap -p 80  --script http-headers,http-methods 192.168.56.101
sudo nmap -p 3306 --script mysql-info,mysql-empty-password 192.168.56.101
```

---

## 8. Timing, Performance & Evasion Notes

| Option | Effect |
|--------|--------|
| `-T0`…`-T5` | Paranoid → Insane. `-T3` default, `-T4` fine for labs |
| `--min-rate 1000` | At least N packets/sec. Speeds up `-p-` |
| `--max-retries 2` | Fewer retransmissions |
| `-f`, `--mtu`, `-D RND:5` | Fragmentation / decoys. **Discuss with the client before using**; usually out of scope |
| `--reason`, `-v`, `-d` | Explain port states / verbosity / debug |

---

## 9. Parsing Results

```bash
# Open ports as a comma list, ready for a follow-up -sV scan
grep -oP '\d+/open' scans/msf2-full.gnmap | cut -d/ -f1 | paste -sd, -

# Convert XML to HTML report
xsltproc scans/msf2-default.xml -o scans/msf2-default.html
```

<sub>Module 02 — Codomax Digital Solutions Cybersecurity & Ethical Hacking Virtual Internship.</sub>
