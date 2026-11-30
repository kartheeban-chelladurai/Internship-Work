# 🐧 Linux Security Cheatsheet

> Quick reference for Module 02. Commands were tested on Kali Linux and Ubuntu 22.04+ lab VMs.
> Anything marked 🔒 needs root/sudo. Run privileged or destructive commands only on systems you own.

---

## Table of Contents

1. [File & Directory Management](#1-file--directory-management)
2. [Permissions: chmod / chown / umask](#2-permissions-chmod--chown--umask)
3. [Special Bits: SUID, SGID, Sticky](#3-special-bits-suid-sgid-sticky)
4. [Users & Groups](#4-users--groups)
5. [Processes & Services](#5-processes--services)
6. [Network Sockets: ss / netstat](#6-network-sockets-ss--netstat)
7. [Basic Privilege Auditing](#7-basic-privilege-auditing)
8. [Logs & Forensics Quick Hits](#8-logs--forensics-quick-hits)

---

## 1. File & Directory Management

| Command | Purpose |
|---------|---------|
| `pwd` | Print current working directory |
| `ls -lah` | Long listing, all files (incl. hidden), human-readable sizes |
| `ls -li` | Show inode numbers (useful for spotting hard links) |
| `cd -` | Jump back to the previous directory |
| `mkdir -p a/b/c` | Create nested directories |
| `cp -a src dst` | Copy preserving permissions, ownership and timestamps |
| `mv old new` | Move / rename |
| `rm -i file` | Remove interactively (safer habit) |
| `find / -name "*.conf" 2>/dev/null` | Find files by name, discarding permission errors |
| `find /var/log -mmin -10` | Files modified in the last 10 minutes |
| `locate passwd` | Fast indexed search (`updatedb` 🔒 refreshes the index) |
| `file suspicious.bin` | Identify file type by magic bytes |
| `stat file` | Full metadata: permissions, owner, MAC times |
| `sha256sum file` | Integrity hash |
| `tree -L 2` | Visual directory tree |
| `du -sh * \| sort -h` | Disk usage per item, sorted |

### Important security-relevant paths

| Path | Why it matters |
|------|----------------|
| `/etc/passwd` | User accounts (world-readable; should **not** contain hashes) |
| `/etc/shadow` | Password hashes (should be `640 root:shadow` or `600 root:root`) |
| `/etc/sudoers`, `/etc/sudoers.d/` | Sudo rules. Always edit with `visudo` |
| `/etc/crontab`, `/etc/cron.*` | Scheduled jobs, a common persistence/privesc spot |
| `/etc/ssh/sshd_config` | SSH hardening (`PermitRootLogin`, `PasswordAuthentication`) |
| `/var/log/auth.log` or `/var/log/secure` | Authentication events |
| `/tmp`, `/var/tmp`, `/dev/shm` | World-writable. Watch for dropped binaries |
| `~/.ssh/authorized_keys` | Key-based access, a persistence vector |
| `~/.bash_history` | Command history, may leak credentials |

---

## 2. Permissions: chmod / chown / umask

```
-rwxr-x---  1  alice  devs  4096  Nov 30 10:00  deploy.sh
│└┬┘└┬┘└┬┘     └─┬─┘  └┬─┘
│ │  │  │        │     └── group owner
│ │  │  │        └──────── user owner
│ │  │  └─────────────── other  (---) = 0
│ │  └────────────────── group  (r-x) = 5
│ └───────────────────── user   (rwx) = 7
└─────────────────────── type: - file, d dir, l symlink, c/b device, s socket, p pipe
```

| Octal | Symbolic | Meaning on a file | Meaning on a directory |
|-------|----------|-------------------|------------------------|
| 4 | `r` | Read contents | List entries |
| 2 | `w` | Modify contents | Create/delete/rename entries |
| 1 | `x` | Execute | Enter (`cd`) / traverse |

```bash
chmod 750 deploy.sh            # rwxr-x---
chmod u+x,g-w,o-rwx script.sh  # symbolic form
chmod -R go-w /srv/app         # recursively strip group/other write
chown alice:devs deploy.sh     # change owner and group   🔒
chown -R www-data: /var/www    # owner + that user's primary group  🔒
chgrp devs report.txt          # change group only
umask                          # show default mask (e.g. 0022 → files 644, dirs 755)
umask 027                      # stricter: files 640, dirs 750
```

**Common secure defaults**

| Object | Recommended |
|--------|-------------|
| Private SSH key `~/.ssh/id_ed25519` | `600` |
| `~/.ssh/` directory | `700` |
| `authorized_keys` | `600` |
| Web root files | `644`, owned by a deploy user, **not** writable by `www-data` |
| Scripts run by root via cron | `700 root:root` |

---

## 3. Special Bits: SUID, SGID, Sticky

| Bit | Octal | On files | On directories | Shown as |
|-----|-------|----------|----------------|----------|
| **SUID** | `4000` | Runs with the **file owner's** UID (often root) | — (ignored) | `-rw**s**r-xr-x` |
| **SGID** | `2000` | Runs with the **file group's** GID | New files inherit the directory's group | `-rwxr-**s**r-x` |
| **Sticky** | `1000` | — | Only a file's owner can delete/rename it (e.g. `/tmp`) | `drwxrwxrw**t**` |

> An uppercase `S` or `T` means the special bit is set **without** the matching execute bit, which is usually a misconfiguration.

```bash
chmod u+s /usr/local/bin/tool     # set SUID          🔒
chmod 4755 /usr/local/bin/tool    # same, octal       🔒
chmod g+s /srv/shared             # SGID dir for team collaboration
chmod +t /srv/dropbox             # sticky bit
chmod u-s /usr/local/bin/tool     # remove SUID       🔒

# Audit: find every SUID / SGID file on the system
find / -perm -4000 -type f 2>/dev/null          # SUID
find / -perm -2000 -type f 2>/dev/null          # SGID
find / -perm /6000 -type f -exec ls -l {} \; 2>/dev/null   # either
```

**Why it matters:** an SUID-root binary that can spawn a shell, read arbitrary files or write files (e.g. `find`, `vim`, `nmap --interactive` on old versions, `cp`) gives local privilege escalation. Compare findings against a known-good baseline and look up unusual entries on [GTFOBins](https://gtfobins.github.io/).

Expected/normal SUID binaries on a typical Debian/Ubuntu host include `passwd`, `su`, `sudo`, `mount`, `umount`, `chsh`, `chfn`, `newgrp`, `gpasswd`, `pkexec`.

---

## 4. Users & Groups

| Command | Purpose |
|---------|---------|
| `whoami` / `id` | Current user, UID, GID and groups |
| `who` / `w` / `last` | Logged-in users, activity, login history |
| `getent passwd` | All accounts (local + directory services) |
| `getent group sudo` | Members of the `sudo` group |
| `sudo useradd -m -s /bin/bash -G devs bob` 🔒 | Create user with home, shell, supplementary group |
| `sudo passwd bob` 🔒 | Set password |
| `sudo usermod -aG docker bob` 🔒 | **Append** group (forgetting `-a` replaces all groups) |
| `sudo usermod -L bob` / `-U` 🔒 | Lock / unlock account |
| `sudo chage -l bob` 🔒 | Password ageing info |
| `sudo userdel -r bob` 🔒 | Delete user + home |
| `sudo groupadd devs` 🔒 | Create group |
| `sudo -l` | List what the **current** user may run with sudo |
| `sudo visudo` 🔒 | Safely edit sudoers |

```bash
# Accounts with UID 0 (should be ONLY root)
awk -F: '$3 == 0 {print $1}' /etc/passwd

# Accounts with an interactive login shell
grep -Ev '(/nologin|/false)$' /etc/passwd

# Accounts with empty password fields 🔒
sudo awk -F: '($2 == "") {print $1}' /etc/shadow
```

---

## 5. Processes & Services

| Command | Purpose |
|---------|---------|
| `ps aux` | Every process (BSD syntax) |
| `ps -ef --forest` | Process tree. Useful for spotting odd parent/child pairs |
| `ps -u root -o pid,user,cmd` | Processes running as root |
| `pgrep -a ssh` | Find processes by name, with full command line |
| `top` / `htop` | Live resource view (`P` sort CPU, `M` sort memory, `k` kill) |
| `kill -15 <PID>` → `kill -9 <PID>` | Graceful stop → force kill |
| `lsof -p <PID>` | Files and sockets opened by a process |
| `lsof -i :80` | Which process owns port 80 |
| `ls -l /proc/<PID>/exe` | Real binary behind a process (detects renamed/deleted binaries) |
| `systemctl list-units --type=service --state=running` | Running services |
| `systemctl status ssh` | Service state and recent logs |
| `sudo systemctl disable --now telnet.socket` 🔒 | Stop and disable an insecure service |
| `crontab -l` / `ls -la /etc/cron.*` | Scheduled tasks |

---

## 6. Network Sockets: ss / netstat

```bash
ss -tulnp           # TCP+UDP, listening, numeric, with process (needs sudo for all PIDs)
ss -tanp state established
ss -s               # summary statistics
netstat -tulnp      # legacy equivalent (package: net-tools)
ip -br addr         # brief interface/IP list
ip route            # routing table
cat /etc/resolv.conf
```

**Sample (lab VM):**

```text
$ sudo ss -tulnp
Netid State  Recv-Q Send-Q Local Address:Port  Peer Address:Port Process
udp   UNCONN 0      0            0.0.0.0:68         0.0.0.0:*     users:(("dhclient",pid=612,fd=6))
tcp   LISTEN 0      128          0.0.0.0:22         0.0.0.0:*     users:(("sshd",pid=801,fd=3))
tcp   LISTEN 0      80         127.0.0.1:3306       0.0.0.0:*     users:(("mysqld",pid=944,fd=21))
tcp   LISTEN 0      511                *:80               *:*     users:(("apache2",pid=1020,fd=4))
```

> 🔎 **Read it like an auditor:** `0.0.0.0` / `*` means the service listens on every interface. `127.0.0.1` means it's local only. MySQL bound to localhost is good. If it were bound to `0.0.0.0:3306`, that would be a finding.

---

## 7. Basic Privilege Auditing

| Check | Command |
|-------|---------|
| Kernel & OS | `uname -a; cat /etc/os-release` |
| Sudo rights | `sudo -l` |
| SUID/SGID binaries | `find / -perm /6000 -type f 2>/dev/null` |
| File capabilities | `getcap -r / 2>/dev/null` |
| World-writable files | `find / -xdev -type f -perm -0002 2>/dev/null` |
| World-writable dirs without sticky bit | `find / -xdev -type d -perm -0002 ! -perm -1000 2>/dev/null` |
| Files with no owner | `find / -xdev \( -nouser -o -nogroup \) 2>/dev/null` |
| Writable `PATH` entries | `echo $PATH \| tr ':' '\n' \| xargs -I{} sh -c 'test -w {} && echo "writable: {}"'` |
| Root cron jobs | `cat /etc/crontab; ls -la /etc/cron.d` |
| Readable shadow? | `ls -l /etc/shadow` |
| SSH config | `grep -Ei '^(PermitRootLogin\|PasswordAuthentication)' /etc/ssh/sshd_config` |
| Docker/LXD group (root-equivalent) | `id \| grep -E 'docker\|lxd'` |

👉 Most of these checks are automated in [`audit-script.sh`](audit-script.sh).

---

## 8. Logs & Forensics Quick Hits

```bash
sudo tail -f /var/log/auth.log                         # live authentication log
sudo grep "Failed password" /var/log/auth.log | wc -l  # brute-force indicator
sudo journalctl -u ssh --since "1 hour ago"
sudo journalctl -p err -b                              # errors since boot
last -a | head                                         # recent logins with source host
sudo lastb | head                                      # failed logins 🔒
history | tail -n 50
```

---

<sub>Part of Module 02 — Codomax Digital Solutions Cybersecurity & Ethical Hacking Virtual Internship. Educational use only.</sub>
