#!/usr/bin/env bash
# =============================================================================
#  audit-script.sh — Basic Local Linux Security & System Enumeration
# -----------------------------------------------------------------------------
#  Module 02 · Codomax Digital Solutions — Cybersecurity & Ethical Hacking
#
#  PURPOSE
#    Read-only checks of the LOCAL host's security posture:
#      1. OS / kernel / host information
#      2. Current user, groups and sudo privileges
#      3. Listening network ports and owning processes
#      4. World-writable files and directories
#      5. SUID / SGID binaries (compared against a common-baseline list)
#      6. Quick hygiene checks (UID 0 accounts, shadow perms, SSH config)
#
#  SAFETY
#    * Makes NO changes to the system. It only reads and reports.
#    * Run it only on machines you own or are explicitly authorised to audit.
#    * Works as a normal user; run with sudo for fuller results.
#
#  USAGE
#    chmod +x audit-script.sh
#    ./audit-script.sh                 # coloured output to terminal
#    ./audit-script.sh --no-color > audit-$(hostname).txt
#    sudo ./audit-script.sh            # more complete results
# =============================================================================

set -o nounset
set -o pipefail
# Not using `set -e`: many checks are expected to return non-zero (e.g. grep
# with no matches) and the script should carry on.

# ----------------------------- Configuration ---------------------------------
readonly SCRIPT_VERSION="1.0.0"
readonly MAX_RESULTS=50            # cap long listings so output stays readable
# Pseudo/virtual filesystems that only add noise to find(1).
readonly PRUNE_PATHS=(/proc /sys /dev /run /snap /var/lib/docker)

# Common, expected SUID/SGID binaries on Debian/Ubuntu/Kali/RHEL. Anything
# NOT matching these basenames is flagged for manual review.
readonly KNOWN_SUID=(
  passwd chsh chfn gpasswd newgrp su sudo sudoedit mount umount pkexec
  ping ping6 fusermount fusermount3 ntfs-3g pppd at crontab ssh-agent
  ssh-keysign dbus-daemon-launch-helper polkit-agent-helper-1 Xorg.wrap
  chage expiry unix_chkpwd wall write bsd-write mlocate plocate dotlockfile
  pam_extrausers_chkpwd snap-confine vmware-user-suid-wrapper staprun
  chrome-sandbox utempter
)

# ------------------------------- Colours -------------------------------------
if [[ "${1:-}" == "--no-color" || ! -t 1 ]]; then
  RED="" GRN="" YLW="" BLU="" BLD="" RST=""
else
  RED=$'\e[31m' GRN=$'\e[32m' YLW=$'\e[33m' BLU=$'\e[34m' BLD=$'\e[1m' RST=$'\e[0m'
fi

# ------------------------------- Helpers -------------------------------------
section() { printf '\n%s%s==[ %s ]%s\n' "$BLD" "$BLU" "$1" "$RST"; }
info()    { printf '  %s[*]%s %s\n' "$BLU" "$RST" "$1"; }
ok()      { printf '  %s[+]%s %s\n' "$GRN" "$RST" "$1"; }
warn()    { printf '  %s[!]%s %s\n' "$YLW" "$RST" "$1"; }
crit()    { printf '  %s[x]%s %s\n' "$RED" "$RST" "$1"; }
have()    { command -v "$1" >/dev/null 2>&1; }

# Build a find(1) prune expression from PRUNE_PATHS so find stays on real files.
prune_expr() {
  local expr=() p
  for p in "${PRUNE_PATHS[@]}"; do
    expr+=( -path "$p" -prune -o )
  done
  printf '%s\0' "${expr[@]}"
}
mapfile -d '' PRUNE < <(prune_expr)

is_root() { [[ "$(id -u)" -eq 0 ]]; }

# --------------------------------- Banner ------------------------------------
banner() {
  cat <<EOF
${BLD}=====================================================================
  Local Linux Security Audit  v${SCRIPT_VERSION}
  Host: $(hostname)   User: $(id -un)   Date: $(date '+%Y-%m-%d %H:%M:%S %Z')
=====================================================================${RST}
EOF
  if ! is_root; then
    warn "Running without root. Some results (sudo rules, other users' processes) may be incomplete."
  fi
}

# ------------------------------ 1. OS info -----------------------------------
check_system() {
  section "1. System Information"
  if [[ -r /etc/os-release ]]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    info "OS            : ${PRETTY_NAME:-unknown}"
  fi
  info "Kernel        : $(uname -srm)"
  info "Hostname      : $(hostname)"
  info "Uptime        : $(uptime -p 2>/dev/null || uptime)"
  if have ip; then
    info "IPv4 addresses:"
    ip -4 -br addr show 2>/dev/null | sed 's/^/        /'
  fi
  if [[ -r /proc/sys/kernel/randomize_va_space ]]; then
    local aslr; aslr=$(cat /proc/sys/kernel/randomize_va_space)
    if [[ "$aslr" == "2" ]]; then ok "ASLR fully enabled (randomize_va_space=2)"
    else warn "ASLR not fully enabled (randomize_va_space=$aslr)"; fi
  fi
}

# --------------------------- 2. User & privileges ----------------------------
check_user() {
  section "2. Current User & Privileges"
  info "Identity      : $(id)"

  # Membership in groups that are effectively root-equivalent.
  local g
  for g in sudo wheel admin docker lxd disk adm shadow; do
    if id -nG | tr ' ' '\n' | grep -qx "$g"; then
      case "$g" in
        docker|lxd|disk) crit "Member of '$g' (root-equivalent group)" ;;
        sudo|wheel|admin) warn "Member of '$g' (may sudo)" ;;
        *) info "Member of '$g' (can read sensitive logs/files)" ;;
      esac
    fi
  done

  # Non-interactive sudo check (-n): never prompts for a password.
  if have sudo; then
    local sudo_out
    if sudo_out=$(sudo -n -l 2>/dev/null); then
      warn "sudo rules available without a password prompt:"
      printf '%s\n' "$sudo_out" | sed 's/^/        /'
      if grep -q 'NOPASSWD' <<<"$sudo_out"; then
        crit "NOPASSWD sudo entries found. Review them carefully."
      fi
    else
      info "sudo -l needs a password (or no rights). Run 'sudo -l' manually to review."
    fi
  fi

  # Accounts with UID 0 other than root.
  local uid0
  uid0=$(awk -F: '$3==0 && $1!="root"{print $1}' /etc/passwd)
  if [[ -n "$uid0" ]]; then crit "Non-root accounts with UID 0: $uid0"
  else ok "Only 'root' has UID 0"; fi

  # Interactive login accounts.
  info "Accounts with an interactive shell:"
  grep -Ev '(/nologin|/false|/sync|/shutdown|/halt)$' /etc/passwd | cut -d: -f1,7 | sed 's/^/        /'
}

# --------------------------- 3. Listening ports ------------------------------
check_ports() {
  section "3. Listening Network Ports"
  if have ss; then
    ss -tulnp 2>/dev/null | sed 's/^/    /'
  elif have netstat; then
    netstat -tulnp 2>/dev/null | sed 's/^/    /'
  else
    warn "Neither ss nor netstat available."
    return
  fi

  have ss || return   # the checks below rely on ss output

  # Flag services exposed on all interfaces (0.0.0.0, [::] or *).
  local exposed
  exposed=$(ss -tuln 2>/dev/null | awk 'NR>1 && $1=="tcp" && $5 ~ /^(0\.0\.0\.0|\[::\]|\*):/ {print $5}' | sort -u)
  if [[ -n "$exposed" ]]; then
    warn "TCP services listening on ALL interfaces (check they are needed):"
    printf '        %s\n' $exposed
  else
    ok "No TCP services bound to all interfaces"
  fi

  # Classic insecure cleartext protocols.
  local port
  for port in 21 23 69 111 512 513 514 2049; do
    if ss -tuln 2>/dev/null | awk '{print $5}' | grep -Eq "[:.]${port}\$"; then
      crit "Legacy/cleartext service listening on port $port"
    fi
  done
}

# ------------------------- 4. World-writable items ---------------------------
check_world_writable() {
  section "4. World-Writable Files & Directories"

  info "World-writable FILES (excluding /proc, /sys, /dev, /run; first $MAX_RESULTS):"
  local files
  files=$(find / "${PRUNE[@]}" -xdev -type f -perm -0002 -print 2>/dev/null | head -n "$MAX_RESULTS")
  if [[ -n "$files" ]]; then
    printf '%s\n' "$files" | sed 's/^/        /'
    warn "Any user can modify the files above."
  else
    ok "No world-writable regular files found"
  fi

  info "World-writable DIRECTORIES WITHOUT sticky bit (first $MAX_RESULTS):"
  local dirs
  dirs=$(find / "${PRUNE[@]}" -xdev -type d -perm -0002 ! -perm -1000 -print 2>/dev/null | head -n "$MAX_RESULTS")
  if [[ -n "$dirs" ]]; then
    printf '%s\n' "$dirs" | sed 's/^/        /'
    crit "Any user can delete/replace other users' files in the directories above."
  else
    ok "All world-writable directories have the sticky bit"
  fi

  # Writable directories in PATH enable binary hijacking. Only meaningful for
  # non-root users (root can write everywhere anyway).
  if ! is_root; then
    local d
    IFS=':' read -ra path_dirs <<<"$PATH"
    for d in "${path_dirs[@]}"; do
      [[ -d "$d" && -w "$d" && "$d" != "$HOME"* ]] && crit "Writable directory in PATH: $d"
    done
  else
    info "Skipping writable-PATH check (running as root). Re-run as a normal user."
  fi
}

# --------------------------- 5. SUID / SGID ----------------------------------
check_suid() {
  section "5. SUID / SGID Binaries"
  local list
  list=$(find / "${PRUNE[@]}" -xdev -type f \( -perm -4000 -o -perm -2000 \) -print 2>/dev/null | sort)

  if [[ -z "$list" ]]; then
    ok "No SUID/SGID files found"
    return
  fi

  local f base unusual=0 known
  while IFS= read -r f; do
    base=$(basename "$f")
    known=0
    for k in "${KNOWN_SUID[@]}"; do
      [[ "$base" == "$k" ]] && { known=1; break; }
    done
    if (( known )); then
      printf '        %s\n' "$(ls -l "$f" 2>/dev/null)"
    else
      printf '  %s[?]%s %s\n' "$YLW" "$RST" "$(ls -l "$f" 2>/dev/null)"
      unusual=$((unusual + 1))
    fi
  done <<<"$list"

  if (( unusual > 0 )); then
    warn "$unusual non-baseline SUID/SGID file(s) marked [?]. Check them against GTFOBins."
  else
    ok "All SUID/SGID files match the common baseline"
  fi

  if have getcap; then
    info "Files with Linux capabilities:"
    getcap -r / 2>/dev/null | grep -Ev '^/(proc|sys)' | sed 's/^/        /'
  fi
}

# --------------------------- 6. Quick hygiene --------------------------------
check_hygiene() {
  section "6. Quick Hygiene Checks"

  # /etc/shadow must never be world-readable.
  local perm
  perm=$(stat -c '%a %U:%G' /etc/shadow 2>/dev/null)
  if [[ -r /etc/shadow ]] && ! is_root; then
    crit "/etc/shadow is readable by the current non-root user ($perm)"
  else
    ok "/etc/shadow permissions: ${perm:-unknown}"
  fi

  # SSH daemon configuration.
  local sshd=/etc/ssh/sshd_config
  if [[ -r "$sshd" ]]; then
    local prl pa
    prl=$(grep -Ei '^\s*PermitRootLogin' "$sshd" | awk '{print $2}' | tail -n1)
    pa=$(grep -Ei '^\s*PasswordAuthentication' "$sshd" | awk '{print $2}' | tail -n1)
    [[ "${prl,,}" == "yes" ]] && crit "SSH PermitRootLogin yes" || ok "SSH PermitRootLogin: ${prl:-default (prohibit-password)}"
    [[ "${pa,,}" == "yes" ]] && warn "SSH PasswordAuthentication yes (prefer key-only)" || info "SSH PasswordAuthentication: ${pa:-default}"
  fi

  # Root-owned cron jobs that reference world-writable scripts.
  if [[ -r /etc/crontab ]]; then
    local script
    for script in $(grep -Eo '/[^ ]+\.(sh|py|pl)' /etc/crontab /etc/cron.d/* 2>/dev/null | cut -d: -f2 | sort -u); do
      [[ -w "$script" ]] && crit "Cron script writable by current user: $script"
    done
    ok "Cron scripts reviewed"
  fi
}

# --------------------------------- Main --------------------------------------
main() {
  banner
  check_system
  check_user
  check_ports
  check_world_writable
  check_suid
  check_hygiene
  section "Audit complete"
  info "Legend: ${GRN}[+]${RST} OK  ${BLU}[*]${RST} Info  ${YLW}[!]${RST} Review  ${RED}[x]${RST} High risk"
  info "Save a report with: $0 --no-color > audit-\$(hostname).txt"
}

main "$@"
