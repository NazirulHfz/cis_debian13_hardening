#!/usr/bin/env bash
# =============================================================================
#  cis_debian13.sh  -  CIS Debian Linux 13 Benchmark v1.0.0 (12-16-2025)
#  Audit and remediation for every recommendation (343 items).
#
#  Usage:
#    sudo ./cis_debian13.sh audit      [options]   # read-only check (default)
#    sudo ./cis_debian13.sh remediate  [options]   # check, fix FAILs, re-check
#    ./cis_debian13.sh list                        # list all items
#
#  Options:
#    -l, --level 1|2            CIS level (default 1). Level 2 includes level 1.
#    -p, --profile server|workstation   (default server)
#    -i, --include ID[,ID..]    Only these items (prefix match: -i 5.1 = all of 5.1.x)
#    -x, --exclude ID[,ID..]    Skip these items (prefix match), e.g. site exceptions
#    -c, --config FILE          Bash file that overrides the SITE SETTINGS below
#    -r, --report FILE|DIR      CSV report path (default /var/log/cis-debian13-<mode>-<date>.csv)
#    -e, --evidence FILE|DIR    Also write the current config that proves each PASS item
#        --evidence-all         ...for every item, not only PASS
#    -y, --yes                  Do not ask for confirmation in remediate mode
#    -q, --quiet                Only print the one-line result per item
#
#  Result codes:  PASS | FAIL | FIXED | REBOOT (fixed, effective after reboot)
#                 MANUAL (needs human review / site input) | N/A (not applicable)
#
#  Every file the script changes is first copied to $CIS_BACKUP_DIR.
#  ALWAYS test on a non-production machine first and keep a console session open
#  when hardening SSH, PAM, sudo, and the firewall.
# =============================================================================

# ----------------------------- SITE SETTINGS ---------------------------------
# Override any of these in a file passed with -c, or as environment variables.
: "${CIS_BANNER:=Authorized users only. All activity may be monitored and reported.}"
: "${CIS_LOGGING:=journald}"              # journald | rsyslog  (CIS: implement only one)
: "${CIS_TIME_DAEMON:=auto}"              # auto | timesyncd | chrony
: "${CIS_NTP_SERVERS:=time.nist.gov}"     # space separated
: "${CIS_NTP_FALLBACK:=time-a-g.nist.gov time-b-g.nist.gov time-c-g.nist.gov}"
: "${CIS_SERVICE_ACTION:=mask}"           # mask | purge  (for 2.1.x server services)
: "${CIS_SSH_ALLOW_GROUPS:=}"             # 5.1.4 e.g. "sshusers"  (empty = manual)
: "${CIS_SSH_ALLOW_USERS:=}"              # 5.1.4 e.g. "alice bob" (empty = manual)
: "${CIS_SSH_FORCE_NO_ROOT:=no}"          # yes = set PermitRootLogin no even if no sudo user found
: "${CIS_UFW_ALLOW_IN:=22/tcp}"           # opened BEFORE ufw is enabled (keeps SSH reachable)
: "${CIS_UFW_ALLOW_OUT:=53 80/tcp 443/tcp 123/udp}"  # used for 4.1.4 (deny outgoing, L2)
: "${CIS_SU_GROUP:=sugroup}"              # 5.2.7 empty group allowed to use su
: "${CIS_SUDO_LOGFILE:=/var/log/sudo.log}"
: "${CIS_SUDO_TIMEOUT:=15}"
: "${CIS_FAILLOCK_DENY:=5}"
: "${CIS_FAILLOCK_UNLOCK:=900}"
: "${CIS_PW_MINLEN:=14}"
: "${CIS_PW_DIFOK:=2}"
: "${CIS_PW_MINCLASS:=3}"
: "${CIS_PW_MAXREPEAT:=3}"
: "${CIS_PW_MAXSEQUENCE:=3}"
: "${CIS_PW_REMEMBER:=24}"
: "${CIS_PASS_MAX_DAYS:=365}"
: "${CIS_PASS_MIN_DAYS:=1}"
: "${CIS_PASS_WARN_AGE:=7}"
: "${CIS_INACTIVE_DAYS:=45}"
: "${CIS_ENCRYPT_METHOD:=YESCRYPT}"       # YESCRYPT | SHA512
: "${CIS_TMOUT:=900}"
: "${CIS_UMASK:=027}"
: "${CIS_GRUB_USER:=}"                    # 1.4.1 superuser name (empty = manual)
: "${CIS_GRUB_PBKDF2_HASH:=}"             # 1.4.1 output of: grub-mkpasswd-pbkdf2 --iteration-count=600000 --salt=64
: "${CIS_GRUB_UNRESTRICTED:=yes}"         # yes = normal boot needs no password, only editing does
: "${CIS_AUDIT_MAX_LOG_FILE:=8}"          # MB
: "${CIS_AUDIT_DISK_FULL_ACTION:=halt}"   # halt | single
: "${CIS_AUDIT_DISK_ERROR_ACTION:=halt}"  # syslog | single | halt
: "${CIS_AUDIT_SPACE_LEFT_ACTION:=email}" # email | exec | single | halt
: "${CIS_AUDIT_ADMIN_SPACE_LEFT_ACTION:=single}" # single | halt
: "${CIS_AUDIT_BACKLOG:=8192}"
: "${CIS_JOURNAL_UPLOAD_URL:=}"           # 6.1.1.2.x e.g. https://logs.example.com:19532 (empty = manual)
: "${CIS_JOURNAL_UPLOAD_KEY:=/etc/ssl/private/journal-upload.pem}"
: "${CIS_JOURNAL_UPLOAD_CERT:=/etc/ssl/certs/journal-upload.pem}"
: "${CIS_JOURNAL_UPLOAD_CA:=/etc/ssl/ca/trusted.pem}"
: "${CIS_RSYSLOG_REMOTE:=}"               # 6.1.2.6 host[:port] (empty = manual)
: "${CIS_RSYSLOG_CA:=}"                   # 6.1.2.10/11 CA file for gtls (empty = manual)
: "${CIS_APPLY_UPDATES:=no}"              # 1.2.2.1 yes = apt-get upgrade during remediation
: "${CIS_AIDE_INIT:=yes}"                 # 6.3.1 run aideinit (can take a long time)
: "${CIS_BACKUP_DIR:=/var/backups/cis-debian13-$(date +%Y%m%d-%H%M%S)}"
# -----------------------------------------------------------------------------

export LC_ALL=C
export DEBIAN_FRONTEND=noninteractive
VERSION="1.0.0-cis-debian13"
MODE="audit"; LEVEL=1; PROFILE="server"; INCLUDE=""; EXCLUDE=""; REPORT=""; ASSUME_YES=0; QUIET=0; EVIDENCE=""; EVIDENCE_ALL=0

# ------------------------------- registry ------------------------------------
declare -a R_ID=() R_PROF=() R_TYPE=() R_TITLE=() R_AUD=() R_REM=() R_ARGS=()
# reg ID "L1S L1W" A|M "Title" audit_fn remediation_fn [args...]
reg() {
  local id="$1" prof="$2" type="$3" title="$4" aud="$5" rem="$6"; shift 6
  R_ID+=("$id"); R_PROF+=("$prof"); R_TYPE+=("$type"); R_TITLE+=("$title")
  R_AUD+=("$aud"); R_REM+=("$rem")
  local q=""; local a; for a in "$@"; do q+="$(printf '%q ' "$a")"; done
  R_ARGS+=("$q")
}

# ------------------------------- output --------------------------------------
if [ -t 1 ]; then C_G=$'\e[32m'; C_R=$'\e[31m'; C_Y=$'\e[33m'; C_B=$'\e[36m'; C_0=$'\e[0m'; else C_G=""; C_R=""; C_Y=""; C_B=""; C_0=""; fi
DETAIL=()
out()  { DETAIL+=("$*"); }
info() { printf '%s\n' "${C_B}[*]${C_0} $*"; }
warn() { printf '%s\n' "${C_Y}[!]${C_0} $*" >&2; }
die()  { printf '%s\n' "${C_R}[x]${C_0} $*" >&2; exit 1; }
# audit return codes
PASS=0; FAIL=1; MANUAL=2; NA=3
# remediation return codes: 0 done, 2 manual, 4 done-needs-reboot

# ------------------------------- backups -------------------------------------
declare -A BACKED=()
bk() {  # bk FILE...  copy once per run into backup dir, preserving path
  local f; for f in "$@"; do
    [ -e "$f" ] || continue; [ -n "${BACKED[$f]:-}" ] && continue
    mkdir -p "$CIS_BACKUP_DIR$(dirname "$f")" && cp -a "$f" "$CIS_BACKUP_DIR$f" 2>/dev/null
    BACKED[$f]=1
  done
}

# ------------------------------- generic helpers -----------------------------
has()      { command -v "$1" >/dev/null 2>&1; }
pkg_ok()   { dpkg-query -W -f='${db:Status-Status}' "$1" 2>/dev/null | grep -q '^installed$'; }
any_pkg()  { local p; for p in "$@"; do pkg_ok "$p" && return 0; done; return 1; }
apt_inst() { apt-get install -y -q "$@" >/dev/null 2>&1 || { apt-get update -q >/dev/null 2>&1; apt-get install -y -q "$@" >/dev/null 2>&1; }; }
apt_purge(){ apt-get purge -y -q "$@" >/dev/null 2>&1; }
uid_min()  { awk '/^\s*UID_MIN/{print $2}' /etc/login.defs 2>/dev/null | tail -1 | grep -E '^[0-9]+$' || echo 1000; }
valid_shells_re() { echo "^($(awk -F/ '$NF != "nologin" {print}' /etc/shells 2>/dev/null | sed -rn '/^\//{s,/,\\\\/,g;p}' | paste -s -d '|' -))$"; }
ensure_dir() { [ -d "$1" ] || mkdir -p "$1"; }

# set_kv FILE KEY VALUE [SEP]   -> "KEY<SEP>VALUE"; replaces active or commented line, else appends
set_kv() {
  local f="$1" k="$2" v="$3" sep="${4:- = }"
  ensure_dir "$(dirname "$f")"; [ -f "$f" ] && bk "$f"; touch "$f"
  local ke; ke="$(printf '%s' "$k" | sed 's/[]\/$*.^[]/\\&/g')"
  if grep -Pq "^\s*${ke}\s*(=|\s)" "$f"; then
    sed -ri "0,/^\s*${ke}\s*(=|\s).*/s//${ke}${sep//\//\\/}${v//\//\\/}/" "$f"
    # comment any later duplicates
    awk -v k="$k" 'BEGIN{n=0} { t=$0; sub(/^[ \t]+/,"",t); split(t,a,/[ \t=]/); if (a[1]==k) { n++; if (n>1) { print "# " $0; next } } print }' "$f" > "$f.cis.tmp" && cat "$f.cis.tmp" > "$f" && rm -f "$f.cis.tmp"
  elif grep -Pq "^\s*#\s*${ke}\s*(=|\s|$)" "$f"; then
    sed -ri "0,/^\s*#\s*${ke}\s*(=|\s|$).*/s//${ke}${sep//\//\\/}${v//\//\\/}/" "$f"
  else
    printf '%s%s%s\n' "$k" "$sep" "$v" >> "$f"
  fi
}
# set_flag FILE WORD  -> ensures a bare keyword line (e.g. even_deny_root)
set_flag() { local f="$1" w="$2"; ensure_dir "$(dirname "$f")"; [ -f "$f" ] && bk "$f"; touch "$f"
  grep -Pq "^\s*${w}\b" "$f" && return 0
  if grep -Pq "^\s*#\s*${w}\b" "$f"; then sed -ri "0,/^\s*#\s*${w}\b/s//${w}/" "$f"; else printf '%s\n' "$w" >> "$f"; fi; }
# get_kv FILE KEY -> last active value of KEY (= or space separated)
get_kv() { awk -v k="$2" '{ t=$0; sub(/^[ \t]+/,"",t); if (t ~ /^#/) next; n=index(t,"="); if (n>0) { kk=substr(t,1,n-1); vv=substr(t,n+1) } else { split(t,a,/[ \t]+/); kk=a[1]; vv=substr(t,length(a[1])+1) } gsub(/[ \t]+$/,"",kk); gsub(/^[ \t]+|[ \t]+$/,"",vv); if (kk==k) v=vv } END { if (v!="") print v }' "$1" 2>/dev/null; }

# systemd config value: last occurrence across main file + drop-ins
sd_val() {  # sd_val systemd/journald.conf Key
  systemd-analyze cat-config "$1" 2>/dev/null | awk -v k="$2" -F= '$0 !~ /^\s*#/ && $1 ~ "^[ \t]*"k"[ \t]*$" { v=$2 } END { gsub(/^[ \t]+|[ \t]+$/,"",v); print v }'
}
# sd_set DIR/FILE SECTION KEY VALUE  (drop-in)
sd_set() {
  local f="$1" sec="$2" k="$3" v="$4"; ensure_dir "$(dirname "$f")"; [ -f "$f" ] && bk "$f"
  [ -f "$f" ] || printf '[%s]\n' "$sec" > "$f"
  grep -q "^\[$sec\]" "$f" || printf '\n[%s]\n' "$sec" >> "$f"
  if grep -Pq "^\s*$k\s*=" "$f"; then sed -ri "s|^\s*$k\s*=.*|$k=$v|" "$f"
  else sed -i "/^\[$sec\]/a $k=$v" "$f"; fi
}
# comment out KEY= lines in a set of systemd conf files that do not equal VALUE
sd_comment_others() { # dir key value
  local f; for f in "$1"/*.conf; do [ -f "$f" ] || continue
    case "$f" in */60-cis*.conf) continue;; esac
    if grep -Pq "^\s*$2\s*=" "$f" && ! grep -Pq "^\s*$2\s*=\s*$3\s*$" "$f"; then bk "$f"; sed -ri "/^\s*$2\s*=/s/^/# /" "$f"; fi
  done
}

# ------------------------------- file permissions ----------------------------
# a_perm PATH MAXMODE OWNER_RE GROUP_RE [missing_ok=1]
a_perm() {
  local p="$1" max="$2" ore="$3" gre="$4" mok="${5:-1}" rc=$PASS
  if [ ! -e "$p" ]; then
    if [ "$mok" = 1 ]; then out "$p does not exist"; return $PASS; else out "$p does not exist"; return $FAIL; fi
  fi
  local m u g; read -r m u g < <(stat -Lc '%a %U %G' "$p")
  if (( (8#$m & ~8#$max) & 8#7777 )); then out "$p mode $m (should be $max or more restrictive)"; rc=$FAIL; fi
  [[ "$u" =~ ^($ore)$ ]] || { out "$p owner $u (should be ${ore//|/ or })"; rc=$FAIL; }
  [[ "$g" =~ ^($gre)$ ]] || { out "$p group $g (should be ${gre//|/ or })"; rc=$FAIL; }
  [ $rc = $PASS ] && out "$p mode $m owner $u:$g"
  return $rc
}
# r_perm PATH MAXMODE OWNER_RE GROUP_RE
r_perm() {
  local p="$1" max="$2" ore="$3" gre="$4"
  [ -e "$p" ] || return 0
  local m u g; read -r m u g < <(stat -Lc '%a %U %G' "$p")
  (( (8#$m & ~8#$max) & 8#7777 )) && chmod "$(printf '%o' $(( 8#$m & 8#$max )))" "$(readlink -e "$p")"
  [[ "$u" =~ ^($ore)$ ]] || chown "${ore%%|*}" "$(readlink -e "$p")"
  [[ "$g" =~ ^($gre)$ ]] || chgrp "${gre%%|*}" "$(readlink -e "$p")"
  return 0
}

# ------------------------------- kernel modules ------------------------------
kmod_available() { # prints path if module file exists for any installed kernel
  local m="$1" re; re="$(sed 's/[-_]/[-_]/g' <<< "$m")"
  find /usr/lib/modules/ /lib/modules/ -type f -regextype posix-extended -regex ".*/${re}\.ko(\.(xz|zst|gz))?" -print -quit 2>/dev/null
}
a_kmod() {
  local m="$1" re rc=$PASS; re="$(sed 's/[-_]/[-_]/g' <<< "$m")"
  if [ -z "$(kmod_available "$m")" ]; then
    if grep -Pqs "/${re}\.ko" /lib/modules/"$(uname -r)"/modules.builtin; then out "$m is built into the kernel (not a loadable module) - considered passing"; else out "$m module is not available on the system"; fi
    return $PASS
  fi
  if lsmod | awk '{print $1}' | grep -Pqx "$re"; then out "$m is currently loaded"; rc=$FAIL; else out "$m is not loaded"; fi
  local cfg; cfg="$(modprobe --showconfig 2>/dev/null)"
  if grep -Pq "^\s*install\s+${re}\s+(/usr)?/bin/(false|true)\b" <<< "$cfg"; then out "$m install is set to /bin/false"; else out "$m is loadable (no 'install $m /bin/false')"; rc=$FAIL; fi
  if grep -Pq "^\s*blacklist\s+${re}\b" <<< "$cfg"; then out "$m is blacklisted"; else out "$m is not blacklisted"; rc=$FAIL; fi
  return $rc
}
r_kmod() {
  local m="$1" f="/etc/modprobe.d/60-cis-$1.conf"; bk "$f"
  printf '%s\n' "# CIS: disable $m" "install $m /bin/false" "blacklist $m" > "$f"
  modprobe -r "$m" 2>/dev/null; rmmod "$m" 2>/dev/null
  lsmod | awk '{print $1}' | grep -Pqx "$(sed 's/[-_]/[-_]/g' <<< "$m")" && { out "$m is in use and could not be unloaded; it will not load after reboot"; return 4; }
  return 0
}

# ------------------------------- mounts --------------------------------------
a_mount_sep() { if findmnt -kn "$1" >/dev/null 2>&1; then out "$1 is mounted: $(findmnt -kn -o SOURCE,FSTYPE "$1" | head -1)"; return $PASS; fi; out "$1 is not a separate partition/mount"; return $FAIL; }
r_mount_sep() {
  if [ "$1" = /tmp ]; then
    systemctl unmask tmp.mount >/dev/null 2>&1; systemctl enable tmp.mount >/dev/null 2>&1 && { out "tmp.mount unmasked and enabled; /tmp will be tmpfs after reboot"; return 4; }
  fi
  out "Create a separate partition/LV for $1 and add it to /etc/fstab (cannot be automated safely)"; return 2
}
a_mount_opt() {
  local mp="$1" opt="$2"
  findmnt -kn "$mp" >/dev/null 2>&1 || { out "$mp is not a separate partition - not applicable"; return $NA; }
  if findmnt -kn -o OPTIONS "$mp" | head -1 | tr ',' '\n' | grep -qx "$opt"; then out "$opt is set on $mp"; return $PASS; fi
  out "$opt is NOT set on $mp (current: $(findmnt -kn -o OPTIONS "$mp" | head -1))"; return $FAIL
}
r_mount_opt() {
  local mp="$1" opt="$2"
  if awk -v m="$mp" '$1 !~ /^#/ && $2==m {f=1} END{exit !f}' /etc/fstab; then
    bk /etc/fstab
    awk -v m="$mp" -v o="$opt" 'BEGIN{OFS="\t"} $1 !~ /^#/ && $2==m { n=split($4,a,","); h=0; for(i=1;i<=n;i++) if(a[i]==o) h=1; if(!h) $4=$4","o } {print}' /etc/fstab > /etc/fstab.cis.tmp && cat /etc/fstab.cis.tmp > /etc/fstab && rm -f /etc/fstab.cis.tmp
    systemctl daemon-reload >/dev/null 2>&1
    mount -o remount "$mp" 2>/dev/null || mount -o "remount,$opt" "$mp" 2>/dev/null
    return 0
  fi
  if [ "$mp" = /tmp ] && systemctl is-active -q tmp.mount 2>/dev/null; then
    local d=/etc/systemd/system/tmp.mount.d f=/etc/systemd/system/tmp.mount.d/60-cis.conf; ensure_dir "$d"; bk "$f"
    local cur; cur="$(systemctl show -p Options --value tmp.mount 2>/dev/null)"; [ -z "$cur" ] && cur="mode=1777,strictatime,size=50%,nr_inodes=1m"
    local o; for o in nodev nosuid noexec; do grep -qw "$o" <<< "$cur" || cur="$cur,$o"; done
    printf '%s\n' "[Mount]" "Options=${cur//%/%%}" > "$f"
    systemctl daemon-reload; mount -o "remount,nodev,nosuid,noexec" /tmp 2>/dev/null
    return 0
  fi
  if [ "$mp" = /dev/shm ]; then
    bk /etc/fstab; printf '%s\n' "tmpfs	/dev/shm	tmpfs	defaults,rw,nosuid,nodev,noexec,relatime	0 0" >> /etc/fstab
    systemctl daemon-reload >/dev/null 2>&1; mount -o remount /dev/shm 2>/dev/null; return 0
  fi
  out "No /etc/fstab entry for $mp; add '$opt' to its mount options manually"; return 2
}

# ------------------------------- sysctl --------------------------------------
SYSCTL_FILE=/etc/sysctl.d/60-cis.conf
sysctl_files() { # ordered list of files systemd-sysctl reads, + ufw's sysctl file
  local sd; sd="$(readlink -e /lib/systemd/systemd-sysctl || readlink -e /usr/lib/systemd/systemd-sysctl)"
  [ -n "$sd" ] && "$sd" --cat-config 2>/dev/null | grep -Po '^#\s*\/[^#\s]+\.conf\b' | sed 's/^#\s*//'
  [ -f /etc/sysctl.conf ] && echo /etc/sysctl.conf
  local u; u="$([ -f /etc/default/ufw ] && awk -F= '/^\s*IPT_SYSCTL=/{print $2}' /etc/default/ufw)"; [ -f "$u" ] && echo "$u"
}
ipv6_disabled() { [ "$(cat /sys/module/ipv6/parameters/disable 2>/dev/null)" = 1 ] || [ "$(sysctl -n net.ipv6.conf.all.disable_ipv6 2>/dev/null)" = 1 ] && [ "$(sysctl -n net.ipv6.conf.default.disable_ipv6 2>/dev/null)" = 1 ]; }
a_sysctl() { # key value_regex
  local k="$1" v="$2" rc=$PASS cur
  if [[ "$k" == net.ipv6.* ]] && ipv6_disabled; then out "IPv6 is disabled on this system - passing"; return $PASS; fi
  if ! cur="$(sysctl -n "$k" 2>/dev/null)"; then out "$k is not available in this kernel"; return $NA; fi
  if [[ "$cur" =~ ^($v)$ ]]; then out "running: $k = $cur"; else out "running: $k = $cur (should be ${v//|/ or })"; rc=$FAIL; fi
  local kre="${k//./[./]}" f last="" lastf=""
  while IFS= read -r f; do [ -f "$f" ] || continue
    local l; l="$(grep -Ps "^\s*${kre}\s*=" "$f" | tail -1)"; [ -n "$l" ] && { last="$(awk -F= '{gsub(/[ \t]/,"",$2); print $2}' <<< "$l")"; lastf="$f"; }
  done < <(sysctl_files | awk '!s[$0]++')
  if [ -z "$last" ]; then out "$k is not set in any sysctl configuration file"; rc=$FAIL
  elif [[ "$last" =~ ^($v)$ ]]; then out "configured: $k = $last in $lastf"
  else out "configured: $k = $last in $lastf (should be ${v//|/ or })"; rc=$FAIL; fi
  return $rc
}
r_sysctl() { # key value_regex set_value
  local k="$1" re="$2" val="$3" kre="${1//./[./]}" f
  sysctl -n "$k" >/dev/null 2>&1 || { out "$k not available in this kernel"; return 2; }
  while IFS= read -r f; do [ -f "$f" ] || continue; [ "$f" = "$SYSCTL_FILE" ] && continue
    case "$f" in /usr/lib/*|/lib/*) continue;; esac
    if grep -Ps "^\s*${kre}\s*=" "$f" | grep -Pvq "^\s*${kre}\s*=\s*(${re})\s*$"; then bk "$f"; sed -ri "/^\s*${kre}\s*=/s/^/# /" "$f"; fi
  done < <(sysctl_files | awk '!s[$0]++')
  bk "$SYSCTL_FILE"; touch "$SYSCTL_FILE"
  if grep -Pq "^\s*${kre}\s*=" "$SYSCTL_FILE"; then sed -ri "s|^\s*${kre}\s*=.*|$k = $val|" "$SYSCTL_FILE"; else printf '%s\n' "$k = $val" >> "$SYSCTL_FILE"; fi
  # files in /usr/lib that set a bad value and are not overridden by name
  sysctl -w "$k=$val" >/dev/null 2>&1
  [[ "$k" == net.ipv4.* || "$k" == net.ipv6.* ]] && sysctl -w "${k%%.conf.*}.route.flush=1" >/dev/null 2>&1
  return 0
}

# ------------------------------- packages / services -------------------------
a_pkg_present() { local p; for p in "$@"; do pkg_ok "$p" || { out "$p is not installed"; return $FAIL; }; done; out "$* installed"; return $PASS; }
r_pkg_present() { apt_inst "$@"; }
a_pkg_absent() { local p rc=$PASS; for p in "$@"; do if pkg_ok "$p"; then out "$p is installed"; rc=$FAIL; fi; done; [ $rc = $PASS ] && out "$* not installed"; return $rc; }
r_pkg_absent() { local p l=(); for p in "$@"; do pkg_ok "$p" && l+=("$p"); done; [ ${#l[@]} -gt 0 ] && apt_purge "${l[@]}"; return 0; }
# a_svc_off "pkg1 pkg2" "unit1 unit2"
a_svc_off() {
  local pk="$1" un="$2" p u rc=$PASS inst=0
  for p in $pk; do pkg_ok "$p" && inst=1; done
  [ $inst = 0 ] && { out "packages not installed: $pk"; return $PASS; }
  for u in $un; do
    systemctl is-enabled "$u" 2>/dev/null | grep -q '^enabled' && { out "$u is enabled"; rc=$FAIL; }
    systemctl is-active "$u" 2>/dev/null | grep -q '^active' && { out "$u is active"; rc=$FAIL; }
  done
  [ $rc = $PASS ] && out "package installed but units are stopped and not enabled: $un"
  return $rc
}
r_svc_off() {
  local pk="$1" un="$2" p l=()
  systemctl stop $un >/dev/null 2>&1
  if [ "$CIS_SERVICE_ACTION" = purge ]; then
    for p in $pk; do pkg_ok "$p" && l+=("$p"); done; [ ${#l[@]} -gt 0 ] && apt_purge "${l[@]}"
  fi
  local u; for u in $un; do systemctl list-unit-files "$u" >/dev/null 2>&1 && systemctl mask "$u" >/dev/null 2>&1; done
  return 0
}
a_svc_on() { local u rc=$PASS; for u in "$@"; do
    systemctl is-enabled "$u" 2>/dev/null | grep -Pq '^(enabled|static|indirect|alias)' || { out "$u is not enabled"; rc=$FAIL; }
    systemctl is-active "$u" 2>/dev/null | grep -q '^active' || { out "$u is not active"; rc=$FAIL; }
  done; [ $rc = $PASS ] && out "$* enabled and active"; return $rc; }
r_svc_on() { local u; for u in "$@"; do systemctl unmask "$u" >/dev/null 2>&1; systemctl --now enable "$u" >/dev/null 2>&1; done; return 0; }

# ------------------------------- run engine ----------------------------------
applies() { # profile string, e.g. "L1S L2W"
  local tok n p want; want="$([ "$PROFILE" = workstation ] && echo W || echo S)"
  for tok in $1; do n="${tok:1:1}"; p="${tok:2:1}"; [ "$p" = "$want" ] && [ "$n" -le "$LEVEL" ] && return 0; done; return 1
}
match_list() { # id list
  local x; IFS=',' read -ra L <<< "$2"; for x in "${L[@]}"; do x="${x// /}"; [ -z "$x" ] && continue; [[ "$1" == "$x" || "$1" == "$x".* ]] && return 0; done; return 1
}
declare -A COUNT=()
CSV_ROWS=()
csvq() { local s="$1"; s="${s//\"/\"\"}"; printf '"%s"' "$s"; }
print_result() { # status id title
  local col; case "$1" in PASS|FIXED) col=$C_G;; FAIL) col=$C_R;; REBOOT|MANUAL) col=$C_Y;; *) col=$C_B;; esac
  printf '%s%-7s%s %-10s %s\n' "$col" "$1" "$C_0" "$2" "$3"
  if [ "$QUIET" = 0 ] && [ "${#DETAIL[@]}" -gt 0 ] && [ "$1" != PASS ] && [ "$1" != N/A ]; then printf '                   - %s\n' "${DETAIL[@]}"; fi
}
run_item() {
  local i="$1" id="${R_ID[$1]}" title="${R_TITLE[$1]}" aud="${R_AUD[$1]}" rem="${R_REM[$1]}" args="${R_ARGS[$1]}" st rc rr
  DETAIL=()
  eval "$aud $args"; rc=$?
  case $rc in 0) st=PASS;; 1) st=FAIL;; 2) st=MANUAL;; *) st=N/A;; esac
  if [ "$MODE" = remediate ] && [ $rc = 1 ] && [ -n "$rem" ] && [ "$rem" != - ]; then
    local pre=("${DETAIL[@]}"); DETAIL=()
    eval "$rem $args"; rr=$?
    local remout=("${DETAIL[@]}"); DETAIL=()
    if [ $rr = 2 ]; then st=MANUAL; DETAIL=("${pre[@]}" "${remout[@]}")
    else
      eval "$aud $args"; rc=$?
      if [ $rc = 0 ]; then st=FIXED; elif [ $rr = 4 ]; then st=REBOOT; elif [ $rc = 2 ]; then st=MANUAL; else st=FAIL; fi
      DETAIL=("${remout[@]}" "${DETAIL[@]}")
    fi
  elif [ "$MODE" = remediate ] && [ $rc = 1 ]; then st=MANUAL; out "no automated remediation - see the reference sheet"
  fi
  COUNT[$st]=$(( ${COUNT[$st]:-0} + 1 ))
  print_result "$st" "$id" "$title"
  if [ -n "$EVIDENCE" ] && { [ "$st" = PASS ] || [ "$st" = FIXED ] || [ "$EVIDENCE_ALL" = 1 ]; }; then collect_evidence "$i" "$st"; fi
  local d; d="$(printf '%s; ' "${DETAIL[@]}")"
  CSV_ROWS+=("$(csvq "$id"),$(csvq "${R_PROF[$i]}"),$(csvq "${R_TYPE[$i]}"),$(csvq "$title"),$(csvq "$st"),$(csvq "${d%; }")")
}

POST_SSHD=0; POST_AUDIT=0; POST_GRUB=0; POST_DCONF=0; POST_JOURNALD=0
post_actions() {
  [ "$MODE" = remediate ] || return 0
  if [ $POST_SSHD = 1 ] && has sshd; then
    if sshd -t 2>/dev/null; then systemctl reload-or-restart ssh >/dev/null 2>&1 && info "sshd configuration reloaded"; else warn "sshd -t failed; sshd was NOT reloaded. Check /etc/ssh/sshd_config"; fi
  fi
  [ $POST_JOURNALD = 1 ] && systemctl reload-or-restart systemd-journald >/dev/null 2>&1
  [ $POST_DCONF = 1 ] && has dconf && dconf update 2>/dev/null
  [ $POST_GRUB = 1 ] && has update-grub && update-grub >/dev/null 2>&1
  if [ $POST_AUDIT = 1 ] && has augenrules; then
    augenrules --load >/dev/null 2>&1
    [[ "$(auditctl -s 2>/dev/null | awk '/^enabled/{print $2}')" == 2 ]] && warn "Audit rules are immutable (-e 2): a reboot is required to load new rules"
  fi
}

# ------------------------------- arguments (parsed before items register so -c overrides apply) ---
usage() { sed -n '2,25p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }
while [ $# -gt 0 ]; do
  case "$1" in
    audit|remediate|list) MODE="$1";;
    -l|--level)   LEVEL="$2"; shift;;
    -p|--profile) PROFILE="$2"; shift;;
    -i|--include) INCLUDE="$2"; shift;;
    -x|--exclude) EXCLUDE="$2"; shift;;
    -c|--config)  [ -f "$2" ] || die "config file $2 not found"; # shellcheck disable=SC1090
                  . "$2"; shift;;
    -r|--report)  REPORT="$2"; shift;;
    -e|--evidence) EVIDENCE="$2"; shift;;
    --evidence-all) EVIDENCE_ALL=1;;
    -y|--yes)     ASSUME_YES=1;;
    -q|--quiet)   QUIET=1;;
    -h|--help)    usage 0;;
    *) warn "unknown argument: $1"; usage 1;;
  esac; shift
done
[[ "$LEVEL" =~ ^[12]$ ]] || die "level must be 1 or 2"
[[ "$PROFILE" =~ ^(server|workstation)$ ]] || die "profile must be server or workstation"

# =============================================================================
# 1 Initial Setup
# =============================================================================
# ---- 1.1.1 Filesystem kernel modules
reg 1.1.1.1  "L1S L1W" A "Ensure cramfs kernel module is not available"        a_kmod r_kmod cramfs
reg 1.1.1.2  "L1S L1W" A "Ensure freevxfs kernel module is not available"      a_kmod r_kmod freevxfs
reg 1.1.1.3  "L1S L1W" A "Ensure hfs kernel module is not available"           a_kmod r_kmod hfs
reg 1.1.1.4  "L1S L1W" A "Ensure hfsplus kernel module is not available"       a_kmod r_kmod hfsplus
reg 1.1.1.5  "L1S L1W" A "Ensure jffs2 kernel module is not available"         a_kmod r_kmod jffs2
reg 1.1.1.6  "L2S L2W" A "Ensure overlay kernel module is not available"       a_kmod r_kmod overlay
reg 1.1.1.7  "L2S L2W" A "Ensure squashfs kernel module is not available"      a_kmod r_kmod squashfs
reg 1.1.1.8  "L2S L2W" A "Ensure udf kernel module is not available"           a_kmod r_kmod udf
reg 1.1.1.9  "L1S L2W" A "Ensure firewire-core kernel module is not available" a_kmod r_kmod firewire-core
reg 1.1.1.10 "L1S L2W" A "Ensure usb-storage kernel module is not available"   a_kmod r_kmod usb-storage

a_1_1_1_11() {
  local fs l=() m
  for m in $(find /usr/lib/modules/"$(uname -r)"/kernel/fs -type f -name '*.ko*' 2>/dev/null | sed -E 's#.*/##; s/\.ko(\..*)?$//' | sort -u); do
    modprobe --showconfig 2>/dev/null | grep -Pq "^\s*install\s+${m//[-_]/[-_]}\s+(/usr)?/bin/(false|true)" || l+=("$m")
  done
  fs="$(findmnt -Dkerno fstype 2>/dev/null | sort -u | paste -sd' ')"
  out "Filesystem types in use: $fs"
  out "Loadable filesystem modules NOT disabled: ${l[*]:-none}"
  out "Review: disable any module above that is not needed (install <mod> /bin/false + blacklist <mod> in /etc/modprobe.d/)"
  return $MANUAL
}
reg 1.1.1.11 "L1S L1W" M "Ensure unused filesystems kernel modules are not available" a_1_1_1_11 -

# ---- 1.1.2 Partitions
reg 1.1.2.1.1 "L1S L1W" A "Ensure /tmp is tmpfs or a separate partition"       a_mount_sep r_mount_sep /tmp
reg 1.1.2.1.2 "L1S L1W" A "Ensure nodev option set on /tmp partition"           a_mount_opt r_mount_opt /tmp nodev
reg 1.1.2.1.3 "L1S L1W" A "Ensure nosuid option set on /tmp partition"          a_mount_opt r_mount_opt /tmp nosuid
reg 1.1.2.1.4 "L1S L1W" A "Ensure noexec option set on /tmp partition"          a_mount_opt r_mount_opt /tmp noexec
reg 1.1.2.2.1 "L1S L1W" A "Ensure /dev/shm is tmpfs or a separate partition"    a_mount_sep r_mount_sep /dev/shm
reg 1.1.2.2.2 "L1S L1W" A "Ensure nodev option set on /dev/shm partition"       a_mount_opt r_mount_opt /dev/shm nodev
reg 1.1.2.2.3 "L1S L1W" A "Ensure nosuid option set on /dev/shm partition"      a_mount_opt r_mount_opt /dev/shm nosuid
reg 1.1.2.2.4 "L1S L1W" A "Ensure noexec option set on /dev/shm partition"      a_mount_opt r_mount_opt /dev/shm noexec
reg 1.1.2.3.1 "L2S L2W" A "Ensure separate partition exists for /home"          a_mount_sep r_mount_sep /home
reg 1.1.2.3.2 "L1S L1W" A "Ensure nodev option set on /home partition"          a_mount_opt r_mount_opt /home nodev
reg 1.1.2.3.3 "L1S L1W" A "Ensure nosuid option set on /home partition"         a_mount_opt r_mount_opt /home nosuid
reg 1.1.2.4.1 "L2S L2W" A "Ensure separate partition exists for /var"           a_mount_sep r_mount_sep /var
reg 1.1.2.4.2 "L1S L1W" A "Ensure nodev option set on /var partition"           a_mount_opt r_mount_opt /var nodev
reg 1.1.2.4.3 "L1S L1W" A "Ensure nosuid option set on /var partition"          a_mount_opt r_mount_opt /var nosuid
reg 1.1.2.5.1 "L2S L2W" A "Ensure separate partition exists for /var/tmp"       a_mount_sep r_mount_sep /var/tmp
reg 1.1.2.5.2 "L1S L1W" A "Ensure nodev option set on /var/tmp partition"       a_mount_opt r_mount_opt /var/tmp nodev
reg 1.1.2.5.3 "L1S L1W" A "Ensure nosuid option set on /var/tmp partition"      a_mount_opt r_mount_opt /var/tmp nosuid
reg 1.1.2.5.4 "L1S L1W" A "Ensure noexec option set on /var/tmp partition"      a_mount_opt r_mount_opt /var/tmp noexec
reg 1.1.2.6.1 "L2S L2W" A "Ensure separate partition exists for /var/log"       a_mount_sep r_mount_sep /var/log
reg 1.1.2.6.2 "L1S L1W" A "Ensure nodev option set on /var/log partition"       a_mount_opt r_mount_opt /var/log nodev
reg 1.1.2.6.3 "L1S L1W" A "Ensure nosuid option set on /var/log partition"      a_mount_opt r_mount_opt /var/log nosuid
reg 1.1.2.6.4 "L1S L1W" A "Ensure noexec option set on /var/log partition"      a_mount_opt r_mount_opt /var/log noexec
reg 1.1.2.7.1 "L2S L2W" A "Ensure separate partition exists for /var/log/audit" a_mount_sep r_mount_sep /var/log/audit
reg 1.1.2.7.2 "L1S L1W" A "Ensure nodev option set on /var/log/audit partition" a_mount_opt r_mount_opt /var/log/audit nodev
reg 1.1.2.7.3 "L1S L1W" A "Ensure nosuid option set on /var/log/audit partition" a_mount_opt r_mount_opt /var/log/audit nosuid
reg 1.1.2.7.4 "L1S L1W" A "Ensure noexec option set on /var/log/audit partition" a_mount_opt r_mount_opt /var/log/audit noexec

# ---- 1.2 Package management
a_1_2_1_1() {
  local l; l="$(grep -PRLs -- '^([^#\n\r]+)?\bSigned-By\b' /etc/apt/sources.list /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources 2>/dev/null)"
  # an empty legacy sources.list (only comments) is fine
  local f bad=(); for f in $l; do grep -Pq '^\s*(deb|Types:)' "$f" && bad+=("$f"); done
  [ ${#bad[@]} -eq 0 ] && { out "All repository definitions use Signed-By"; return $PASS; }
  out "Repository files without Signed-By: ${bad[*]}"; out "Add 'Signed-By: /usr/share/keyrings/<vendor>.gpg' (deb822) or [signed-by=...] (one-line) per site policy"
  return $MANUAL
}
reg 1.2.1.1 "L1S L1W" M "Ensure the source.list and .source files use the Signed-By option" a_1_2_1_1 -

a_1_2_1_2() {
  local r s; r="$(apt-config dump 2>/dev/null | awk -F'"' '/^APT::Install-Recommends /{print $2}')"; s="$(apt-config dump 2>/dev/null | awk -F'"' '/^APT::Install-Suggests /{print $2}')"
  out "APT::Install-Recommends=$r APT::Install-Suggests=$s"
  [[ "$r" =~ ^(0|false)$ && "$s" =~ ^(0|false)$ ]] && return $PASS; return $FAIL
}
r_1_2_1_2() { bk /etc/apt/apt.conf.d/60-no-weak-dependencies; printf '%s\n' 'APT::Install-Recommends "0";' 'APT::Install-Suggests "0";' > /etc/apt/apt.conf.d/60-no-weak-dependencies; }
reg 1.2.1.2 "L2S L2W" A "Ensure weak dependencies are configured" a_1_2_1_2 r_1_2_1_2

a_1_2_1_3() {
  local l=() f
  while IFS= read -r -d '' f; do l+=("$(stat -Lc '%n %#a %U:%G' "$f")"); done < <(find -L /usr/share/keyrings/ /etc/apt/trusted.gpg.d/ -mount -xdev -type f \( ! -user root -o ! -group root -o -perm /133 \) -name '*gpg' -print0 2>/dev/null)
  while IFS= read -r -d '' f; do grep -Psq '^([^#\n\r]+)?\bSigned-By\b' "$f" && l+=("$(stat -Lc '%n %#a %U:%G' "$f")"); done < <(find -L /etc/apt/sources.list.d/ -mount -xdev -type f \( ! -user root -o ! -group root -o -perm /133 \) \( -name '*.list' -o -name '*.sources' \) -print0 2>/dev/null)
  [ ${#l[@]} -eq 0 ] && { out "All gpg key files are 0644 or stricter, root:root"; return $PASS; }
  local x; for x in "${l[@]}"; do out "$x"; done; return $FAIL
}
r_1_2_1_3() {
  find -L /usr/share/keyrings/ /etc/apt/trusted.gpg.d/ -mount -xdev -type f \( ! -user root -o ! -group root -o -perm /133 \) -name '*gpg' -exec chown root:root {} + -exec chmod u-x,go-wx {} + 2>/dev/null
  find -L /etc/apt/sources.list.d/ -mount -xdev -type f \( -name '*.list' -o -name '*.sources' \) -exec chown root:root {} + -exec chmod u-x,go-wx {} + 2>/dev/null; return 0
}
reg 1.2.1.3 "L1S L2S" A "Ensure access to gpg key files are configured" a_1_2_1_3 r_1_2_1_3
reg 1.2.1.4 "L1S L2S" A "Ensure access to /etc/apt/trusted.gpg.d directory is configured" a_perm r_perm /etc/apt/trusted.gpg.d 755 root root
reg 1.2.1.5 "L1S L2S" A "Ensure access to /etc/apt/auth.conf.d directory is configured"  a_perm r_perm /etc/apt/auth.conf.d 755 root root
a_glob_perm() { # dir pattern max owner group
  local rc=$PASS f n=0; for f in "$1"/$2; do [ -e "$f" ] || continue; n=1; a_perm "$f" "$3" "$4" "$5" || rc=$FAIL; done
  [ $n = 0 ] && out "no files in $1"; return $rc; }
r_glob_perm() { local f; for f in "$1"/$2; do [ -e "$f" ] && r_perm "$f" "$3" "$4" "$5"; done; return 0; }
reg 1.2.1.6 "L1S L1W" A "Ensure access to files in the /etc/apt/auth.conf.d/ directory is configured" a_glob_perm r_glob_perm /etc/apt/auth.conf.d '*' 640 root root
reg 1.2.1.7 "L1S L2S" A "Ensure access to /usr/share/keyrings directory is configured"   a_perm r_perm /usr/share/keyrings 755 root root
reg 1.2.1.8 "L1S L2S" A "Ensure access to /etc/apt/sources.list.d directory is configured" a_perm r_perm /etc/apt/sources.list.d 755 root root
reg 1.2.1.9 "L1S L2S" A "Ensure access to files in /etc/apt/sources.list.d are configured" a_glob_perm r_glob_perm /etc/apt/sources.list.d '*' 644 root root

a_1_2_2_1() {
  local n; n="$(apt-get -s upgrade 2>/dev/null | grep -c '^Inst ')"
  [ -f /var/run/reboot-required ] && out "A reboot is pending: $(head -1 /var/run/reboot-required)"
  if [ "${n:-0}" -eq 0 ]; then out "No pending upgrades (based on the current package lists; run 'apt update' first)"; return $PASS; fi
  out "$n package(s) can be upgraded: run 'apt update && apt upgrade' per site patch policy"
  [ "$CIS_APPLY_UPDATES" = yes ] && return $FAIL; return $MANUAL
}
r_1_2_2_1() { apt-get update -q >/dev/null 2>&1; apt-get -y -q upgrade >/dev/null 2>&1; [ -f /var/run/reboot-required ] && return 4; return 0; }
reg 1.2.2.1 "L1S L1W" M "Ensure updates, patches, and additional security software are installed" a_1_2_2_1 r_1_2_2_1

# ---- 1.3 AppArmor
reg 1.3.1.1 "L1S L1W" A "Ensure apparmor packages are installed" a_pkg_present r_pkg_present apparmor apparmor-utils
a_1_3_1_2() {
  local rc=$PASS
  if grep -Ps '^\s*linux\b' /boot/grub/grub.cfg 2>/dev/null | grep -Pq '\bapparmor=0\b'; then out "apparmor=0 found on a kernel line in grub.cfg"; rc=$FAIL; fi
  grep -Pqs '\bapparmor=0\b' /proc/cmdline && { out "running kernel booted with apparmor=0"; rc=$FAIL; }
  if [ "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null)" != Y ]; then out "AppArmor is not enabled in the running kernel"; rc=$FAIL; fi
  [ $rc = $PASS ] && out "AppArmor is enabled"; return $rc
}
r_1_3_1_2() {
  local f; for f in /etc/default/grub /etc/default/grub.d/*.cfg; do [ -f "$f" ] || continue
    grep -Pq '\bapparmor=0\b' "$f" && { bk "$f"; sed -ri 's/\s*\bapparmor=0\b//g' "$f"; }
  done
  has update-grub && update-grub >/dev/null 2>&1; return 4
}
reg 1.3.1.2 "L1S L1W" A "Ensure AppArmor is enabled" a_1_3_1_2 r_1_3_1_2
a_1_3_1_3() {
  has aa-status || { out "aa-status not available (install apparmor-utils)"; return $FAIL; }
  local s rc=$PASS; s="$(aa-status 2>/dev/null)"
  local loaded complain unconf; loaded="$(awk '/profiles are loaded/{print $1}' <<< "$s")"; complain="$(awk '/profiles are in complain mode/{print $1}' <<< "$s")"; unconf="$(awk '/processes are unconfined but have a profile defined/{print $1}' <<< "$s")"
  out "profiles loaded: ${loaded:-0}, complain: ${complain:-0}, unconfined processes with a profile: ${unconf:-0}"
  [ "${loaded:-0}" -gt 0 ] || rc=$FAIL; [ "${complain:-0}" -eq 0 ] || rc=$FAIL; [ "${unconf:-0}" -eq 0 ] || rc=$FAIL; return $rc
}
r_1_3_1_3() { has aa-enforce || apt_inst apparmor-utils; aa-enforce /etc/apparmor.d/* >/dev/null 2>&1; out "All profiles set to enforce; restart unconfined processes"; return 0; }
reg 1.3.1.3 "L2S L2W" A "Ensure all AppArmor Profiles are enforcing" a_1_3_1_3 r_1_3_1_3
reg 1.3.1.4 "L1S L1W" A "Ensure apparmor_restrict_unprivileged_unconfined is enabled" a_sysctl r_sysctl kernel.apparmor_restrict_unprivileged_unconfined 1 1

# ---- 1.4 Bootloader
a_1_4_1() {
  local c=/boot/grub/grub.cfg rc=$PASS
  [ -f "$c" ] || { out "$c not found"; return $FAIL; }
  grep -Pq '^\s*set\s+superusers\s*=\s*"?[^"\n\r]+"?' "$c" && out "superusers set" || { out "set superusers not found in grub.cfg"; rc=$FAIL; }
  grep -Pq '^\s*password_pbkdf2\s+\S+\s+grub\.pbkdf2\.sha512\.\S+' "$c" && out "password_pbkdf2 set" || { out "password_pbkdf2 not found in grub.cfg"; rc=$FAIL; }
  return $rc
}
r_1_4_1() {
  if [ -z "$CIS_GRUB_USER" ] || [ -z "$CIS_GRUB_PBKDF2_HASH" ]; then
    out "Set CIS_GRUB_USER and CIS_GRUB_PBKDF2_HASH (grub-mkpasswd-pbkdf2 --iteration-count=600000 --salt=64) to automate"; return 2; fi
  local f=/etc/grub.d/01_cis_password; bk "$f"
  printf '%s\n' '#!/bin/sh' 'cat <<EOF' "set superusers=\"$CIS_GRUB_USER\"" "password_pbkdf2 $CIS_GRUB_USER $CIS_GRUB_PBKDF2_HASH" 'EOF' > "$f"; chmod 0700 "$f"
  if [ "$CIS_GRUB_UNRESTRICTED" = yes ] && ! grep -q -- '--unrestricted' /etc/grub.d/10_linux; then bk /etc/grub.d/10_linux; sed -ri 's/^(CLASS="[^"]*)"/\1 --unrestricted"/' /etc/grub.d/10_linux; fi
  update-grub >/dev/null 2>&1; return 0
}
reg 1.4.1 "L1S L1W" A "Ensure bootloader password is set" a_1_4_1 r_1_4_1
reg 1.4.2 "L1S L1W" A "Ensure access to bootloader config is configured" a_perm r_perm /boot/grub/grub.cfg 600 root root

# ---- 1.5 Process hardening
reg 1.5.1 "L1S L1W" A "Ensure fs.protected_hardlinks is configured"   a_sysctl r_sysctl fs.protected_hardlinks 1 1
reg 1.5.2 "L2S L2W" A "Ensure fs.protected_symlinks is configured"    a_sysctl r_sysctl fs.protected_symlinks 1 1
reg 1.5.3 "L1S L1W" A "Ensure kernel.yama.ptrace_scope is configured" a_sysctl r_sysctl kernel.yama.ptrace_scope '1|2|3' 1
reg 1.5.4 "L1S L1W" A "Ensure fs.suid_dumpable is configured"         a_sysctl r_sysctl fs.suid_dumpable 0 0
reg 1.5.5 "L1S L1W" A "Ensure kernel.dmesg_restrict is configured"    a_sysctl r_sysctl kernel.dmesg_restrict 1 1
a_1_5_6() { if pkg_ok prelink; then out "prelink is installed"; return $FAIL; fi; out "prelink is not installed"; return $PASS; }
r_1_5_6() { has prelink && prelink -ua >/dev/null 2>&1; apt_purge prelink; }
reg 1.5.6 "L1S L1W" A "Ensure prelink is not installed" a_1_5_6 r_1_5_6
a_1_5_7() {
  pkg_ok apport || { out "apport is not installed"; return $PASS; }
  local rc=$PASS; grep -Psq '^\s*enabled\s*=\s*[^0]\b' /etc/default/apport 2>/dev/null && { out "apport enabled in /etc/default/apport"; rc=$FAIL; }
  systemctl is-active -q apport.service 2>/dev/null && { out "apport.service is active"; rc=$FAIL; }
  return $rc
}
r_1_5_7() { [ -f /etc/default/apport ] && { bk /etc/default/apport; sed -ri 's/^\s*enabled\s*=.*/enabled=0/' /etc/default/apport; }; systemctl stop apport.service >/dev/null 2>&1; systemctl mask apport.service >/dev/null 2>&1; return 0; }
reg 1.5.7 "L1S L1W" A "Ensure Automatic Error Reporting is configured" a_1_5_7 r_1_5_7
reg 1.5.8  "L1S L1W" A "Ensure kernel.kptr_restrict is configured"     a_sysctl r_sysctl kernel.kptr_restrict '1|2' 2
reg 1.5.9  "L1S L1W" A "Ensure kernel.randomize_va_space is configured" a_sysctl r_sysctl kernel.randomize_va_space 2 2
reg 1.5.10 "L1S L1W" A "Ensure kernel.yama.ptrace_scope is configured" a_sysctl r_sysctl kernel.yama.ptrace_scope '1|2|3' 1
a_1_5_11() {
  local l; l="$(grep -Ps '^\s*[^#\s]+\s+hard\s+core\s+\S+' /etc/security/limits.conf /etc/security/limits.d/*.conf 2>/dev/null)"
  if grep -Pq '^\S+:\s*\*\s+hard\s+core\s+0\b' <<< "$l" && ! grep -Pq 'hard\s+core\s+([1-9]|unlimited)' <<< "$l"; then out "* hard core 0 is set"; return $PASS; fi
  out "hard core limit not set to 0 (found: ${l:-nothing})"; return $FAIL
}
r_1_5_11() {
  local f; for f in /etc/security/limits.conf /etc/security/limits.d/*.conf; do [ -f "$f" ] || continue
    grep -Pq '^\s*[^#\s]+\s+hard\s+core\s+([1-9]|unlimited)' "$f" && { bk "$f"; sed -ri '/^\s*[^#\n\r]+\s+hard\s+core\s+([1-9][0-9]*|unlimited)/s/^/# /' "$f"; }
  done
  bk /etc/security/limits.d/60-cis-limits.conf; printf '%s\n' "* hard core 0" > /etc/security/limits.d/60-cis-limits.conf
}
reg 1.5.11 "L1S L1W" A "Ensure core file size is configured" a_1_5_11 r_1_5_11
a_coredump() { local v; v="$(sd_val systemd/coredump.conf "$1")"; if [[ "${v,,}" == "${2,,}" ]]; then out "$1=$v"; return $PASS; fi; out "$1=${v:-<unset>} (should be $2)"; return $FAIL; }
r_coredump() { sd_comment_others /etc/systemd/coredump.conf.d "$1" "$2"; sd_set /etc/systemd/coredump.conf.d/60-cis-coredump.conf Coredump "$1" "$2"; systemctl reload-or-restart systemd-coredump.socket >/dev/null 2>&1; return 0; }
reg 1.5.12 "L1S L1W" A "Ensure systemd-coredump ProcessSizeMax is configured" a_coredump r_coredump ProcessSizeMax 0
reg 1.5.13 "L1S L1W" A "Ensure systemd-coredump Storage is configured"        a_coredump r_coredump Storage none

# ---- 1.6 Banners
os_id() { grep '^ID=' /etc/os-release | cut -d= -f2 | tr -d '"'; }
a_banner() { # file
  local f="$1"; [ -e "$f" ] || { out "$f does not exist"; [ "$f" = /etc/motd ] && return $PASS; return $FAIL; }
  local fl=("$f"); [ "$f" = /etc/motd ] && for x in /etc/motd.d/*; do [ -f "$x" ] && fl+=("$x"); done
  local rc=$PASS x
  for x in "${fl[@]}"; do
    if grep -Psqi -- "(\\\\v|\\\\r|\\\\m|\\\\s|\b$(os_id)\b)" "$x"; then out "$x contains OS/system information (\\v \\r \\m \\s or '$(os_id)')"; rc=$FAIL; fi
  done
  [ $rc = $PASS ] && out "$f has no system information - verify it matches site policy"; [ ! -s "$f" ] && [ "$f" != /etc/motd ] && { out "$f is empty"; rc=$FAIL; }
  return $rc
}
r_banner() { local f="$1"; bk "$f"; printf '%s\n' "$CIS_BANNER" > "$f"
  [ "$f" = /etc/motd ] && for x in /etc/motd.d/*; do [ -f "$x" ] && grep -Psqi -- "(\\\\v|\\\\r|\\\\m|\\\\s|\b$(os_id)\b)" "$x" && { bk "$x"; out "review $x"; }; done; return 0; }
reg 1.6.1 "L1S L1W" A "Ensure /etc/motd is configured"      a_banner r_banner /etc/motd
reg 1.6.2 "L1S L1W" A "Ensure /etc/issue is configured"     a_banner r_banner /etc/issue
reg 1.6.3 "L1S L1W" A "Ensure /etc/issue.net is configured" a_banner r_banner /etc/issue.net
reg 1.6.4 "L1S L1W" A "Ensure access to /etc/motd is configured"      a_perm r_perm /etc/motd 644 root root
reg 1.6.5 "L1S L1W" A "Ensure access to /etc/issue is configured"     a_perm r_perm /etc/issue 644 root root
reg 1.6.6 "L1S L1W" A "Ensure access to /etc/issue.net is configured" a_perm r_perm /etc/issue.net 644 root root

# ---- 1.7 GNOME Display Manager (all N/A when gdm3 is not installed)
gdm_on() { pkg_ok gdm3; }
DCONF_DB=/etc/dconf/db/local.d
dconf_profiles() {
  ensure_dir /etc/dconf/profile
  if [ ! -f /etc/dconf/profile/user ] || ! grep -q '^system-db:local' /etc/dconf/profile/user; then bk /etc/dconf/profile/user; printf '%s\n' "user-db:user" "system-db:local" > /etc/dconf/profile/user; fi
  if [ ! -f /etc/dconf/profile/gdm ] || ! grep -q '^system-db:gdm' /etc/dconf/profile/gdm; then bk /etc/dconf/profile/gdm; printf '%s\n' "user-db:user" "system-db:gdm" "file-db:/usr/share/gdm/greeter-dconf-defaults" > /etc/dconf/profile/gdm; fi
}
# dconf_key DB_DIR FILE SECTION KEY VALUE
dconf_key() { local d="$1" f="$1/$2" s="$3" k="$4" v="$5"; ensure_dir "$d"; [ -f "$f" ] && bk "$f"; touch "$f"
  grep -q "^\[$s\]" "$f" || printf '\n[%s]\n' "$s" >> "$f"
  if awk -v s="[$s]" -v k="$k" '$0==s{a=1;next} /^\[/{a=0} a && $0 ~ "^"k"=" {f=1} END{exit !f}' "$f"; then
    awk -v s="[$s]" -v k="$k" -v v="$v" '$0==s{a=1;print;next} /^\[/{a=0} a && $0 ~ "^"k"=" {print k"="v; next} {print}' "$f" > "$f.t" && cat "$f.t" > "$f" && rm -f "$f.t"
  else awk -v s="[$s]" -v k="$k" -v v="$v" '{print} $0==s{print k"="v}' "$f" > "$f.t" && cat "$f.t" > "$f" && rm -f "$f.t"; fi
  POST_DCONF=1; }
dconf_lock() { ensure_dir "$1/locks"; touch "$1/locks/$2"; grep -qx "$3" "$1/locks/$2" || { bk "$1/locks/$2"; echo "$3" >> "$1/locks/$2"; }; POST_DCONF=1; }
dconf_has() { grep -Psrq "^\s*$1\s*=\s*$2\s*$" /etc/dconf/db/ 2>/dev/null; }
dconf_locked() { grep -Psrq "^\s*$1\s*$" /etc/dconf/db/*/locks/ 2>/dev/null; }

a_1_7_1() { gdm_on && { out "gdm3 is installed"; return $FAIL; }; out "gdm3 is not installed"; return $PASS; }
r_1_7_1() { apt_purge gdm3; apt-get -y -q autoremove >/dev/null 2>&1; return 0; }
reg 1.7.1 "L2S" A "Ensure GDM is removed" a_1_7_1 r_1_7_1
a_1_7_2() { gdm_on || { out "gdm3 not installed"; return $NA; }; local rc=$PASS
  dconf_has banner-message-enable true || { out "banner-message-enable=true not set"; rc=$FAIL; }
  grep -Psrq "^\s*banner-message-text\s*=\s*'.+'" /etc/dconf/db/ 2>/dev/null || { out "banner-message-text not set"; rc=$FAIL; }; return $rc; }
r_1_7_2() { dconf_profiles; dconf_key /etc/dconf/db/gdm.d 01-banner-message org/gnome/login-screen banner-message-enable true; dconf_key /etc/dconf/db/gdm.d 01-banner-message org/gnome/login-screen banner-message-text "'$CIS_BANNER'"; dconf update 2>/dev/null; return 0; }
reg 1.7.2 "L1S L1W" A "Ensure GDM login banner is configured" a_1_7_2 r_1_7_2
a_1_7_3() { gdm_on || { out "gdm3 not installed"; return $NA; }; dconf_has disable-user-list true && { out "disable-user-list=true"; return $PASS; }; out "disable-user-list=true not set"; return $FAIL; }
r_1_7_3() { dconf_profiles; dconf_key /etc/dconf/db/gdm.d 00-login-screen org/gnome/login-screen disable-user-list true; dconf update 2>/dev/null; return 0; }
reg 1.7.3 "L1S L1W" A "Ensure GDM disable-user-list option is enabled" a_1_7_3 r_1_7_3
a_1_7_4() { gdm_on || { out "gdm3 not installed"; return $NA; }; local rc=$PASS i l
  i="$(grep -Psrh '^\s*idle-delay\s*=\s*uint32\s+\d+' /etc/dconf/db/ 2>/dev/null | grep -Po '\d+$' | tail -1)"; l="$(grep -Psrh '^\s*lock-delay\s*=\s*uint32\s+\d+' /etc/dconf/db/ 2>/dev/null | grep -Po '\d+$' | tail -1)"
  [ -n "$i" ] && [ "$i" -gt 0 ] && [ "$i" -le 900 ] && out "idle-delay=$i" || { out "idle-delay must be 1-900 (is ${i:-unset})"; rc=$FAIL; }
  [ -n "$l" ] && [ "$l" -le 5 ] && out "lock-delay=$l" || { out "lock-delay must be 0-5 (is ${l:-unset})"; rc=$FAIL; }; return $rc; }
r_1_7_4() { dconf_profiles; dconf_key $DCONF_DB 00-screensaver org/gnome/desktop/session idle-delay "uint32 900"; dconf_key $DCONF_DB 00-screensaver org/gnome/desktop/screensaver lock-delay "uint32 5"; dconf update 2>/dev/null; return 0; }
reg 1.7.4 "L1S L1W" A "Ensure GDM screen locks when the user is idle" a_1_7_4 r_1_7_4
a_1_7_5() { gdm_on || { out "gdm3 not installed"; return $NA; }; local rc=$PASS
  dconf_locked /org/gnome/desktop/session/idle-delay || { out "idle-delay not locked"; rc=$FAIL; }; dconf_locked /org/gnome/desktop/screensaver/lock-delay || { out "lock-delay not locked"; rc=$FAIL; }; return $rc; }
r_1_7_5() { dconf_lock $DCONF_DB 00-screensaver /org/gnome/desktop/session/idle-delay; dconf_lock $DCONF_DB 00-screensaver /org/gnome/desktop/screensaver/lock-delay; dconf update 2>/dev/null; return 0; }
reg 1.7.5 "L1S L1W" A "Ensure GDM screen locks cannot be overridden" a_1_7_5 r_1_7_5
a_1_7_6() { gdm_on || { out "gdm3 not installed"; return $NA; }; local rc=$PASS; dconf_has automount false || { out "automount=false not set"; rc=$FAIL; }; dconf_has automount-open false || { out "automount-open=false not set"; rc=$FAIL; }; return $rc; }
r_1_7_6() { dconf_profiles; dconf_key $DCONF_DB 00-media-automount org/gnome/desktop/media-handling automount false; dconf_key $DCONF_DB 00-media-automount org/gnome/desktop/media-handling automount-open false; dconf update 2>/dev/null; return 0; }
reg 1.7.6 "L1S L2W" A "Ensure GDM automatic mounting of removable media is disabled" a_1_7_6 r_1_7_6
a_1_7_7() { gdm_on || { out "gdm3 not installed"; return $NA; }; local rc=$PASS; dconf_locked /org/gnome/desktop/media-handling/automount || { out "automount not locked"; rc=$FAIL; }; dconf_locked /org/gnome/desktop/media-handling/automount-open || { out "automount-open not locked"; rc=$FAIL; }; return $rc; }
r_1_7_7() { dconf_lock $DCONF_DB 00-media-automount /org/gnome/desktop/media-handling/automount; dconf_lock $DCONF_DB 00-media-automount /org/gnome/desktop/media-handling/automount-open; dconf update 2>/dev/null; return 0; }
reg 1.7.7 "L1S L2W" A "Ensure GDM disabling automatic mounting of removable media is not overridden" a_1_7_7 r_1_7_7
a_1_7_8() { gdm_on || { out "gdm3 not installed"; return $NA; }; dconf_has autorun-never true && { out "autorun-never=true"; return $PASS; }; out "autorun-never=true not set"; return $FAIL; }
r_1_7_8() { dconf_profiles; dconf_key $DCONF_DB 00-media-autorun org/gnome/desktop/media-handling autorun-never true; dconf update 2>/dev/null; return 0; }
reg 1.7.8 "L1S L1W" A "Ensure GDM autorun-never is enabled" a_1_7_8 r_1_7_8
a_1_7_9() { gdm_on || { out "gdm3 not installed"; return $NA; }; dconf_locked /org/gnome/desktop/media-handling/autorun-never && { out "autorun-never locked"; return $PASS; }; out "autorun-never not locked"; return $FAIL; }
r_1_7_9() { dconf_lock $DCONF_DB 00-media-autorun /org/gnome/desktop/media-handling/autorun-never; dconf update 2>/dev/null; return 0; }
reg 1.7.9 "L1S L1W" A "Ensure GDM autorun-never is not overridden" a_1_7_9 r_1_7_9
gdm_conf_files() { ls /etc/gdm3/custom.conf /etc/gdm3/daemon.conf /etc/gdm/custom.conf /etc/gdm/daemon.conf 2>/dev/null; }
a_1_7_10() { local f rc=$PASS; for f in $(gdm_conf_files); do
    awk '/\[xdmcp\]/{a=1;next}/\[/{a=0}a' "$f" | grep -Piq '^\s*Enable\s*=\s*true\b' && { out "XDMCP enabled in $f"; rc=$FAIL; }; done
  [ $rc = $PASS ] && out "XDMCP is not enabled"; return $rc; }
r_1_7_10() { local f; for f in $(gdm_conf_files); do bk "$f"; sed -ri '/^\[xdmcp\]/,/^\[/{s/^\s*Enable\s*=\s*true/# &/I}' "$f"; done; return 0; }
reg 1.7.10 "L1S L1W" A "Ensure XDMCP is not enabled" a_1_7_10 r_1_7_10
a_1_7_11() { gdm_on || { out "gdm3 not installed"; return $NA; }; local f
  for f in $(gdm_conf_files); do awk '/\[daemon\]/{a=1;next}/\[/{a=0}a' "$f" | grep -Piq '^\s*WaylandEnable\s*=\s*false\b' && { out "WaylandEnable=false in $f"; return $PASS; }; done
  out "WaylandEnable=false not set in the [daemon] section"; return $FAIL; }
r_1_7_11() { local f=/etc/gdm3/daemon.conf; [ -f /etc/gdm3/custom.conf ] && f=/etc/gdm3/custom.conf; bk "$f"; touch "$f"
  grep -q '^\[daemon\]' "$f" || printf '%s\n' "[daemon]" >> "$f"
  if grep -Pq '^\s*#?\s*WaylandEnable\s*=' "$f"; then sed -ri 's/^\s*#?\s*WaylandEnable\s*=.*/WaylandEnable=false/' "$f"; else sed -i '/^\[daemon\]/a WaylandEnable=false' "$f"; fi; return 0; }
reg 1.7.11 "L2S L2W" A "Ensure Xwayland is configured" a_1_7_11 r_1_7_11

# =============================================================================
# 2 Services
# =============================================================================
reg 2.1.1  "L1S L2W" A "Ensure autofs services are not in use"            a_svc_off r_svc_off "autofs" "autofs.service"
reg 2.1.2  "L1S L2W" A "Ensure avahi daemon services are not in use"      a_svc_off r_svc_off "avahi-daemon" "avahi-daemon.socket avahi-daemon.service"
reg 2.1.3  "L1S L1W" A "Ensure dhcp server services are not in use"       a_svc_off r_svc_off "kea kea-dhcp4-server kea-dhcp6-server kea-dhcp-ddns-server isc-dhcp-server" "kea-dhcp-ddns-server.service kea-dhcp4-server.service kea-dhcp6-server.service isc-dhcp-server.service isc-dhcp-server6.service"
reg 2.1.4  "L1S L1W" A "Ensure dns server services are not in use"        a_svc_off r_svc_off "bind9" "named.service"
reg 2.1.5  "L1S L1W" A "Ensure dnsmasq services are not in use"           a_svc_off r_svc_off "dnsmasq" "dnsmasq.service"
reg 2.1.6  "L1S L1W" A "Ensure ftp server services are not in use"        a_svc_off r_svc_off "vsftpd" "vsftpd.service"
reg 2.1.7  "L1S L1W" A "Ensure ldap server services are not in use"       a_svc_off r_svc_off "slapd" "slapd.service"
reg 2.1.8  "L1S L1W" A "Ensure message access server services are not in use" a_svc_off r_svc_off "dovecot-imapd dovecot-pop3d" "dovecot.socket dovecot.service"
reg 2.1.9  "L1S L1W" A "Ensure network file system services are not in use" a_svc_off r_svc_off "nfs-kernel-server" "nfs-server.service"
reg 2.1.10 "L1S L1W" A "Ensure nis server services are not in use"        a_svc_off r_svc_off "ypserv" "ypserv.service"
reg 2.1.11 "L1S L2W" A "Ensure print server services are not in use"      a_svc_off r_svc_off "cups" "cups.socket cups.service"
reg 2.1.12 "L1S L1W" A "Ensure rpcbind services are not in use"           a_svc_off r_svc_off "rpcbind" "rpcbind.socket rpcbind.service"
reg 2.1.13 "L1S L1W" A "Ensure rsync services are not in use"             a_svc_off r_svc_off "rsync" "rsync.service"
reg 2.1.14 "L1S L1W" A "Ensure samba file server services are not in use" a_svc_off r_svc_off "samba" "smbd.service"
reg 2.1.15 "L1S L1W" A "Ensure snmp services are not in use"              a_svc_off r_svc_off "snmpd" "snmpd.service"
reg 2.1.16 "L1S L1W" A "Ensure telnet-server services are not in use"     a_svc_off r_svc_off "telnetd inetutils-telnetd" "inetutils-inetd.service"
reg 2.1.17 "L1S L1W" A "Ensure tftp server services are not in use"       a_svc_off r_svc_off "tftpd-hpa" "tftpd-hpa.service"
reg 2.1.18 "L1S L1W" A "Ensure web proxy server services are not in use"  a_svc_off r_svc_off "squid" "squid.service"
reg 2.1.19 "L1S L1W" A "Ensure web server services are not in use"        a_svc_off r_svc_off "apache2 nginx" "apache2.socket apache2.service nginx.service"
reg 2.1.20 "L1S L1W" A "Ensure xinetd services are not in use"            a_svc_off r_svc_off "xinetd" "xinetd.service"
reg 2.1.21 "L2S"     A "Ensure X window server services are not in use"   a_pkg_absent r_pkg_absent xserver-common

a_2_1_22() {
  local rc=$PASS p l
  for p in 25 465 587; do
    if ss -plntu 2>/dev/null | grep -P -- ":$p\b" | grep -Pvq -- "\s+(127\.0\.0\.1|\[?::1\]?):$p\b"; then out "port $p listening on a non-loopback interface"; rc=$FAIL; fi
  done
  if has postconf; then l="$(postconf -n inet_interfaces 2>/dev/null)"
  elif has exim; then l="$(exim -bP local_interfaces 2>/dev/null)"; fi
  if [ -n "$l" ]; then
    if grep -Pqi '\ball\b' <<< "$l"; then out "MTA bound to all interfaces ($l)"; rc=$FAIL
    elif ! grep -Pqi '(loopback-only|127\.0\.0\.1|::1)' <<< "$l"; then out "MTA bound to: $l"; rc=$FAIL; else out "MTA: $l"; fi
  else out "postfix inet_interfaces not set or no MTA detected"; fi
  return $rc
}
r_2_1_22() {
  if has postconf; then bk /etc/postfix/main.cf; postconf -e 'inet_interfaces = loopback-only'; systemctl restart postfix >/dev/null 2>&1; return 0; fi
  if has exim; then bk /etc/exim4/update-exim4.conf.conf; set_kv /etc/exim4/update-exim4.conf.conf dc_local_interfaces "'127.0.0.1 ; ::1'" "="; update-exim4.conf >/dev/null 2>&1; systemctl restart exim4 >/dev/null 2>&1; return 0; fi
  out "Configure your MTA to listen on loopback only"; return 2
}
reg 2.1.22 "L1S L1W" A "Ensure mail transfer agents are configured for local-only mode" a_2_1_22 r_2_1_22
a_2_1_23() { out "Listening services (review against site policy):"; local l; while IFS= read -r l; do out "  $l"; done < <(ss -plntuH 2>/dev/null | awk '{print $1, $5, $7}'); return $MANUAL; }
reg 2.1.23 "L1S L1W" M "Ensure only approved services are listening on a network interface" a_2_1_23 -

reg 2.2.1 "L1S L1W" A "Ensure nis client is not installed"    a_pkg_absent r_pkg_absent nis
reg 2.2.2 "L1S L1W" A "Ensure rsh client is not installed"    a_pkg_absent r_pkg_absent rsh-client
reg 2.2.3 "L1S L1W" A "Ensure talk client is not installed"   a_pkg_absent r_pkg_absent talk
reg 2.2.4 "L1S L1W" A "Ensure telnet client is not installed" a_pkg_absent r_pkg_absent telnet inetutils-telnet
reg 2.2.5 "L1S L1W" A "Ensure ldap client is not installed"   a_pkg_absent r_pkg_absent ldap-utils
reg 2.2.6 "L1S L1W" A "Ensure ftp client is not installed"    a_pkg_absent r_pkg_absent ftp tnftp

# ---- 2.3 Time synchronization
time_daemon() {
  case "$CIS_TIME_DAEMON" in chrony|timesyncd) echo "$CIS_TIME_DAEMON"; return;; esac
  if systemctl is-active -q chrony 2>/dev/null || pkg_ok chrony; then echo chrony; else echo timesyncd; fi
}
a_2_3_1_1() {
  local c=0 t=0; systemctl is-active -q chrony.service 2>/dev/null && c=1; systemctl is-active -q systemd-timesyncd.service 2>/dev/null && t=1
  if [ $((c+t)) -eq 1 ]; then out "single time daemon in use: $([ $c = 1 ] && echo chrony || echo systemd-timesyncd)"; return $PASS; fi
  [ $((c+t)) -eq 0 ] && out "no time synchronization daemon is active" || out "both chrony and systemd-timesyncd are active"; return $FAIL
}
r_2_3_1_1() {
  if [ "$(time_daemon)" = chrony ]; then pkg_ok chrony || apt_inst chrony; systemctl stop systemd-timesyncd.service >/dev/null 2>&1; systemctl mask systemd-timesyncd.service >/dev/null 2>&1; systemctl unmask chrony.service >/dev/null 2>&1; systemctl --now enable chrony.service >/dev/null 2>&1
  else pkg_ok systemd-timesyncd || apt_inst systemd-timesyncd; systemctl stop chrony.service >/dev/null 2>&1; systemctl mask chrony.service >/dev/null 2>&1; systemctl unmask systemd-timesyncd.service >/dev/null 2>&1; systemctl --now enable systemd-timesyncd.service >/dev/null 2>&1; fi
  return 0
}
reg 2.3.1.1 "L1S L1W" A "Ensure a single time synchronization daemon is in use" a_2_3_1_1 r_2_3_1_1

a_2_3_2_1() {
  [ "$(time_daemon)" = timesyncd ] || { out "chrony is the time daemon - not applicable"; return $NA; }
  local n f; n="$(sd_val systemd/timesyncd.conf NTP)"; f="$(sd_val systemd/timesyncd.conf FallbackNTP)"
  out "NTP=${n:-<unset>} FallbackNTP=${f:-<unset>}"; [ -n "$n" ] || [ -n "$f" ] && return $PASS; return $FAIL
}
r_2_3_2_1() { sd_set /etc/systemd/timesyncd.conf.d/60-cis-timesyncd.conf Time NTP "$CIS_NTP_SERVERS"; sd_set /etc/systemd/timesyncd.conf.d/60-cis-timesyncd.conf Time FallbackNTP "$CIS_NTP_FALLBACK"; systemctl reload-or-restart systemd-timesyncd >/dev/null 2>&1; return 0; }
reg 2.3.2.1 "L1S L1W" A "Ensure systemd-timesyncd configured with authorized timeserver" a_2_3_2_1 r_2_3_2_1
a_2_3_2_2() { [ "$(time_daemon)" = timesyncd ] || { out "chrony is the time daemon - not applicable"; return $NA; }; a_svc_on systemd-timesyncd.service; }
r_2_3_2_2() { r_svc_on systemd-timesyncd.service; }
reg 2.3.2.2 "L1S L1W" A "Ensure systemd-timesyncd is enabled and running" a_2_3_2_2 r_2_3_2_2

a_2_3_3_1() {
  [ "$(time_daemon)" = chrony ] || { out "systemd-timesyncd is the time daemon - not applicable"; return $NA; }
  local l; l="$(grep -Prsh '^\s*(server|pool)\s+\S+' /etc/chrony/chrony.conf /etc/chrony/conf.d/ /etc/chrony/sources.d/ 2>/dev/null)"
  [ -n "$l" ] && { out "chrony sources: $(paste -sd';' <<< "$l")"; return $PASS; }; out "no server/pool lines found for chrony"; return $FAIL
}
r_2_3_3_1() { ensure_dir /etc/chrony/sources.d; local f=/etc/chrony/sources.d/60-cis.sources s; bk "$f"; : > "$f"
  for s in $CIS_NTP_SERVERS; do echo "server $s iburst" >> "$f"; done; chronyc reload sources >/dev/null 2>&1 || systemctl reload-or-restart chrony >/dev/null 2>&1; return 0; }
reg 2.3.3.1 "L1S L1W" A "Ensure chrony is configured with authorized timeserver" a_2_3_3_1 r_2_3_3_1
a_2_3_3_2() { [ "$(time_daemon)" = chrony ] || { out "not applicable"; return $NA; }
  local u; u="$(ps -eo user:20,comm | awk '$2=="chronyd"{print $1}' | sort -u | paste -sd,)"; [ -z "$u" ] && { out "chronyd not running"; return $FAIL; }
  grep -Pqv '^_chrony$' <<< "${u//,/$'\n'}" && { out "chronyd runs as: $u"; return $FAIL; }; out "chronyd runs as _chrony"; return $PASS; }
r_2_3_3_2() { local f=/etc/chrony/chrony.conf; [ -f "$f" ] && grep -Pq '^\s*user\s+' "$f" && { bk "$f"; sed -ri 's/^\s*user\s+\S+/user _chrony/' "$f"; }; systemctl restart chrony >/dev/null 2>&1; return 0; }
reg 2.3.3.2 "L1S L1W" A "Ensure chrony is running as user _chrony" a_2_3_3_2 r_2_3_3_2
a_2_3_3_3() { [ "$(time_daemon)" = chrony ] || { out "not applicable"; return $NA; }; a_svc_on chrony.service; }
r_2_3_3_3() { r_svc_on chrony.service; }
reg 2.3.3.3 "L1S L1W" A "Ensure chrony is enabled and running" a_2_3_3_3 r_2_3_3_3

# ---- 2.4 Job schedulers
cron_unit() { systemctl list-unit-files 2>/dev/null | awk '$1~/^crond?\.service/{print $1}' | head -1; }
a_2_4_1_1() { local u; u="$(cron_unit)"; [ -z "$u" ] && { out "cron is not installed"; return $NA; }; a_svc_on "$u"; }
r_2_4_1_1() { local u; u="$(cron_unit)"; [ -n "$u" ] && r_svc_on "$u"; }
reg 2.4.1.1 "L1S L1W" A "Ensure cron daemon is enabled and active" a_2_4_1_1 r_2_4_1_1
reg 2.4.1.2 "L1S L1W" A "Ensure access to /etc/crontab is configured"      a_perm r_perm /etc/crontab 600 root root
reg 2.4.1.3 "L1S L1W" A "Ensure access to /etc/cron.hourly is configured"  a_perm r_perm /etc/cron.hourly 700 root root
reg 2.4.1.4 "L1S L1W" A "Ensure access to /etc/cron.daily is configured"   a_perm r_perm /etc/cron.daily 700 root root
reg 2.4.1.5 "L1S L1W" A "Ensure access to /etc/cron.weekly is configured"  a_perm r_perm /etc/cron.weekly 700 root root
reg 2.4.1.6 "L1S L1W" A "Ensure access to /etc/cron.monthly is configured" a_perm r_perm /etc/cron.monthly 700 root root
reg 2.4.1.7 "L1S L1W" A "Ensure access to /etc/cron.yearly is configured"  a_perm r_perm /etc/cron.yearly 700 root root
reg 2.4.1.8 "L1S L1W" A "Ensure access to /etc/cron.d is configured"       a_perm r_perm /etc/cron.d 700 root root
a_2_4_1_9() {
  pkg_ok cron || pkg_ok cronie || { out "cron is not installed"; return $NA; }
  local rc=$PASS; a_perm /etc/cron.allow 640 root 'root|crontab' 0 || rc=$FAIL
  [ -e /etc/cron.deny ] && { a_perm /etc/cron.deny 640 root 'root|crontab' || rc=$FAIL; }; return $rc; }
r_2_4_1_9() { local g=root; grep -Pq '^crontab:' /etc/group && g=crontab
  [ -e /etc/cron.allow ] || touch /etc/cron.allow; chmod u-x,g-wx,o-rwx /etc/cron.allow; chown "root:$g" /etc/cron.allow
  [ -e /etc/cron.deny ] && { chmod u-x,g-wx,o-rwx /etc/cron.deny; chown "root:$g" /etc/cron.deny; }
  out "/etc/cron.allow created/secured - add users that may use crontab"; return 0; }
reg 2.4.1.9 "L1S L1W" A "Ensure access to crontab is configured" a_2_4_1_9 r_2_4_1_9
a_2_4_2_1() {
  pkg_ok at || { out "at is not installed"; return $NA; }
  local rc=$PASS; a_perm /etc/at.allow 640 root 'root|daemon' 0 || rc=$FAIL
  [ -e /etc/at.deny ] && { a_perm /etc/at.deny 640 root 'root|daemon' || rc=$FAIL; }; return $rc; }
r_2_4_2_1() { local g=root; grep -Pq '^daemon\b' /etc/group && g=daemon
  [ -e /etc/at.allow ] || touch /etc/at.allow; chown "root:$g" /etc/at.allow; chmod u-x,g-wx,o-rwx /etc/at.allow
  [ -e /etc/at.deny ] && { chown "root:$g" /etc/at.deny; chmod u-x,g-wx,o-rwx /etc/at.deny; }; return 0; }
reg 2.4.2.1 "L1S L1W" A "Ensure access to at is configured" a_2_4_2_1 r_2_4_2_1

# =============================================================================
# 3 Network
# =============================================================================
a_3_1_1() {
  if ipv6_disabled; then out "IPv6 is disabled"; else out "IPv6 is enabled"; fi
  out "Identify whether IPv6 is required per site policy; if not, it may be disabled (e.g. ipv6.disable=1 on the kernel command line)"; return $MANUAL
}
reg 3.1.1 "L1S L1W" M "Ensure IPv6 status is identified" a_3_1_1 -

wireless_mods() { local d; for d in $(find /sys/class/net/*/ -type d -name wireless 2>/dev/null); do basename "$(readlink -f "$(dirname "$d")/device/driver/module")"; done | sort -u; }
a_3_1_2() {
  local m rc=$PASS l; l="$(wireless_mods)"
  [ -z "$l" ] && { out "no wireless interfaces found"; return $PASS; }
  for m in $l; do a_kmod "$m" || rc=$FAIL; done; return $rc
}
r_3_1_2() { local m; for m in $(wireless_mods); do r_kmod "$m"; done; return 4; }
reg 3.1.2 "L1S" A "Ensure wireless interfaces are not available" a_3_1_2 r_3_1_2
reg 3.1.3 "L1S L2W" A "Ensure bluetooth services are not in use" a_svc_off r_svc_off "bluez" "bluetooth.service"

reg 3.2.1 "L1S L1W" A "Ensure atm kernel module is not available"  a_kmod r_kmod atm
reg 3.2.2 "L1S L1W" A "Ensure can kernel module is not available"  a_kmod r_kmod can
reg 3.2.3 "L1S L1W" A "Ensure dccp kernel module is not available" a_kmod r_kmod dccp
reg 3.2.4 "L1S L1W" A "Ensure rds kernel module is not available"  a_kmod r_kmod rds
reg 3.2.5 "L1S L1W" A "Ensure sctp kernel module is not available" a_kmod r_kmod sctp
reg 3.2.6 "L1S L1W" A "Ensure tipc kernel module is not available" a_kmod r_kmod tipc

reg 3.3.1.1  "L1W L2S" A "Ensure net.ipv4.ip_forward is configured"                    a_sysctl r_sysctl net.ipv4.ip_forward 0 0
reg 3.3.1.2  "L1S L1W" A "Ensure net.ipv4.conf.all.forwarding is configured"           a_sysctl r_sysctl net.ipv4.conf.all.forwarding 0 0
reg 3.3.1.3  "L1S L1W" A "Ensure net.ipv4.conf.default.forwarding is configured"       a_sysctl r_sysctl net.ipv4.conf.default.forwarding 0 0
reg 3.3.1.4  "L1S L1W" A "Ensure net.ipv4.conf.all.send_redirects is configured"       a_sysctl r_sysctl net.ipv4.conf.all.send_redirects 0 0
reg 3.3.1.5  "L1S L1W" A "Ensure net.ipv4.conf.default.send_redirects is configured"   a_sysctl r_sysctl net.ipv4.conf.default.send_redirects 0 0
reg 3.3.1.6  "L1S L1W" A "Ensure net.ipv4.icmp_ignore_bogus_error_responses is configured" a_sysctl r_sysctl net.ipv4.icmp_ignore_bogus_error_responses 1 1
reg 3.3.1.7  "L1S L1W" A "Ensure net.ipv4.icmp_echo_ignore_broadcasts is configured"   a_sysctl r_sysctl net.ipv4.icmp_echo_ignore_broadcasts 1 1
reg 3.3.1.8  "L1S L1W" A "Ensure net.ipv4.conf.all.accept_redirects is configured"     a_sysctl r_sysctl net.ipv4.conf.all.accept_redirects 0 0
reg 3.3.1.9  "L1S L1W" A "Ensure net.ipv4.conf.default.accept_redirects is configured" a_sysctl r_sysctl net.ipv4.conf.default.accept_redirects 0 0
reg 3.3.1.10 "L1S L1W" A "Ensure net.ipv4.conf.all.secure_redirects is configured"     a_sysctl r_sysctl net.ipv4.conf.all.secure_redirects 0 0
reg 3.3.1.11 "L1S L1W" A "Ensure net.ipv4.conf.default.secure_redirects is configured" a_sysctl r_sysctl net.ipv4.conf.default.secure_redirects 0 0
reg 3.3.1.12 "L1S L1W" A "Ensure net.ipv4.conf.all.rp_filter is configured"            a_sysctl r_sysctl net.ipv4.conf.all.rp_filter 1 1
reg 3.3.1.13 "L1S L1W" A "Ensure net.ipv4.conf.default.rp_filter is configured"        a_sysctl r_sysctl net.ipv4.conf.default.rp_filter 1 1
reg 3.3.1.14 "L1S L1W" A "Ensure net.ipv4.conf.all.accept_source_route is configured"  a_sysctl r_sysctl net.ipv4.conf.all.accept_source_route 0 0
reg 3.3.1.15 "L1S L1W" A "Ensure net.ipv4.conf.default.accept_source_route is configured" a_sysctl r_sysctl net.ipv4.conf.default.accept_source_route 0 0
reg 3.3.1.16 "L1S L1W" A "Ensure net.ipv4.conf.all.log_martians is configured"         a_sysctl r_sysctl net.ipv4.conf.all.log_martians 1 1
reg 3.3.1.17 "L1S L1W" A "Ensure net.ipv4.conf.default.log_martians is configured"     a_sysctl r_sysctl net.ipv4.conf.default.log_martians 1 1
reg 3.3.1.18 "L1S L1W" A "Ensure net.ipv4.tcp_syncookies is configured"                a_sysctl r_sysctl net.ipv4.tcp_syncookies 1 1
reg 3.3.2.1  "L1S L1W" A "Ensure net.ipv6.conf.all.forwarding is configured"           a_sysctl r_sysctl net.ipv6.conf.all.forwarding 0 0
reg 3.3.2.2  "L1S L1W" A "Ensure net.ipv6.conf.default.forwarding is configured"       a_sysctl r_sysctl net.ipv6.conf.default.forwarding 0 0
reg 3.3.2.3  "L1S L1W" A "Ensure net.ipv6.conf.all.accept_redirects is configured"     a_sysctl r_sysctl net.ipv6.conf.all.accept_redirects 0 0
reg 3.3.2.4  "L1S L1W" A "Ensure net.ipv6.conf.default.accept_redirects is configured" a_sysctl r_sysctl net.ipv6.conf.default.accept_redirects 0 0
reg 3.3.2.5  "L1S L1W" A "Ensure net.ipv6.conf.all.accept_source_route is configured"  a_sysctl r_sysctl net.ipv6.conf.all.accept_source_route 0 0
reg 3.3.2.6  "L1S L1W" A "Ensure net.ipv6.conf.default.accept_source_route is configured" a_sysctl r_sysctl net.ipv6.conf.default.accept_source_route 0 0
reg 3.3.2.7  "L1S L1W" A "Ensure net.ipv6.conf.all.accept_ra is configured"            a_sysctl r_sysctl net.ipv6.conf.all.accept_ra 0 0
reg 3.3.2.8  "L1S L1W" A "Ensure net.ipv6.conf.default.accept_ra is configured"        a_sysctl r_sysctl net.ipv6.conf.default.accept_ra 0 0

# =============================================================================
# 4 Host Based Firewall (UFW)
# =============================================================================
reg 4.1.1 "L1S L1W" A "Ensure ufw is installed" a_pkg_present r_pkg_present ufw
ufw_status() { ufw status verbose 2>/dev/null; }
a_4_1_2() {
  pkg_ok ufw || { out "ufw is not installed"; return $FAIL; }
  local rc=$PASS
  systemctl is-enabled ufw.service 2>/dev/null | grep -q '^enabled' || { out "ufw.service is not enabled"; rc=$FAIL; }
  systemctl is-active ufw.service 2>/dev/null | grep -q '^active' || { out "ufw.service is not active"; rc=$FAIL; }
  ufw_status | grep -q '^Status: active' || { out "ufw is not active (ufw enable)"; rc=$FAIL; }
  [ $rc = $PASS ] && out "ufw service enabled and firewall active"; return $rc
}
r_4_1_2() {
  local p; for p in $CIS_UFW_ALLOW_IN; do ufw allow in "$p" >/dev/null 2>&1 && out "ufw allow in $p (added before enabling, keeps remote access)"; done
  systemctl unmask ufw.service >/dev/null 2>&1; systemctl --now enable ufw.service >/dev/null 2>&1; ufw --force enable >/dev/null 2>&1; return 0
}
reg 4.1.2 "L1S L1W" A "Ensure ufw service is configured" a_4_1_2 r_4_1_2
a_ufw_default() { # direction regex
  pkg_ok ufw || { out "ufw is not installed"; return $FAIL; }
  local d; d="$(ufw_status | grep -Po '^Default:\s*\K.*')"
  [ -z "$d" ] && d="$(awk -F'"' '/^DEFAULT_INPUT_POLICY/{i=$2} /^DEFAULT_OUTPUT_POLICY/{o=$2} /^DEFAULT_FORWARD_POLICY/{f=$2} END{printf "%s (incoming), %s (outgoing), %s (routed)", tolower(i=="DROP"?"deny":i), tolower(o=="DROP"?"deny":o), tolower(f=="DROP"?"deny":f)}' /etc/default/ufw 2>/dev/null)"
  out "Default: $d"
  grep -Pq "\b($2)\s+\($1\)" <<< "$d" && return $PASS; return $FAIL
}
r_ufw_default() { # direction regex value
  if [ "$1" = outgoing ]; then local p; for p in $CIS_UFW_ALLOW_OUT; do ufw allow out "$p" >/dev/null 2>&1 && out "ufw allow out $p"; done; fi
  if [ "$1" = incoming ]; then local p; for p in $CIS_UFW_ALLOW_IN; do ufw allow in "$p" >/dev/null 2>&1; done; fi
  ufw default "$3" "$1" >/dev/null 2>&1; return 0
}
reg 4.1.3 "L1S L1W" A "Ensure ufw incoming default is configured" a_ufw_default r_ufw_default incoming 'deny|reject' deny
reg 4.1.4 "L2S L2W" A "Ensure ufw outgoing default is configured" a_ufw_default r_ufw_default outgoing 'deny|reject' deny
reg 4.1.5 "L1S L1W" A "Ensure ufw routed default is configured"   a_ufw_default r_ufw_default routed 'disabled|deny|reject' disabled

# =============================================================================
# 5 Access Control
# =============================================================================
# ---- 5.1 SSH server
SSHD_CFG=/etc/ssh/sshd_config
sshd_on() { pkg_ok openssh-server && [ -f "$SSHD_CFG" ] || return 1; [ -d /run/sshd ] || install -d -m 0755 /run/sshd 2>/dev/null; return 0; }
sshd_T() { "$(readlink -e /usr/sbin/sshd || readlink -e /sbin/sshd)" -T 2>/dev/null; }
sshd_v() { sshd_T | awk -v k="${1,,}" '$1==k { $1=""; sub(/^ /,""); print; exit }'; }
# Put KEY VALUE in a managed block at the top of sshd_config (before any Include/Match,
# so it takes precedence: sshd uses the first value it reads).
sshd_set() {
  local k="$1" v="$2"; bk "$SSHD_CFG"
  if ! grep -q '^# BEGIN CIS hardening' "$SSHD_CFG"; then
    { printf '%s\n' "# BEGIN CIS hardening (managed by cis_debian13.sh - keep above Include/Match)" "# END CIS hardening"; cat "$SSHD_CFG"; } > "$SSHD_CFG.cis.tmp" && cat "$SSHD_CFG.cis.tmp" > "$SSHD_CFG" && rm -f "$SSHD_CFG.cis.tmp"
  fi
  awk -v k="$k" -v v="$v" '
    /^# BEGIN CIS hardening/ {inb=1; print; next}
    /^# END CIS hardening/   { if (!done) print k " " v; inb=0; print; next}
    inb && tolower($1)==tolower(k) { if (!done) { print k " " v; done=1 }; next }
    {print}' "$SSHD_CFG" > "$SSHD_CFG.cis.tmp" && cat "$SSHD_CFG.cis.tmp" > "$SSHD_CFG" && rm -f "$SSHD_CFG.cis.tmp"
  [ -d /run/sshd ] || install -d -m 0755 /run/sshd 2>/dev/null
  if ! sshd -t 2>/dev/null; then
    warn "sshd -t failed after setting '$k $v' - restoring previous sshd_config"; cp -a "$CIS_BACKUP_DIR$SSHD_CFG" "$SSHD_CFG"; return 1
  fi
  POST_SSHD=1; return 0
}
# a_sshd KEY VALUE_REGEX (case-insensitive)
a_sshd() { sshd_on || { out "openssh-server not installed"; return $NA; }
  local v; v="$(sshd_v "$1")"; if [[ "${v,,}" =~ ^(${2,,})$ ]]; then out "$1 $v"; return $PASS; fi; out "$1 is '${v:-<unset>}' (expected ${2//|/ or })"; return $FAIL; }
r_sshd() { sshd_set "$1" "$3"; }

a_5_1_1() { sshd_on || { out "openssh-server not installed"; return $NA; }; local rc=$PASS f
  a_perm "$SSHD_CFG" 600 root root || rc=$FAIL
  for f in /etc/ssh/sshd_config.d/*.conf; do [ -e "$f" ] && { a_perm "$f" 600 root root || rc=$FAIL; }; done; return $rc; }
r_5_1_1() { chmod u-x,og-rwx "$SSHD_CFG"; chown root:root "$SSHD_CFG"; find /etc/ssh/sshd_config.d -type f -exec chmod u-x,og-rwx {} + -exec chown root:root {} + 2>/dev/null; return 0; }
reg 5.1.1 "L1S L1W" A "Ensure access to /etc/ssh/sshd_config is configured" a_5_1_1 r_5_1_1
hostkeys() { sshd_T | awk '$1=="hostkey"{print $2}'; }
a_5_1_2() { sshd_on || { out "openssh-server not installed"; return $NA; }; local rc=$PASS f
  for f in $(hostkeys); do [ -e "$f" ] && { a_perm "$f" 600 root root || rc=$FAIL; }; done; return $rc; }
r_5_1_2() { local f; for f in $(hostkeys); do [ -e "$f" ] && { chown root:root "$f"; chmod 0600 "$f"; }; done; return 0; }
reg 5.1.2 "L1S L1W" A "Ensure access to SSH private host key files is configured" a_5_1_2 r_5_1_2
a_5_1_3() { sshd_on || { out "openssh-server not installed"; return $NA; }; local rc=$PASS f
  for f in $(hostkeys); do [ -e "$f.pub" ] && { a_perm "$f.pub" 644 root root || rc=$FAIL; }; done; return $rc; }
r_5_1_3() { local f; for f in $(hostkeys); do [ -e "$f.pub" ] && { chown root:root "$f.pub"; chmod 0644 "$f.pub"; }; done; return 0; }
reg 5.1.3 "L1S L1W" A "Ensure access to SSH public host key files is configured" a_5_1_3 r_5_1_3
a_5_1_4() { sshd_on || { out "openssh-server not installed"; return $NA; }
  local l; l="$(sshd_T | grep -Pi '^\s*(allow|deny)(users|groups)\s+\S+')"; [ -n "$l" ] && { out "$(paste -sd';' <<< "$l")"; return $PASS; }
  out "No AllowUsers/AllowGroups/DenyUsers/DenyGroups configured"; return $FAIL; }
r_5_1_4() {
  [ -z "$CIS_SSH_ALLOW_GROUPS$CIS_SSH_ALLOW_USERS" ] && { out "Set CIS_SSH_ALLOW_GROUPS or CIS_SSH_ALLOW_USERS to automate (a wrong list locks everyone out)"; return 2; }
  [ -n "$CIS_SSH_ALLOW_GROUPS" ] && sshd_set AllowGroups "$CIS_SSH_ALLOW_GROUPS"
  [ -n "$CIS_SSH_ALLOW_USERS" ] && sshd_set AllowUsers "$CIS_SSH_ALLOW_USERS"; return 0; }
reg 5.1.4 "L1S L1W" A "Ensure sshd access is configured" a_5_1_4 r_5_1_4
a_5_1_5() { sshd_on || { out "openssh-server not installed"; return $NA; }; local b; b="$(sshd_v banner)"
  [ -z "$b" ] || [ "$b" = none ] && { out "Banner is not set"; return $FAIL; }
  [ -e "$b" ] || { out "Banner file $b does not exist"; return $FAIL; }
  grep -Psqi -- "(\\\\v|\\\\r|\\\\m|\\\\s|\b$(os_id)\b)" "$b" && { out "Banner $b contains OS information"; return $FAIL; }; out "Banner $b"; return $PASS; }
r_5_1_5() { [ -s /etc/issue.net ] && ! grep -Psqi -- "(\\\\v|\\\\r|\\\\m|\\\\s|\b$(os_id)\b)" /etc/issue.net || { bk /etc/issue.net; printf '%s\n' "$CIS_BANNER" > /etc/issue.net; }; sshd_set Banner /etc/issue.net; }
reg 5.1.5 "L1S L1W" A "Ensure sshd Banner is configured" a_5_1_5 r_5_1_5
a_5_1_6() { sshd_on || { out "openssh-server not installed"; return $NA; }; local c; c="$(sshd_v ciphers)"
  if grep -Piq '(^|,)((3des|blowfish|cast128|aes(128|192|256))-cbc|arcfour(128|256)?|rijndael-cbc@lysator\.liu\.se)(,|$)' <<< "$c"; then out "weak ciphers enabled: $c"; return $FAIL; fi
  grep -q 'chacha20-poly1305' <<< "$c" && out "chacha20-poly1305 enabled: verify CVE-2023-48795 (Terrapin) is patched (OpenSSH >= 9.6 is)"
  out "ciphers: $c"; return $PASS; }
r_5_1_6() { sshd_set Ciphers "-3des-cbc,aes128-cbc,aes192-cbc,aes256-cbc,blowfish-cbc,cast128-cbc,arcfour,arcfour128,arcfour256,rijndael-cbc@lysator.liu.se"; }
reg 5.1.6 "L1S L1W" A "Ensure sshd Ciphers are configured" a_5_1_6 r_5_1_6
a_5_1_7() { sshd_on || { out "openssh-server not installed"; return $NA; }; local i c; i="$(sshd_v clientaliveinterval)"; c="$(sshd_v clientalivecountmax)"
  out "ClientAliveInterval $i ClientAliveCountMax $c"; [ "${i:-0}" -gt 0 ] && [ "${c:-0}" -gt 0 ] && return $PASS; return $FAIL; }
r_5_1_7() { sshd_set ClientAliveInterval 15 && sshd_set ClientAliveCountMax 3; }
reg 5.1.7 "L1S L1W" A "Ensure sshd ClientAliveInterval and ClientAliveCountMax are configured" a_5_1_7 r_5_1_7
reg 5.1.8  "L1W L2S" A "Ensure sshd DisableForwarding is enabled"        a_sshd r_sshd DisableForwarding yes yes
reg 5.1.9  "L1W L2S" A "Ensure sshd GSSAPIAuthentication is disabled"    a_sshd r_sshd GSSAPIAuthentication no no
reg 5.1.10 "L1S L1W" A "Ensure sshd HostbasedAuthentication is disabled" a_sshd r_sshd HostbasedAuthentication no no
reg 5.1.11 "L1S L1W" A "Ensure sshd IgnoreRhosts is enabled"             a_sshd r_sshd IgnoreRhosts yes yes
a_5_1_12() { sshd_on || { out "openssh-server not installed"; return $NA; }; local k; k="$(sshd_v kexalgorithms)"
  grep -Piq '(^|,)(diffie-hellman-group1-sha1|diffie-hellman-group14-sha1|diffie-hellman-group-exchange-sha1)(,|$)' <<< "$k" && { out "weak KexAlgorithms enabled: $k"; return $FAIL; }; out "kexalgorithms: $k"; return $PASS; }
r_5_1_12() { sshd_set KexAlgorithms "-diffie-hellman-group1-sha1,diffie-hellman-group14-sha1,diffie-hellman-group-exchange-sha1"; }
reg 5.1.12 "L1S L1W" A "Ensure sshd KexAlgorithms is configured" a_5_1_12 r_5_1_12
a_5_1_13() { sshd_on || { out "openssh-server not installed"; return $NA; }; local k v rc=$PASS; k="$(sshd_v kexalgorithms)"
  v="$("$(readlink -e /usr/sbin/sshd || readlink -e /sbin/sshd)" -V 2>&1 | grep -Psio 'openssh_\d+\.\d+' | awk -F_ '{print $2}')"; out "OpenSSH $v"
  grep -q 'sntrup761x25519-sha512' <<< "$k" || { out "sntrup761x25519-sha512 not enabled"; rc=$FAIL; }
  if awk -v v="$v" 'BEGIN{exit !(v+0 >= 9.9)}'; then grep -q 'mlkem768x25519-sha256' <<< "$k" || { out "mlkem768x25519-sha256 not enabled"; rc=$FAIL; }; fi
  [ $rc = $PASS ] && out "post-quantum KEX available"; return $rc; }
r_5_1_13() { # remove any explicit KexAlgorithms list that drops PQ algorithms, keep weak ones excluded
  sshd_set KexAlgorithms "-diffie-hellman-group1-sha1,diffie-hellman-group14-sha1,diffie-hellman-group-exchange-sha1"
  local f; for f in "$SSHD_CFG" /etc/ssh/sshd_config.d/*.conf; do [ -f "$f" ] || continue
    awk '/^# BEGIN CIS/{b=1} /^# END CIS/{b=0} !b && tolower($1)=="kexalgorithms" {found=1} END{exit !found}' "$f" && { bk "$f"; awk '/^# BEGIN CIS/{b=1} /^# END CIS/{b=0;print;next} !b && tolower($1)=="kexalgorithms" {print "# " $0; next} {print}' "$f" > "$f.t" && cat "$f.t" > "$f" && rm -f "$f.t"; }
  done; sshd -t 2>/dev/null; }
reg 5.1.13 "L1S L1W" A "Ensure sshd post-quantum cryptography key exchange algorithms are configured" a_5_1_13 r_5_1_13
a_5_1_14() { sshd_on || { out "openssh-server not installed"; return $NA; }; local v; v="$(sshd_v logingracetime)"; out "LoginGraceTime $v"; [ "${v:-0}" -ge 1 ] && [ "${v:-0}" -le 60 ] && return $PASS; return $FAIL; }
reg 5.1.14 "L1S L1W" A "Ensure sshd LoginGraceTime is configured" a_5_1_14 r_sshd LoginGraceTime x 60
reg 5.1.15 "L1S L1W" A "Ensure sshd LogLevel is configured" a_sshd r_sshd LogLevel 'VERBOSE|INFO' VERBOSE
a_5_1_16() { sshd_on || { out "openssh-server not installed"; return $NA; }; local m; m="$(sshd_v macs)"
  grep -Piq '(^|,)(hmac-md5|hmac-md5-96|hmac-ripemd160|hmac-sha1-96|umac-64@openssh\.com|hmac-md5-etm@openssh\.com|hmac-md5-96-etm@openssh\.com|hmac-ripemd160-etm@openssh\.com|hmac-sha1-96-etm@openssh\.com|umac-64-etm@openssh\.com|umac-128-etm@openssh\.com)(,|$)' <<< "$m" && { out "weak MACs enabled: $m"; return $FAIL; }; out "macs: $m"; return $PASS; }
r_5_1_16() { sshd_set MACs "-hmac-md5,hmac-md5-96,hmac-ripemd160,hmac-sha1-96,umac-64@openssh.com,hmac-md5-etm@openssh.com,hmac-md5-96-etm@openssh.com,hmac-ripemd160-etm@openssh.com,hmac-sha1-96-etm@openssh.com,umac-64-etm@openssh.com,umac-128-etm@openssh.com"; }
reg 5.1.16 "L1S L1W" A "Ensure sshd MACs are configured" a_5_1_16 r_5_1_16
a_sshd_le() { sshd_on || { out "openssh-server not installed"; return $NA; }; local v; v="$(sshd_v "$1")"; out "$1 $v"; [ -n "$v" ] && [ "$v" -le "$2" ] && return $PASS; return $FAIL; }
r_sshd_le() { sshd_set "$1" "$2"; }
reg 5.1.17 "L1S L1W" A "Ensure sshd MaxAuthTries is configured" a_sshd_le r_sshd_le MaxAuthTries 4
reg 5.1.18 "L1S L1W" A "Ensure sshd MaxSessions is configured"  a_sshd_le r_sshd_le MaxSessions 10
a_5_1_19() { sshd_on || { out "openssh-server not installed"; return $NA; }; local v; v="$(sshd_v maxstartups)"; out "MaxStartups $v"
  awk -v s="$v" 'BEGIN{n=split(s,a,":"); if (n<3) a[2]=a[3]=0; exit !(a[1]<=10 && a[2]<=30 && a[3]<=60)}' && return $PASS; return $FAIL; }
reg 5.1.19 "L1S L1W" A "Ensure sshd MaxStartups is configured" a_5_1_19 r_sshd_le MaxStartups 10:30:60
reg 5.1.20 "L1S L1W" A "Ensure sshd PermitEmptyPasswords is disabled" a_sshd r_sshd PermitEmptyPasswords no no
r_5_1_21() {
  local u ok=0; for u in $(getent group sudo | awk -F: '{print $4}' | tr ',' ' '); do [ "$u" != root ] && ok=1; done
  if [ $ok = 0 ] && [ "$CIS_SSH_FORCE_NO_ROOT" != yes ]; then out "No non-root member of group 'sudo' found: refusing to disable root SSH login (set CIS_SSH_FORCE_NO_ROOT=yes to override)"; return 2; fi
  sshd_set PermitRootLogin no; }
reg 5.1.21 "L1S L1W" A "Ensure sshd PermitRootLogin is disabled" a_sshd r_5_1_21 PermitRootLogin no
reg 5.1.22 "L1S L1W" A "Ensure sshd PermitUserEnvironment is disabled" a_sshd r_sshd PermitUserEnvironment no no
reg 5.1.23 "L1S L1W" A "Ensure sshd UsePAM is enabled" a_sshd r_sshd UsePAM yes yes

# ---- 5.2 sudo
SUDO_CIS=/etc/sudoers.d/60-cis
sudo_files() { echo /etc/sudoers; find /etc/sudoers.d -type f ! -name '*~' ! -name '*.*' 2>/dev/null; }
sudo_grep() { grep -PHs -- "$1" $(sudo_files) 2>/dev/null | grep -v ':\s*#'; }
sudo_add() { # line
  has visudo || { out "sudo/visudo not installed - install sudo first (5.2.1)"; return 1; }
  ensure_dir /etc/sudoers.d; bk "$SUDO_CIS"; touch "$SUDO_CIS"
  grep -qxF "$1" "$SUDO_CIS" || printf '%s\n' "$1" >> "$SUDO_CIS"; chmod 0440 "$SUDO_CIS"
  visudo -cf "$SUDO_CIS" >/dev/null 2>&1 || { warn "visudo check failed for $SUDO_CIS - reverting"; if [ -f "$CIS_BACKUP_DIR$SUDO_CIS" ]; then cp -a "$CIS_BACKUP_DIR$SUDO_CIS" "$SUDO_CIS"; else rm -f "$SUDO_CIS"; fi; return 1; }
}
sudo_comment() { # regex : comment out matching lines in all sudoers files, validating
  local f; for f in $(sudo_files); do grep -Pq -- "$1" "$f" || continue; bk "$f"
    sed -ri "/$2/s/^/# CIS: /" "$f"; visudo -cf "$f" >/dev/null 2>&1 || { cp -a "$CIS_BACKUP_DIR$f" "$f"; warn "could not edit $f safely"; }
  done
}
a_5_2_1() { if pkg_ok sudo || pkg_ok sudo-ldap; then out "sudo installed"; return $PASS; fi; out "sudo is not installed"; return $FAIL; }
r_5_2_1() { apt_inst sudo; }
reg 5.2.1 "L1S L1W" A "Ensure sudo is installed" a_5_2_1 r_5_2_1
a_5_2_2() { local rc=$FAIL; sudo_grep '^\s*Defaults\s+([^#\n\r]+,\s*)?use_pty\b' >/dev/null && { out "Defaults use_pty set"; rc=$PASS; } || out "Defaults use_pty not set"
  sudo_grep '^\s*Defaults\s+([^#\n\r]+,\s*)?!use_pty\b' >/dev/null && { out "!use_pty found"; rc=$FAIL; }; return $rc; }
r_5_2_2() { sudo_comment '^\s*Defaults\s+([^#\n\r]+,\s*)?!use_pty\b' '^\\s*Defaults.*!use_pty'; sudo_add "Defaults use_pty"; }
reg 5.2.2 "L1S L1W" A "Ensure sudo commands use pty" a_5_2_2 r_5_2_2
a_5_2_3() { local l; l="$(sudo_grep '^\s*Defaults\s+([^#]+,\s*)?logfile\s*=\s*(\"|'\'')?\H+(\"|'\'')?(,\s*\H+\s*)*\s*(#.*)?$')"; [ -n "$l" ] && { out "$l"; return $PASS; }; out "Defaults logfile not set"; return $FAIL; }
r_5_2_3() { sudo_add "Defaults logfile=\"$CIS_SUDO_LOGFILE\""; }
reg 5.2.3 "L1S L1W" A "Ensure sudo log file exists" a_5_2_3 r_5_2_3
a_5_2_4() { local l; l="$(sudo_grep '^[^#].*NOPASSWD')"; [ -z "$l" ] && { out "no NOPASSWD entries"; return $PASS; }; out "NOPASSWD found: $(paste -sd';' <<< "$l")"; return $FAIL; }
r_5_2_4() { out "Remove NOPASSWD tags with visudo after confirming no automation depends on them"; return 2; }
reg 5.2.4 "L2S L2W" A "Ensure users must provide password for escalation" a_5_2_4 r_5_2_4
a_5_2_5() { local l; l="$(sudo_grep '^[^#].*!authenticate')"; [ -z "$l" ] && { out "no !authenticate entries"; return $PASS; }; out "!authenticate found: $(paste -sd';' <<< "$l")"; return $FAIL; }
r_5_2_5() { sudo_comment '^[^#].*!authenticate' '^[^#].*!authenticate'; }
reg 5.2.5 "L1S L1W" A "Ensure re-authentication for privilege escalation is not disabled globally" a_5_2_5 r_5_2_5
a_5_2_6() { local v rc=$PASS; v="$(grep -rhoP 'timestamp_timeout=\K-?[0-9.]+' $(sudo_files) 2>/dev/null)"
  if [ -n "$v" ]; then local x; for x in $v; do awk -v x="$x" 'BEGIN{exit !(x<0 || x>15)}' && { out "timestamp_timeout=$x"; rc=$FAIL; }; done; [ $rc = $PASS ] && out "timestamp_timeout=$(paste -sd, <<< "$v")"
  else v="$(sudo -V 2>/dev/null | grep -Pio 'timestamp\s+timeout:\s*\K-?[0-9.]+')"; out "default timestamp timeout: ${v:-unknown} minutes"; awk -v x="${v:-5}" 'BEGIN{exit !(x<0 || x>15)}' && rc=$FAIL; fi; return $rc; }
r_5_2_6() { local f; for f in $(sudo_files); do grep -Pq 'timestamp_timeout=' "$f" && [ "$f" != "$SUDO_CIS" ] && { bk "$f"; sed -ri "s/timestamp_timeout=-?[0-9.]+/timestamp_timeout=$CIS_SUDO_TIMEOUT/" "$f"; }; done; sudo_add "Defaults timestamp_timeout=$CIS_SUDO_TIMEOUT"; }
reg 5.2.6 "L1S L1W" A "Ensure sudo timestamp_timeout is configured" a_5_2_6 r_5_2_6
a_5_2_7() { local l g; l="$(grep -Pi '^\s*auth\s+(required|requisite)\s+pam_wheel\.so\s+(\S+\s+)*use_uid\s+(\S+\s+)*group=\S+' /etc/pam.d/su 2>/dev/null)"
  [ -z "$l" ] && { out "pam_wheel.so use_uid group=<group> not set in /etc/pam.d/su"; return $FAIL; }
  g="$(grep -Po 'group=\K\S+' <<< "$l")"; local m; m="$(getent group "$g" | awk -F: '{print $4}')"
  [ -n "$m" ] && { out "su group '$g' is not empty: $m"; return $FAIL; }; out "su restricted to empty group '$g'"; return $PASS; }
r_5_2_7() { getent group "$CIS_SU_GROUP" >/dev/null || groupadd "$CIS_SU_GROUP"; bk /etc/pam.d/su
  if grep -Pq '^\s*#?\s*auth\s+required\s+pam_wheel\.so' /etc/pam.d/su; then sed -ri "0,/^\s*#?\s*auth\s+required\s+pam_wheel\.so.*/s//auth required pam_wheel.so use_uid group=$CIS_SU_GROUP/" /etc/pam.d/su
  else sed -i "1a auth required pam_wheel.so use_uid group=$CIS_SU_GROUP" /etc/pam.d/su; fi
  local m; m="$(getent group "$CIS_SU_GROUP" | awk -F: '{print $4}')"; [ -n "$m" ] && out "Group $CIS_SU_GROUP has members ($m); remove them per policy"; return 0; }
reg 5.2.7 "L1S L1W" A "Ensure access to the su command is restricted" a_5_2_7 r_5_2_7

# ---- 5.3 PAM
a_pkg_latest() { pkg_ok "$1" || { out "$1 is not installed"; return $FAIL; }
  local i c; i="$(dpkg-query -W -f='${Version}' "$1")"; c="$(apt-cache policy "$1" 2>/dev/null | awk '/Candidate:/{print $2}')"
  out "$1 installed $i (candidate $c)"; [ -z "$c" ] || [ "$c" = "(none)" ] || [ "$c" = "$i" ] && return $PASS; return $FAIL; }
r_pkg_latest() { apt_inst "$1"; }
reg 5.3.1.1 "L1S L1W" A "Ensure latest version of pam is installed"              a_pkg_latest r_pkg_latest libpam-runtime
reg 5.3.1.2 "L1S L1W" A "Ensure latest version of libpam-modules is installed"   a_pkg_latest r_pkg_latest libpam-modules
reg 5.3.1.3 "L1S L1W" A "Ensure latest version of libpam-pwquality is installed" a_pkg_latest r_pkg_latest libpam-pwquality

PAMCFG=/usr/share/pam-configs
pam_update() { DEBIAN_FRONTEND=noninteractive pam-auth-update --enable "$@" >/dev/null 2>&1 || pam-auth-update --package >/dev/null 2>&1; }
pam_has() { grep -Pq "$2" "/etc/pam.d/$1" 2>/dev/null; }
a_5_3_2_1() { local rc=$PASS f; for f in common-account common-auth common-password common-session; do pam_has "$f" '^\s*[^#\n\r]+\s+pam_unix\.so\b' || { out "pam_unix.so missing from $f"; rc=$FAIL; }; done; [ $rc = $PASS ] && out "pam_unix enabled"; return $rc; }
r_5_3_2_1() { bk /etc/pam.d/common-{account,auth,password,session}; pam_update unix; }
reg 5.3.2.1 "L1S L1W" A "Ensure pam_unix module is enabled" a_5_3_2_1 r_5_3_2_1
a_5_3_2_2() { local rc=$PASS
  pam_has common-auth '^\s*auth\s+\S+\s+pam_faillock\.so\s+([^#\n\r]+\s+)?preauth' || { out "pam_faillock preauth missing in common-auth"; rc=$FAIL; }
  pam_has common-auth '^\s*auth\s+\S+\s+pam_faillock\.so\s+([^#\n\r]+\s+)?authfail' || { out "pam_faillock authfail missing in common-auth"; rc=$FAIL; }
  pam_has common-account '^\s*account\s+\S+\s+pam_faillock\.so\b' || { out "pam_faillock missing in common-account"; rc=$FAIL; }
  [ $rc = $PASS ] && out "pam_faillock enabled"; return $rc; }
r_5_3_2_2() {
  bk /etc/pam.d/common-{auth,account} "$PAMCFG/faillock" "$PAMCFG/faillock_notify"
  printf '%s\n' 'Name: Enable pam_faillock to deny access' 'Default: yes' 'Priority: 0' 'Auth-Type: Primary' 'Auth:' '	[default=die]	pam_faillock.so authfail' > "$PAMCFG/faillock"
  printf '%s\n' 'Name: Notify of failed login attempts and reset count upon success' 'Default: yes' 'Priority: 1024' 'Auth-Type: Primary' 'Auth:' '	requisite	pam_faillock.so preauth' 'Account-Type: Primary' 'Account:' '	required	pam_faillock.so' > "$PAMCFG/faillock_notify"
  pam_update faillock faillock_notify; }
reg 5.3.2.2 "L1S L1W" A "Ensure pam_faillock module is enabled" a_5_3_2_2 r_5_3_2_2
a_5_3_2_3() { pam_has common-password '^\s*password\s+(requisite|required)\s+pam_pwquality\.so\b' && { out "pam_pwquality enabled"; return $PASS; }; out "pam_pwquality not in common-password"; return $FAIL; }
r_5_3_2_3() { pkg_ok libpam-pwquality || apt_inst libpam-pwquality; pkg_ok libpam-pwquality || { out "libpam-pwquality could not be installed - not enabling pam_pwquality"; return 2; }; bk /etc/pam.d/common-password
  local p; p="$(grep -Pl -- '\bpam_pwquality\.so\b' $PAMCFG/* 2>/dev/null | head -1)"
  if [ -z "$p" ]; then p="$PAMCFG/pwquality"; printf '%s\n' 'Name: Pwquality password strength checking' 'Default: yes' 'Priority: 1024' 'Conflicts: cracklib' 'Password-Type: Primary' 'Password:' '	requisite	pam_pwquality.so retry=3' > "$p"; fi
  pam_update "$(basename "$p")"; }
reg 5.3.2.3 "L1S L1W" A "Ensure pam_pwquality module is enabled" a_5_3_2_3 r_5_3_2_3
a_5_3_2_4() { pam_has common-password '^\s*password\s+(requisite|required)\s+pam_pwhistory\.so\b' && { out "pam_pwhistory enabled"; return $PASS; }; out "pam_pwhistory not in common-password"; return $FAIL; }
r_5_3_2_4() { bk /etc/pam.d/common-password; local p; p="$(grep -Pl -- '\bpam_pwhistory\.so\b' $PAMCFG/* 2>/dev/null | head -1)"
  if [ -z "$p" ]; then p="$PAMCFG/pwhistory"; printf '%s\n' 'Name: pwhistory password history checking' 'Default: yes' 'Priority: 1024' 'Password-Type: Primary' 'Password:' '	requisite	pam_pwhistory.so use_authtok' > "$p"; fi
  pam_update "$(basename "$p")"; }
reg 5.3.2.4 "L1S L1W" A "Ensure pam_pwhistory module is enabled" a_5_3_2_4 r_5_3_2_4

# remove an argument from a module line in pam-auth-update profiles, then rebuild
pam_strip_arg() { # module argregex
  local f ch=0; for f in $(grep -Pl -- "\b$1\.so\s+([^#\n\r]+\s+)?$2" $PAMCFG/* 2>/dev/null); do bk "$f"; sed -ri "/$1\.so/s/\s+$2(=\S*)?//g" "$f"; ch=1; done
  [ $ch = 1 ] && pam-auth-update --package >/dev/null 2>&1; return 0; }
pam_arg_used() { grep -Pls -- "\b$1\.so\s+([^#\n\r]+\s+)?$2" /etc/pam.d/common-{auth,account,password,session} $PAMCFG/* 2>/dev/null | paste -sd' '; }
# files where a module argument has a value that fails the awk test. A compliant argument is allowed by the CIS audit text.
pam_arg_bad() { # module arg test(awk expr on v)
  local f v; for f in $(pam_arg_used "$1" "$2\s*="); do while read -r v; do awk -v v="$v" "BEGIN{exit !($3)}" || { echo "$f"; break; }; done < <(grep -P -- "^[^#]*\b$1\.so\b" "$f" | grep -oP -- "\b$2\s*=\s*\K-?\d+"); done | paste -sd' '; }
FLCONF=/etc/security/faillock.conf
a_5_3_3_1_1() { local v rc=$PASS u; v="$(get_kv $FLCONF deny)"; out "faillock.conf deny = ${v:-<unset, default 3>}"
  [ -n "$v" ] && { [ "$v" -ge 1 ] && [ "$v" -le 5 ] || rc=$FAIL; }; [ -z "$v" ] && rc=$FAIL
  u="$(pam_arg_bad pam_faillock deny 'v>=1 && v<=5')"; [ -n "$u" ] && { out "deny argument not 1-5 in: $u"; rc=$FAIL; }; return $rc; }
r_5_3_3_1_1() { set_kv $FLCONF deny "$CIS_FAILLOCK_DENY"; pam_strip_arg pam_faillock 'deny'; }
reg 5.3.3.1.1 "L1S L1W" A "Ensure password failed attempts lockout is configured" a_5_3_3_1_1 r_5_3_3_1_1
a_5_3_3_1_2() { local v rc=$PASS u; v="$(get_kv $FLCONF unlock_time)"; out "faillock.conf unlock_time = ${v:-<unset, default 600>}"
  [ -n "$v" ] && { [ "$v" -eq 0 ] || [ "$v" -ge 900 ]; } || rc=$FAIL
  u="$(pam_arg_bad pam_faillock unlock_time 'v==0 || v>=900')"; [ -n "$u" ] && { out "unlock_time argument not 0 or 900+ in: $u"; rc=$FAIL; }; return $rc; }
r_5_3_3_1_2() { set_kv $FLCONF unlock_time "$CIS_FAILLOCK_UNLOCK"; pam_strip_arg pam_faillock 'unlock_time'; }
reg 5.3.3.1.2 "L1S L1W" A "Ensure password unlock time is configured" a_5_3_3_1_2 r_5_3_3_1_2
a_5_3_3_1_3() { local rc=$PASS r; grep -Pq '^\s*even_deny_root\b' $FLCONF 2>/dev/null || { out "even_deny_root not set in faillock.conf"; rc=$FAIL; }
  r="$(get_kv $FLCONF root_unlock_time)"; [ -n "$r" ] && [ "$r" -lt 60 ] && { out "root_unlock_time=$r (< 60)"; rc=$FAIL; }
  local u; u="$(pam_arg_used pam_faillock '(even_deny_root|root_unlock_time)')"; [ -n "$u" ] && { out "even_deny_root/root_unlock_time also set in: $u"; rc=$FAIL; }
  [ $rc = $PASS ] && out "even_deny_root set"; return $rc; }
r_5_3_3_1_3() { set_flag $FLCONF even_deny_root; local r; r="$(get_kv $FLCONF root_unlock_time)"; [ -n "$r" ] && [ "$r" -lt 60 ] && set_kv $FLCONF root_unlock_time 60; pam_strip_arg pam_faillock '(even_deny_root|root_unlock_time)'; }
reg 5.3.3.1.3 "L2S L2W" A "Ensure password failed attempts lockout includes root account" a_5_3_3_1_3 r_5_3_3_1_3

PWQ=/etc/security/pwquality.conf; PWQD=/etc/security/pwquality.conf.d
pwq_val() { local f v=""; for f in $PWQ $PWQD/*.conf; do [ -f "$f" ] || continue; local x; x="$(get_kv "$f" "$1")"; [ -n "$x" ] && v="$x"; done; echo "$v"; }
pwq_set() { # key value
  [ -f $PWQ ] && grep -Pq "^\s*$1\s*=" $PWQ && { bk $PWQ; sed -ri "s/^\s*$1\s*=/# &/" $PWQ; }
  local f; for f in $PWQD/*.conf; do [ -f "$f" ] && [ "$f" != "$PWQD/50-cis.conf" ] && grep -Pq "^\s*$1\s*=" "$f" && { bk "$f"; sed -ri "s/^\s*$1\s*=/# &/" "$f"; }; done
  set_kv "$PWQD/50-cis.conf" "$1" "$2"; pam_strip_arg pam_pwquality "$1"; }
# a_pwq KEY TEST(awk expr on v)
a_pwq() { local v rc=$PASS u; v="$(pwq_val "$1")"; out "$1 = ${v:-<unset>}"
  awk -v v="$v" "BEGIN{exit !($2)}" || rc=$FAIL
  u="$(pam_arg_bad pam_pwquality "$1" "$2")"; [ -n "$u" ] && { out "$1 argument on the pam_pwquality line is not compliant in: $u"; rc=$FAIL; }; return $rc; }
r_pwq() { pwq_set "$1" "$3"; }
reg 5.3.3.2.1 "L1S L1W" A "Ensure password number of changed characters is configured" a_pwq r_pwq difok 'v!="" && v>=2' "$CIS_PW_DIFOK"
reg 5.3.3.2.2 "L1S L1W" A "Ensure password length is configured" a_pwq r_pwq minlen 'v!="" && v>=14' "$CIS_PW_MINLEN"
a_5_3_3_2_3() { local m d u l o; m="$(pwq_val minclass)"; d="$(pwq_val dcredit)"; u="$(pwq_val ucredit)"; l="$(pwq_val lcredit)"; o="$(pwq_val ocredit)"
  out "minclass=${m:-unset} dcredit=${d:-unset} ucredit=${u:-unset} lcredit=${l:-unset} ocredit=${o:-unset}"
  local x; x="$(pam_arg_used pam_pwquality '(minclass|[dulo]credit)')"; [ -n "$x" ] && { out "complexity args on pam_pwquality line in: $x"; return $FAIL; }
  out "Verify these values meet site policy (CIS example: minclass = 3, or [dulo]credit = -1)"; [ -z "$m$d$u$l$o" ] && return $FAIL; return $MANUAL; }
r_5_3_3_2_3() { pam_strip_arg pam_pwquality '(minclass|[dulo]credit)'; pwq_set minclass "$CIS_PW_MINCLASS"; out "minclass set to $CIS_PW_MINCLASS"; return 0; }
reg 5.3.3.2.3 "L1S L1W" M "Ensure password complexity is configured" a_5_3_3_2_3 r_5_3_3_2_3
reg 5.3.3.2.4 "L1S L1W" A "Ensure password same consecutive characters is configured" a_pwq r_pwq maxrepeat 'v!="" && v>=1 && v<=3' "$CIS_PW_MAXREPEAT"
reg 5.3.3.2.5 "L1S L1W" A "Ensure password maximum sequential characters is configured" a_pwq r_pwq maxsequence 'v!="" && v>=1 && v<=3' "$CIS_PW_MAXSEQUENCE"
a_pwq_not0() { local v rc=$PASS u; v="$(pwq_val "$1")"; out "$1 = ${v:-<unset, default enabled>}"; [ "$v" = 0 ] && rc=$FAIL
  u="$(grep -Pls -- "\bpam_pwquality\.so\s+([^#\n\r]+\s+)?$1=0\b" /etc/pam.d/common-password $PAMCFG/* 2>/dev/null | paste -sd' ')"; [ -n "$u" ] && { out "$1=0 on pam_pwquality line in: $u"; rc=$FAIL; }; return $rc; }
r_pwq_not0() { local f; for f in $PWQ $PWQD/*.conf; do [ -f "$f" ] && grep -Pq "^\s*$1\s*=\s*0\b" "$f" && { bk "$f"; sed -ri "s/^\s*$1\s*=\s*0/# &/" "$f"; }; done; pam_strip_arg pam_pwquality "$1"; }
reg 5.3.3.2.6 "L1S L1W" A "Ensure password dictionary check is enabled" a_pwq_not0 r_pwq_not0 dictcheck
reg 5.3.3.2.7 "L1S L1W" A "Ensure password quality checking is enforced" a_pwq_not0 r_pwq_not0 enforcing
a_5_3_3_2_8() { local f; for f in $PWQ $PWQD/*.conf; do [ -f "$f" ] && grep -Pq '^\s*enforce_for_root\b' "$f" && { out "enforce_for_root set in $f"; return $PASS; }; done; out "enforce_for_root not set"; return $FAIL; }
r_5_3_3_2_8() { set_flag "$PWQD/50-cis.conf" enforce_for_root; }
reg 5.3.3.2.8 "L1S L1W" A "Ensure password quality is enforced for the root user" a_5_3_3_2_8 r_5_3_3_2_8

PWH=/etc/security/pwhistory.conf
a_5_3_3_3_1() { local v rc=$PASS u; v="$(get_kv $PWH remember)"; out "pwhistory.conf remember = ${v:-<unset>}"; [ -n "$v" ] && [ "$v" -ge 24 ] || rc=$FAIL
  u="$(pam_arg_used pam_pwhistory 'remember')"; [ -n "$u" ] && { out "remember also on pam_pwhistory line in: $u"; rc=$FAIL; }; return $rc; }
r_5_3_3_3_1() { set_kv $PWH remember "$CIS_PW_REMEMBER"; pam_strip_arg pam_pwhistory 'remember'; }
reg 5.3.3.3.1 "L1S L1W" A "Ensure password history remember is configured" a_5_3_3_3_1 r_5_3_3_3_1
a_5_3_3_3_2() { grep -Pq '^\s*enforce_for_root\b' $PWH 2>/dev/null && { out "enforce_for_root set in $PWH"; return $PASS; }
  pam_has common-password 'pam_pwhistory\.so\s+([^#\n\r]+\s+)?enforce_for_root' && { out "enforce_for_root set on pam_pwhistory line"; return $PASS; }; out "enforce_for_root not set for pwhistory"; return $FAIL; }
r_5_3_3_3_2() { set_flag $PWH enforce_for_root; pam_strip_arg pam_pwhistory 'enforce_for_root'; }
reg 5.3.3.3.2 "L1S L1W" A "Ensure password history is enforced for the root user" a_5_3_3_3_2 r_5_3_3_3_2
# NOTE: use_authtok is a pam_pwhistory *module argument* (pwhistory.conf does not support it),
# so the script keeps it on the pam_pwhistory line in common-password.
a_5_3_3_3_3() { pam_has common-password '^\s*password\s+[^#\n\r]+\s+pam_pwhistory\.so\s+([^#\n\r]+\s+)?use_authtok\b' && { out "use_authtok on pam_pwhistory line"; return $PASS; }
  grep -Pqi '^\s*use_authtok\b' $PWH 2>/dev/null && { out "use_authtok in $PWH"; return $PASS; }; out "use_authtok not set for pam_pwhistory"; return $FAIL; }
r_5_3_3_3_3() { local f; for f in $(grep -Pl -- '\bpam_pwhistory\.so\b' $PAMCFG/* 2>/dev/null); do grep -Pq 'pam_pwhistory\.so\s+([^#\n\r]+\s+)?use_authtok' "$f" || { bk "$f"; sed -ri 's/(pam_pwhistory\.so)/\1 use_authtok/' "$f"; }; done; pam-auth-update --package >/dev/null 2>&1; return 0; }
reg 5.3.3.3.3 "L1S L1W" A "Ensure pam_pwhistory includes use_authtok" a_5_3_3_3_3 r_5_3_3_3_3

a_5_3_3_4_1() { local l; l="$(grep -PH -- '^\h*([^#\n\r]+\h+)?pam_unix\.so\h+([^#\n\r]+\h+)?nullok\b' /etc/pam.d/common-{password,auth,account,session,session-noninteractive} 2>/dev/null)"; [ -z "$l" ] && { out "nullok not used"; return $PASS; }; out "nullok found: $(paste -sd';' <<< "$l")"; return $FAIL; }
r_5_3_3_4_1() { local f; for f in $(grep -Pl -- 'pam_unix\.so\s+([^#\n\r]+\s+)?nullok' $PAMCFG/* 2>/dev/null); do bk "$f"; sed -ri '/pam_unix\.so/s/\s+nullok\b//g' "$f"; done; bk /etc/pam.d/common-{auth,password}; pam_update unix; }
reg 5.3.3.4.1 "L1S L1W" A "Ensure pam_unix does not include nullok" a_5_3_3_4_1 r_5_3_3_4_1
a_5_3_3_4_2() { local l; l="$(grep -PH -- '^\h*([^#\n\r]+\h+)?pam_unix\.so\h+([^#\n\r]+\h+)?remember\b' /etc/pam.d/common-{password,auth,account,session,session-noninteractive} 2>/dev/null)"; [ -z "$l" ] && { out "remember not used on pam_unix"; return $PASS; }; out "remember found: $l"; return $FAIL; }
r_5_3_3_4_2() { local f; for f in $(grep -Pl -- 'pam_unix\.so\s+([^#\n\r]+\s+)?remember' $PAMCFG/* 2>/dev/null); do bk "$f"; sed -ri '/pam_unix\.so/s/\s+remember=\S+//g' "$f"; done; bk /etc/pam.d/common-password; pam_update unix; }
reg 5.3.3.4.2 "L1S L1W" A "Ensure pam_unix does not include remember" a_5_3_3_4_2 r_5_3_3_4_2
a_5_3_3_4_3() { pam_has common-password '^\s*password\s+([^#\n\r]+)\s+pam_unix\.so\s+([^#\n\r]+\s+)?(sha512|yescrypt)\b' && { out "pam_unix uses sha512/yescrypt"; return $PASS; }; out "pam_unix password line has no sha512/yescrypt"; return $FAIL; }
r_5_3_3_4_3() { local f a; a="${CIS_ENCRYPT_METHOD,,}"; for f in $(awk '/Password-Type:/{f=1;next} /-Type:/{f=0} f && /pam_unix\.so/ {print FILENAME}' $PAMCFG/* 2>/dev/null | sort -u); do
    bk "$f"; awk -v a="$a" '/Password(-Initial)?:/{p=1} /^[A-Z][a-z]+(-[A-Z][a-z]+)?:/ && !/Password/{p=0} p && /pam_unix\.so/ && !/(sha512|yescrypt)/ {sub(/pam_unix\.so/,"pam_unix.so " a)} {print}' "$f" > "$f.t" && cat "$f.t" > "$f" && rm -f "$f.t"; done
  bk /etc/pam.d/common-password; pam_update unix; }
reg 5.3.3.4.3 "L1S L1W" A "Ensure pam_unix includes a strong password hashing algorithm" a_5_3_3_4_3 r_5_3_3_4_3
a_5_3_3_4_4() { pam_has common-password '^\s*password\s+([^#\n\r]+)\s+pam_unix\.so\s+([^#\n\r]+\s+)?use_authtok\b' && { out "pam_unix uses use_authtok"; return $PASS; }; out "use_authtok missing on pam_unix password line"; return $FAIL; }
r_5_3_3_4_4() { local f; for f in $(awk '/Password-Type:/{f=1;next} /-Type:/{f=0} f && /pam_unix\.so/ {print FILENAME}' $PAMCFG/* 2>/dev/null | sort -u); do
    bk "$f"; awk '/^Password:/{p=1;print;next} /^[A-Z][A-Za-z-]+:/{p=0} p && /pam_unix\.so/ && !/use_authtok/ {sub(/pam_unix\.so/,"pam_unix.so use_authtok")} {print}' "$f" > "$f.t" && cat "$f.t" > "$f" && rm -f "$f.t"; done
  bk /etc/pam.d/common-password; pam_update unix; }
reg 5.3.3.4.4 "L1S L1W" A "Ensure pam_unix includes use_authtok" a_5_3_3_4_4 r_5_3_3_4_4

# ---- 5.4 User accounts and environment
LD=/etc/login.defs
pw_users() { awk -F: '($2~/^\$.+\$/){print $1}' /etc/shadow; }
a_ld() { # key awk-test shadow-field shadow-test(awk on f)
  local v rc=$PASS bad; v="$(awk -v k="$1" '$1==k{v=$2} END{print v}' $LD)"; out "$1 = ${v:-<unset>}"
  awk -v v="$v" "BEGIN{exit !($2)}" || rc=$FAIL
  if [ -n "$3" ]; then bad="$(awk -F: -v n="$3" "(\$2~/^\\\$.+\\\$/) { f=\$n; if ($4) print \$1\"(\"f\")\" }" /etc/shadow | paste -sd' ')"; [ -n "$bad" ] && { out "users not compliant: $bad"; rc=$FAIL; }; fi
  return $rc; }
r_ld() { # key value chage-flag shadowfield awk-test
  set_kv $LD "$1" "$2" " "; [ -n "$3" ] || return 0
  local u; for u in $(awk -F: -v n="$4" "(\$2~/^\\\$.+\\\$/) { f=\$n; if ($5) print \$1 }" /etc/shadow); do chage "$3" "$2" "$u"; done; return 0; }
a_5_4_1_1() { a_ld PASS_MAX_DAYS 'v!="" && v>0 && v<=365' 5 'f>365 || f<1 || f==""'; }
r_5_4_1_1() { r_ld PASS_MAX_DAYS "$CIS_PASS_MAX_DAYS" --maxdays 5 'f>365 || f<1 || f==""'; }
reg 5.4.1.1 "L1S L1W" A "Ensure password expiration is configured" a_5_4_1_1 r_5_4_1_1
a_5_4_1_2() { a_ld PASS_MIN_DAYS 'v!="" && v>0' 4 'f<1 || f==""'; }
r_5_4_1_2() { r_ld PASS_MIN_DAYS "$CIS_PASS_MIN_DAYS" --mindays 4 'f<1 || f==""'; }
reg 5.4.1.2 "L2S L2W" M "Ensure minimum password days is configured" a_5_4_1_2 r_5_4_1_2
a_5_4_1_3() { a_ld PASS_WARN_AGE 'v!="" && v>=7' 6 'f<7 || f==""'; }
r_5_4_1_3() { r_ld PASS_WARN_AGE "$CIS_PASS_WARN_AGE" --warndays 6 'f<7 || f==""'; }
reg 5.4.1.3 "L1S L1W" A "Ensure password expiration warning days is configured" a_5_4_1_3 r_5_4_1_3
a_5_4_1_4() { a_ld ENCRYPT_METHOD 'toupper(v)=="SHA512" || toupper(v)=="YESCRYPT"'; }
r_5_4_1_4() { set_kv $LD ENCRYPT_METHOD "$CIS_ENCRYPT_METHOD" " "; }
reg 5.4.1.4 "L1S L1W" A "Ensure strong password hashing algorithm is configured" a_5_4_1_4 r_5_4_1_4
a_5_4_1_5() { local v rc=$PASS bad; v="$(useradd -D | awk -F= '/^INACTIVE/{print $2}')"; out "useradd default INACTIVE=$v"
  [ -n "$v" ] && [ "$v" -ge 0 ] && [ "$v" -le 45 ] || rc=$FAIL
  bad="$(awk -F: '($2~/^\$.+\$/) {if($7 > 45 || $7 < 0 || $7=="") print $1}' /etc/shadow | paste -sd' ')"; [ -n "$bad" ] && { out "users with INACTIVE > 45 or unset: $bad"; rc=$FAIL; }; return $rc; }
r_5_4_1_5() { useradd -D -f "$CIS_INACTIVE_DAYS"; local u; for u in $(awk -F: '($2~/^\$.+\$/) {if($7 > 45 || $7 < 0 || $7=="") print $1}' /etc/shadow); do chage --inactive "$CIS_INACTIVE_DAYS" "$u"; done; return 0; }
reg 5.4.1.5 "L1S L1W" A "Ensure inactive password lock is configured" a_5_4_1_5 r_5_4_1_5
a_5_4_1_6() { local now bad=() u d; now=$(( $(date +%s) / 86400 ))
  while IFS=: read -r u d; do [ -n "$d" ] && [ "$d" -gt "$now" ] && bad+=("$u"); done < <(awk -F: '($2~/^\$.+\$/){print $1":"$3}' /etc/shadow)
  [ ${#bad[@]} -eq 0 ] && { out "no future password change dates"; return $PASS; }; out "future last-change date: ${bad[*]}"; return $FAIL; }
reg 5.4.1.6 "L1S L1W" A "Ensure all users last password change date is in the past" a_5_4_1_6 -

a_5_4_2_1() { local l; l="$(awk -F: '($3 == 0) {print $1}' /etc/passwd | paste -sd' ')"; out "UID 0 accounts: $l"; [ "$l" = root ] && return $PASS; return $FAIL; }
reg 5.4.2.1 "L1S L1W" A "Ensure root is the only UID 0 account" a_5_4_2_1 -
a_5_4_2_2() { local l; l="$(awk -F: '($1 !~ /^(sync|shutdown|halt|operator)/ && $4=="0") {print $1}' /etc/passwd | paste -sd' ')"; out "GID 0 users: $l"; [ "$l" = root ] && return $PASS; return $FAIL; }
reg 5.4.2.2 "L1S L1W" A "Ensure root is the only GID 0 account" a_5_4_2_2 -
a_5_4_2_3() { local l; l="$(awk -F: '$3=="0"{print $1}' /etc/group | paste -sd' ')"; out "GID 0 groups: $l"; [ "$l" = root ] && return $PASS; return $FAIL; }
reg 5.4.2.3 "L1S L1W" A "Ensure group root is the only GID 0 group" a_5_4_2_3 -
a_5_4_2_4() { local s; s="$(passwd -S root 2>/dev/null | awk '$2 ~ /^(P|L)/ {print $2}')"; [ -n "$s" ] && { out "root password status: $s"; return $PASS; }; out "root has no password and is not locked"; return $FAIL; }
r_5_4_2_4() { usermod -L root; out "root account locked (set a password with 'passwd root' if direct root login is needed)"; return 0; }
reg 5.4.2.4 "L1S L1W" A "Ensure root account access is controlled" a_5_4_2_4 r_5_4_2_4
a_5_4_2_5() { local p rc=$PASS d; p="$(sudo -Hiu root env 2>/dev/null | grep '^PATH=' | cut -d= -f2)"; [ -z "$p" ] && p="$(su - root -c 'echo $PATH' 2>/dev/null)"
  out "root PATH: $p"; grep -q '::' <<< "$p" && { out "empty directory (::) in PATH"; rc=$FAIL; }; grep -Pq ':\h*$' <<< "$p" && { out "trailing : in PATH"; rc=$FAIL; }
  for d in ${p//:/ }; do
    [ "$d" = . ] && { out "current directory (.) in PATH"; rc=$FAIL; continue; }
    if [ -d "$d" ]; then local m u; read -r m u < <(stat -Lc '%a %U' "$d"); (( 8#$m & 8#022 )) && { out "$d mode $m (more permissive than 0755)"; rc=$FAIL; }; [ "$u" != root ] && { out "$d owned by $u"; rc=$FAIL; }
    else out "$d is not a directory"; rc=$FAIL; fi; done; return $rc; }
reg 5.4.2.5 "L1S L1W" A "Ensure root path integrity" a_5_4_2_5 -
a_5_4_2_6() { local l; l="$(grep -Psi -- '^\h*umask\h+(([0-7][0-7][01][0-7]\b|[0-7][0-7][0-7][0-6]\b)|([0-7][01][0-7]\b|[0-7][0-7][0-6]\b)|(u=[rwx]{1,3},)?(((g=[rx]?[rx]?w[rx]?[rx]?\b)(,o=[rwx]{1,3})?)|((g=[wrx]{1,3},)?o=[wrx]{1,3}\b)))' /root/.bash_profile /root/.bashrc /root/.profile 2>/dev/null)"
  [ -z "$l" ] && { out "root umask is 027 or stricter (or not set)"; return $PASS; }; out "weak umask: $l"; return $FAIL; }
r_5_4_2_6() { local f; for f in /root/.bash_profile /root/.bashrc /root/.profile; do [ -f "$f" ] && grep -Pq '^\s*umask\s' "$f" && { bk "$f"; sed -ri 's/^\s*umask\s+\S+/umask 027/' "$f"; }; done; return 0; }
reg 5.4.2.6 "L1S L1W" A "Ensure root user umask is configured" a_5_4_2_6 r_5_4_2_6
sys_login_accts() { local pat; pat="$(valid_shells_re)"; awk -v pat="$pat" -v m="$(uid_min)" -F: '($1!~/^(root|halt|sync|shutdown|nfsnobody)$/ && ($3<m || $3 == 65534) && $(NF) ~ pat) {print $1}' /etc/passwd; }
a_5_4_2_7() { local l; l="$(sys_login_accts | paste -sd' ')"; [ -z "$l" ] && { out "no system accounts with a login shell"; return $PASS; }; out "system accounts with a valid shell: $l"; return $FAIL; }
r_5_4_2_7() { local u; for u in $(sys_login_accts); do usermod -s "$(command -v nologin)" "$u"; done; return 0; }
reg 5.4.2.7 "L1S L1W" A "Ensure system accounts do not have a valid login shell" a_5_4_2_7 r_5_4_2_7
nologin_unlocked() { local pat u; pat="$(valid_shells_re)"; for u in $(awk -v pat="$pat" -F: '($1 != "root" && $(NF) !~ pat) {print $1}' /etc/passwd); do passwd -S "$u" 2>/dev/null | awk '$2 !~ /^L/ {print $1}'; done; }
a_5_4_2_8() { local l; l="$(nologin_unlocked | paste -sd' ')"; [ -z "$l" ] && { out "all accounts without a login shell are locked"; return $PASS; }; out "not locked: $l"; return $FAIL; }
r_5_4_2_8() { local u; for u in $(nologin_unlocked); do usermod -L "$u"; done; return 0; }
reg 5.4.2.8 "L1S L1W" A "Ensure accounts without a valid login shell are locked" a_5_4_2_8 r_5_4_2_8
a_5_4_3_1() { grep -qs nologin /etc/shells && { out "nologin listed in /etc/shells"; return $FAIL; }; out "nologin not in /etc/shells"; return $PASS; }
r_5_4_3_1() { bk /etc/shells; sed -i '/nologin/d' /etc/shells; }
reg 5.4.3.1 "L2S L2W" A "Ensure nologin is not listed in /etc/shells" a_5_4_3_1 r_5_4_3_1
tmout_files() { ls /etc/bash.bashrc /etc/bashrc /etc/profile /etc/profile.d/*.sh 2>/dev/null; }
a_5_4_3_2() { local f v rc=$FAIL ro=0 ex=0
  for f in $(tmout_files); do
    for v in $(grep -Po '^([^#\n\r]+)?\bTMOUT=\K\d+\b' "$f"); do
      if [ "$v" -gt 0 ] && [ "$v" -le 900 ]; then rc=$PASS; out "TMOUT=$v in $f"; else out "TMOUT=$v in $f (must be 1-900)"; rc=$FAIL; break 2; fi; done
    grep -Pq '^\s*(typeset\s+-xr\s+TMOUT=\d+|([^#\n\r]+)?\breadonly\s+TMOUT\b)' "$f" && ro=1
    grep -Pq '^\s*(typeset\s+-xr\s+TMOUT=\d+|([^#\n\r]+)?\bexport\b([^#\n\r]+\b)?TMOUT\b)' "$f" && ex=1
  done
  [ $rc = $PASS ] && { [ $ro = 1 ] || { out "TMOUT not readonly"; rc=$FAIL; }; [ $ex = 1 ] || { out "TMOUT not exported"; rc=$FAIL; }; }
  [ $rc = $FAIL ] && [ ${#DETAIL[@]} -eq 0 ] && out "TMOUT not configured"; return $rc; }
r_5_4_3_2() { local f; for f in $(tmout_files); do [ "$f" = /etc/profile.d/50-cis-tmout.sh ] && continue; grep -Pq '^([^#\n\r]+)?\bTMOUT=' "$f" && { bk "$f"; sed -ri '/^([^#]+)?\bTMOUT=/s/^/# /; /^\s*(readonly|export)\s+TMOUT\s*$/s/^/# /' "$f"; }; done
  bk /etc/profile.d/50-cis-tmout.sh; printf '%s\n' "# CIS 5.4.3.2 - shell timeout" "typeset -xr TMOUT=$CIS_TMOUT" > /etc/profile.d/50-cis-tmout.sh; return 0; }
reg 5.4.3.2 "L1S L1W" A "Ensure default user shell timeout is configured" a_5_4_3_2 r_5_4_3_2
UMASK_WEAK='^\s*umask\s+0?(0[01][0-7]|0[0-7][0-6]|[0-7][01][0-7]|[0-7][0-7][0-6])\b'
a_5_4_3_3() { local rc=$PASS l u
  l="$(grep -Psi '^\s*umask\s+0?[0-7]{3}\b' /etc/profile.d/*.sh 2>/dev/null)"; [ -z "$l" ] && { out "umask not set in /etc/profile.d/*.sh"; rc=$FAIL; }
  grep -Psi "$UMASK_WEAK" /etc/profile.d/*.sh /etc/profile /etc/bash.bashrc 2>/dev/null | grep -q . && { out "weak umask: $(grep -Psi "$UMASK_WEAK" /etc/profile.d/*.sh /etc/profile /etc/bash.bashrc 2>/dev/null | paste -sd';')"; rc=$FAIL; }
  u="$(awk '$1=="UMASK"{print $2}' $LD | tail -1)"; out "login.defs UMASK=${u:-unset}"
  [ -n "$u" ] && (( (8#$u & 8#027) == 8#027 )) || rc=$FAIL; return $rc; }
r_5_4_3_3() { local f; for f in /etc/profile.d/*.sh /etc/profile /etc/bash.bashrc; do [ -f "$f" ] && grep -Pqi "$UMASK_WEAK" "$f" && { bk "$f"; sed -ri "/$UMASK_WEAK/s/^/# /" "$f"; }; done
  bk /etc/profile.d/60-cis-umask.sh; printf '%s\n' "umask $CIS_UMASK" > /etc/profile.d/60-cis-umask.sh; set_kv $LD UMASK "$CIS_UMASK" " "; return 0; }
reg 5.4.3.3 "L1S L1W" A "Ensure default user umask is configured" a_5_4_3_3 r_5_4_3_3

# =============================================================================
# 6 Logging and Auditing
# =============================================================================
use_journald() { [ "$CIS_LOGGING" = journald ]; }
use_rsyslog()  { [ "$CIS_LOGGING" = rsyslog ]; }
JD=/etc/systemd/journald.conf.d/60-cis-journald.conf
a_jd() { local v; v="$(sd_val systemd/journald.conf "$1")"; if [[ "${v,,}" =~ ^(${2,,})$ ]]; then out "$1=$v"; return $PASS; fi; out "$1=${v:-<unset>} (expected ${2//|/ or })"; return $FAIL; }
r_jd() { sd_comment_others /etc/systemd/journald.conf.d "$1" "$3"; [ -f /etc/systemd/journald.conf ] && grep -Pq "^\s*$1\s*=" /etc/systemd/journald.conf && { bk /etc/systemd/journald.conf; sed -ri "/^\s*$1\s*=/s/^/# /" /etc/systemd/journald.conf; }
  sd_set "$JD" Journal "$1" "$3"; systemctl reload-or-restart systemd-journald >/dev/null 2>&1; return 0; }

reg 6.1.1.1.1 "L1S L1W" A "Ensure journald service is active" a_svc_on r_svc_on systemd-journald.service
a_6_1_1_1_2() { local f w=() t p perm a; for f in /etc/tmpfiles.d/systemd.conf /usr/lib/tmpfiles.d/systemd.conf; do [ -f "$f" ] || continue
    while read -r t p perm _; do [[ "$t" == f && "$perm" =~ ^0?[0-7]{3,4}$ && -f "$p" ]] || continue; a="$(stat -c %a "$p")"; [ "$a" -gt 640 ] && w+=("$p mode $a (defined in $f)"); done < "$f"; done
  [ ${#w[@]} -eq 0 ] && { out "no journald-managed files more permissive than 0640"; return $PASS; }; local x; for x in "${w[@]}"; do out "$x"; done; out "Review against site policy (copy to /etc/tmpfiles.d/systemd.conf to override)"; return $MANUAL; }
reg 6.1.1.1.2 "L1S L1W" M "Ensure journald log file access is configured" a_6_1_1_1_2 -
a_6_1_1_1_3() { local k; for k in SystemMaxUse SystemKeepFree RuntimeMaxUse RuntimeKeepFree MaxFileSec; do out "$k=$(sd_val systemd/journald.conf $k)"; done; out "Verify rotation settings match site policy"; return $MANUAL; }
reg 6.1.1.1.3 "L1S L1W" M "Ensure journald log file rotation is configured" a_6_1_1_1_3 -
a_6_1_1_1_4() { use_journald || { out "rsyslog chosen (CIS_LOGGING=rsyslog) - not applicable"; return $NA; }; a_jd ForwardToSyslog no; }
r_6_1_1_1_4() { r_jd ForwardToSyslog no no; }
reg 6.1.1.1.4 "L1S L1W" A "Ensure journald ForwardToSyslog is disabled" a_6_1_1_1_4 r_6_1_1_1_4
reg 6.1.1.1.5 "L1S L1W" A "Ensure journald Storage is configured"  a_jd r_jd Storage persistent persistent
reg 6.1.1.1.6 "L1S L1W" A "Ensure journald Compress is configured" a_jd r_jd Compress yes yes

a_6_1_1_2_1() { use_journald || { out "not applicable (rsyslog chosen)"; return $NA; }; a_pkg_present systemd-journal-remote; }
reg 6.1.1.2.1 "L1S L1W" A "Ensure systemd-journal-remote is installed" a_6_1_1_2_1 r_pkg_present systemd-journal-remote
a_6_1_1_2_2() { use_journald || { out "not applicable (rsyslog chosen)"; return $NA; }; local k rc=$PASS v
  for k in URL ServerKeyFile ServerCertificateFile TrustedCertificateFile; do v="$(sd_val systemd/journal-upload.conf $k)"; out "$k=${v:-<unset>}"; [ -z "$v" ] && rc=$FAIL; done
  [ $rc = $PASS ] && return $MANUAL; return $FAIL; }
r_6_1_1_2_2() { [ -z "$CIS_JOURNAL_UPLOAD_URL" ] && { out "Set CIS_JOURNAL_UPLOAD_URL (and key/cert/CA paths) to automate"; return 2; }
  local f=/etc/systemd/journal-upload.conf.d/60-cis-journal-upload.conf
  sd_set $f Upload URL "$CIS_JOURNAL_UPLOAD_URL"; sd_set $f Upload ServerKeyFile "$CIS_JOURNAL_UPLOAD_KEY"; sd_set $f Upload ServerCertificateFile "$CIS_JOURNAL_UPLOAD_CERT"; sd_set $f Upload TrustedCertificateFile "$CIS_JOURNAL_UPLOAD_CA"
  systemctl reload-or-restart systemd-journal-upload >/dev/null 2>&1; return 0; }
reg 6.1.1.2.2 "L1S L1W" M "Ensure systemd-journal-upload authentication is configured" a_6_1_1_2_2 r_6_1_1_2_2
a_6_1_1_2_3() { use_journald || { out "not applicable (rsyslog chosen)"; return $NA; }; a_svc_on systemd-journal-upload.service; }
r_6_1_1_2_3() { [ -z "$(sd_val systemd/journal-upload.conf URL)" ] && { out "Configure journal-upload URL first (6.1.1.2.2)"; return 2; }; r_svc_on systemd-journal-upload.service; }
reg 6.1.1.2.3 "L1S L1W" A "Ensure systemd-journal-upload is enabled and active" a_6_1_1_2_3 r_6_1_1_2_3
a_6_1_1_2_4() { local rc=$PASS u; for u in systemd-journal-remote.socket systemd-journal-remote.service; do
    systemctl is-enabled "$u" 2>/dev/null | grep -q '^enabled' && { out "$u enabled"; rc=$FAIL; }; systemctl is-active "$u" 2>/dev/null | grep -q '^active' && { out "$u active"; rc=$FAIL; }; done
  [ $rc = $PASS ] && out "systemd-journal-remote is not in use"; return $rc; }
r_6_1_1_2_4() { systemctl stop systemd-journal-remote.socket systemd-journal-remote.service >/dev/null 2>&1; systemctl mask systemd-journal-remote.socket systemd-journal-remote.service >/dev/null 2>&1; return 0; }
reg 6.1.1.2.4 "L1S L1W" A "Ensure systemd-journal-remote service is not in use" a_6_1_1_2_4 r_6_1_1_2_4

# ---- 6.1.2 rsyslog (only when CIS_LOGGING=rsyslog)
rs_files() { ls /etc/rsyslog.conf /etc/rsyslog.d/*.conf 2>/dev/null; }
a_rs_pkg() { use_rsyslog || { out "journald chosen (CIS_LOGGING=journald) - not applicable"; return $NA; }; a_pkg_present "$@"; }
reg 6.1.2.1 "L1S L1W" A "Ensure rsyslog is installed" a_rs_pkg r_pkg_present rsyslog
a_6_1_2_2() { use_rsyslog || { out "not applicable (journald chosen)"; return $NA; }; a_svc_on rsyslog.service; }
reg 6.1.2.2 "L1S L1W" A "Ensure rsyslog service is enabled and active" a_6_1_2_2 r_svc_on rsyslog.service
a_6_1_2_3() { use_rsyslog || { out "not applicable (journald chosen)"; return $NA; }; a_jd ForwardToSyslog yes; }
r_6_1_2_3() { r_jd ForwardToSyslog yes yes; }
reg 6.1.2.3 "L1S L1W" A "Ensure journald is configured to send logs to rsyslog" a_6_1_2_3 r_6_1_2_3
a_6_1_2_4() { use_rsyslog || { out "not applicable (journald chosen)"; return $NA; }
  local v; v="$(grep -Ph '^\s*\$FileCreateMode\s+\d+' $(rs_files) 2>/dev/null | tail -1 | awk '{print $2}')"; out "\$FileCreateMode ${v:-<unset>}"
  [ -n "$v" ] && (( (8#$v & 8#0137) == 0 )) && return $PASS; return $FAIL; }
r_6_1_2_4() { bk /etc/rsyslog.d/50-cis-filecreatemode.conf; printf '%s\n' '$FileCreateMode 0640' > /etc/rsyslog.d/50-cis-filecreatemode.conf
  local f; for f in $(rs_files); do [ "$f" = /etc/rsyslog.d/50-cis-filecreatemode.conf ] && continue; grep -Pq '^\s*\$FileCreateMode\s+0?[0-7]*[2-7][0-7]*' "$f" && grep -Pvq '^\s*\$FileCreateMode\s+0?[0-6][0-4]0' "$f" && { bk "$f"; sed -ri 's/^\s*\$FileCreateMode\s+\S+/$FileCreateMode 0640/' "$f"; }; done
  systemctl restart rsyslog >/dev/null 2>&1; return 0; }
reg 6.1.2.4 "L1S L1W" A "Ensure rsyslog log file creation mode is configured" a_6_1_2_4 r_6_1_2_4
a_6_1_2_5() { use_rsyslog || { out "not applicable (journald chosen)"; return $NA; }; out "Logging rules:"; local l; while IFS= read -r l; do out "  $l"; done < <(grep -Ph '^\s*[a-z*][^#$]*\s+[-/:|@]' $(rs_files) 2>/dev/null); out "Verify facilities are logged per site policy"; return $MANUAL; }
reg 6.1.2.5 "L1S L1W" M "Ensure rsyslog logging is configured" a_6_1_2_5 -
a_6_1_2_6() { use_rsyslog || { out "not applicable (journald chosen)"; return $NA; }
  local l; l="$(grep -Phi '^\s*(\*\.\*\s+@|.*action\s*\(\s*type\s*=\s*"omfwd")' $(rs_files) 2>/dev/null)"; [ -n "$l" ] && { out "remote logging: $(paste -sd';' <<< "$l")"; return $PASS; }; out "no remote log host configured"; return $FAIL; }
r_6_1_2_6() { [ -z "$CIS_RSYSLOG_REMOTE" ] && { out "Set CIS_RSYSLOG_REMOTE=host[:port] to automate"; return 2; }
  local h="${CIS_RSYSLOG_REMOTE%%:*}" p="${CIS_RSYSLOG_REMOTE##*:}"; [ "$p" = "$CIS_RSYSLOG_REMOTE" ] && p=514
  bk /etc/rsyslog.d/60-cis-remote.conf; printf '%s\n' "*.* action(type=\"omfwd\" target=\"$h\" port=\"$p\" protocol=\"tcp\" action.resumeRetryCount=\"100\" queue.type=\"LinkedList\" queue.size=\"1000\")" > /etc/rsyslog.d/60-cis-remote.conf
  systemctl reload-or-restart rsyslog >/dev/null 2>&1; return 0; }
reg 6.1.2.6 "L1S L1W" M "Ensure rsyslog is configured to send logs to a remote log host" a_6_1_2_6 r_6_1_2_6
a_6_1_2_7() { use_rsyslog || { out "not applicable (journald chosen)"; return $NA; }
  local l; l="$(grep -Ph '^\s*(module\(load="?imtcp"?\)|input\(type="?imtcp"?|\$ModLoad\s+imtcp|\$InputTCPServerRun)' $(rs_files) 2>/dev/null)"; [ -z "$l" ] && { out "rsyslog is not listening for remote logs"; return $PASS; }; out "remote log reception configured: $l"; return $FAIL; }
r_6_1_2_7() { local f; for f in $(rs_files); do grep -Pq '^\s*(module\(load="?imtcp"?\)|input\(type="?imtcp"?|\$ModLoad\s+imtcp|\$InputTCPServerRun)' "$f" && { bk "$f"; sed -ri '/^\s*(module\(load="?imtcp"?\)|input\(type="?imtcp"?|\$ModLoad\s+imtcp|\$InputTCPServerRun)/s/^/# /' "$f"; }; done; systemctl restart rsyslog >/dev/null 2>&1; return 0; }
reg 6.1.2.7 "L1S L1W" A "Ensure rsyslog is not configured to receive logs from a remote client" a_6_1_2_7 r_6_1_2_7
a_6_1_2_8() { use_rsyslog || { out "not applicable (journald chosen)"; return $NA; }; out "logrotate: $(grep -Ph '^\s*(weekly|daily|monthly|rotate\s+\d+)' /etc/logrotate.conf 2>/dev/null | paste -sd' ')"; out "Verify /etc/logrotate.conf and /etc/logrotate.d/* match site policy"; return $MANUAL; }
reg 6.1.2.8 "L1S L1W" M "Ensure logrotate is configured" a_6_1_2_8 -
reg 6.1.2.9 "L2S L2W" A "Ensure rsyslog-gnutls is installed" a_rs_pkg r_pkg_present rsyslog-gnutls
a_6_1_2_10() { use_rsyslog || { out "not applicable (journald chosen)"; return $NA; }
  grep -Phiq 'action\s*\([^)]*type\s*=\s*"omfwd"[^)]*streamdriver\s*=\s*"gtls"' $(rs_files) 2>/dev/null || grep -Phiq '^\s*\$DefaultNetstreamDriver\s+gtls' $(rs_files) 2>/dev/null && { out "gtls forwarding configured"; return $PASS; }
  out "rsyslog forwarding does not use gtls"; return $FAIL; }
r_6_1_2_10() { [ -z "$CIS_RSYSLOG_REMOTE" ] || [ -z "$CIS_RSYSLOG_CA" ] && { out "Set CIS_RSYSLOG_REMOTE and CIS_RSYSLOG_CA to automate"; return 2; }
  local h="${CIS_RSYSLOG_REMOTE%%:*}"; pkg_ok rsyslog-gnutls || apt_inst rsyslog-gnutls; bk /etc/rsyslog.d/60-cis-remote.conf
  printf '%s\n' "global(DefaultNetstreamDriverCAFile=\"$CIS_RSYSLOG_CA\")" "*.* action(type=\"omfwd\" protocol=\"tcp\" target=\"$h\" port=\"6514\" StreamDriver=\"gtls\" StreamDriverMode=\"1\" StreamDriverAuthMode=\"x509/name\" action.resumeRetryCount=\"100\" queue.type=\"LinkedList\" queue.size=\"1000\")" > /etc/rsyslog.d/60-cis-remote.conf
  systemctl reload-or-restart rsyslog >/dev/null 2>&1; return 0; }
reg 6.1.2.10 "L2S L2W" A "Ensure rsyslog forwarding uses gtls" a_6_1_2_10 r_6_1_2_10
a_6_1_2_11() { use_rsyslog || { out "not applicable (journald chosen)"; return $NA; }
  local c; c="$(grep -Phio 'DefaultNetstreamDriverCAFile\s*=\s*"?\K[^"\s)]+' $(rs_files) 2>/dev/null | tail -1)"; [ -z "$c" ] && c="$(grep -Phio '^\s*\$DefaultNetstreamDriverCAFile\s+\K\S+' $(rs_files) 2>/dev/null | tail -1)"
  [ -n "$c" ] && [ -f "$c" ] && { out "CA file: $c"; return $MANUAL; }; out "CA certificate not configured or missing (${c:-unset})"; return $FAIL; }
reg 6.1.2.11 "L2S L2W" M "Ensure rsyslog CA certificates are configured" a_6_1_2_11 r_6_1_2_10

# ---- 6.1.3 log file access (port of the CIS script, audit or fix)
logfiles_check() { # fix=0|1
  local fix="$1" bad=0 f mode user group mask rperms auser agroup
  while IFS= read -r -d '' f; do
    IFS=: read -r mode user group < <(stat -Lc '%#a:%U:%G' "$f")
    if [[ "$(dirname "$f")" =~ /apt$ ]]; then mask=0133; rperms="u-x,go-wx"; auser=root; agroup='root|adm'
    else case "$(basename "$f")" in
      lastlog|lastlog.*|wtmp|wtmp.*|wtmp-*|btmp|btmp.*|btmp-*|README) mask=0113; rperms="ug-x,o-wx"; auser=root; agroup='root|utmp';;
      cloud-init.log*|localmessages*|waagent.log*) mask=0133; rperms="u-x,go-wx"; auser='root|syslog'; agroup='root|adm';;
      secure|auth.log|syslog|messages) mask=0137; rperms="u-x,g-wx,o-rwx"; auser='root|syslog'; agroup='root|adm';;
      *.journal|*.journal~) mask=0137; rperms="u-x,g-wx,o-rwx"; auser=root; agroup='root|systemd-journal';;
      *) mask=0137; rperms="u-x,g-wx,o-rwx"; auser='root|syslog'; agroup='root|adm'
         if [ "$user" = root ] || ! grep -Pq -- "^\s*$(awk -F: -v u="$user" '$1==u{print $7}' /etc/passwd)\b" /etc/shells; then
           [[ "$user" =~ ^($auser)$ ]] || auser="root|syslog|$user"; [[ "$group" =~ ^($agroup)$ ]] || agroup="root|adm|$group"; fi;;
    esac; fi
    local p=0
    (( mode & mask )) && { p=1; [ "$fix" = 1 ] && chmod "$rperms" "$f"; }
    [[ "$user" =~ ^($auser)$ ]] || { p=1; [ "$fix" = 1 ] && chown root "$f"; }
    [[ "$group" =~ ^($agroup)$ ]] || { p=1; [ "$fix" = 1 ] && chgrp root "$f"; }
    [ $p = 1 ] && { bad=$((bad+1)); [ $bad -le 15 ] && out "$f mode $mode $user:$group"; }
  done < <(find -L /var/log -type f \( -perm /0137 -o ! -user root -o ! -group root \) -print0 2>/dev/null)
  [ $bad -gt 15 ] && out "... and $((bad-15)) more"
  [ "$bad" -eq 0 ]
}
a_6_1_3_1() { logfiles_check 0 && { out "all files in /var/log have appropriate access"; return $PASS; }; return $FAIL; }
r_6_1_3_1() { logfiles_check 1; return 0; }
reg 6.1.3.1 "L1S L1W" A "Ensure access to all logfiles has been configured" a_6_1_3_1 r_6_1_3_1

# ---- 6.2 auditd
AUDCONF=/etc/audit/auditd.conf
reg 6.2.1.1 "L2S L2W" A "Ensure auditd packages are installed" a_pkg_present r_pkg_present auditd audispd-plugins
reg 6.2.1.2 "L2S L2W" A "Ensure auditd service is enabled and active" a_svc_on r_svc_on auditd.service
GRUB_CIS=/etc/default/grub.d/60-cis-audit.cfg
grub_lines() { grep -Ph '^\s*linux\b' /boot/grub/grub.cfg 2>/dev/null; }
a_grub_param() { # name value-regex
  local l bad; l="$(grub_lines)"; [ -z "$l" ] && { out "no linux lines found in /boot/grub/grub.cfg"; return $FAIL; }
  bad="$(grep -Pv "\b$1=($2)\b" <<< "$l" | wc -l)"; [ "$bad" -eq 0 ] && { out "$1 set on all kernel lines"; return $PASS; }; out "$1 missing or wrong on $bad kernel line(s)"; return $FAIL; }
r_grub_param() { # name value
  ensure_dir /etc/default/grub.d; bk "$GRUB_CIS"; [ -f "$GRUB_CIS" ] || printf '%s\n' 'GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX"' > "$GRUB_CIS"
  if grep -Pq "\b$1=" "$GRUB_CIS"; then sed -ri "s/\b$1=[^ \"]+/$1=$2/" "$GRUB_CIS"; else sed -ri "s/^(GRUB_CMDLINE_LINUX=\".*)\"/\1 $1=$2\"/" "$GRUB_CIS"; fi
  update-grub >/dev/null 2>&1; return 4; }
a_6_2_1_3() { a_grub_param audit 1; }
r_6_2_1_3() { r_grub_param audit 1; }
reg 6.2.1.3 "L2S L2W" A "Ensure auditing for processes that start prior to auditd is enabled" a_6_2_1_3 r_6_2_1_3
a_6_2_1_4() { local l bad=0 x; l="$(grub_lines)"; [ -z "$l" ] && { out "no linux lines in grub.cfg"; return $FAIL; }
  while IFS= read -r x; do local v; v="$(grep -Po '\baudit_backlog_limit=\K\d+' <<< "$x")"; [ -n "$v" ] && [ "$v" -ge 8192 ] || bad=$((bad+1)); done <<< "$l"
  [ $bad -eq 0 ] && { out "audit_backlog_limit >= 8192 on all kernel lines"; return $PASS; }; out "audit_backlog_limit missing or < 8192 on $bad line(s)"; return $FAIL; }
r_6_2_1_4() { r_grub_param audit_backlog_limit "$CIS_AUDIT_BACKLOG"; }
reg 6.2.1.4 "L2S L2W" A "Ensure audit_backlog_limit is configured" a_6_2_1_4 r_6_2_1_4

a_audconf() { # key regex
  [ -f $AUDCONF ] || { out "$AUDCONF not found (auditd not installed)"; return $FAIL; }
  local v; v="$(get_kv $AUDCONF "$1")"; if [[ "${v,,}" =~ ^(${2,,})$ ]]; then out "$1 = $v"; return $PASS; fi; out "$1 = ${v:-<unset>} (expected ${2//|/ or })"; return $FAIL; }
audit_ready() { pkg_ok auditd || apt_inst auditd audispd-plugins; pkg_ok auditd && [ -f $AUDCONF ] && return 0; out "auditd is not installed (6.2.1.1) - install it first"; return 1; }
r_audconf() { audit_ready || return 2; set_kv $AUDCONF "$1" "$3"; systemctl restart auditd >/dev/null 2>&1 || service auditd restart >/dev/null 2>&1; return 0; }
reg 6.2.2.1 "L2S L2W" A "Ensure audit log storage size is configured" a_audconf r_audconf max_log_file '[0-9]+' "$CIS_AUDIT_MAX_LOG_FILE"
reg 6.2.2.2 "L2S L2W" A "Ensure audit logs are not automatically deleted" a_audconf r_audconf max_log_file_action keep_logs keep_logs
a_6_2_2_3() { local rc=$PASS; a_audconf disk_full_action 'halt|single' || rc=$FAIL; a_audconf disk_error_action 'syslog|single|halt' || rc=$FAIL; return $rc; }
r_6_2_2_3() { audit_ready || return 2; set_kv $AUDCONF disk_full_action "$CIS_AUDIT_DISK_FULL_ACTION"; set_kv $AUDCONF disk_error_action "$CIS_AUDIT_DISK_ERROR_ACTION"; systemctl restart auditd >/dev/null 2>&1 || service auditd restart >/dev/null 2>&1; return 0; }
reg 6.2.2.3 "L2S L2W" A "Ensure system is disabled when audit logs are full" a_6_2_2_3 r_6_2_2_3
a_6_2_2_4() { local rc=$PASS; a_audconf space_left_action 'email|exec|single|halt' || rc=$FAIL; a_audconf admin_space_left_action 'single|halt' || rc=$FAIL; return $rc; }
r_6_2_2_4() { audit_ready || return 2; set_kv $AUDCONF space_left_action "$CIS_AUDIT_SPACE_LEFT_ACTION"; set_kv $AUDCONF admin_space_left_action "$CIS_AUDIT_ADMIN_SPACE_LEFT_ACTION"; systemctl restart auditd >/dev/null 2>&1 || service auditd restart >/dev/null 2>&1
  [ "$CIS_AUDIT_SPACE_LEFT_ACTION" = email ] && ! has sendmail && out "space_left_action=email needs a working MTA"; return 0; }
reg 6.2.2.4 "L2S L2W" A "Ensure system warns when audit logs are low on space" a_6_2_2_4 r_6_2_2_4

# ---- 6.2.3 audit rules (rules exactly as given in the benchmark)
AWK_RULE='
function parse(line, T, S,   n,a,i,f,v,x,y,m,j) {
  split("", T); split("", S); n=split(line,a,/[ \t]+/)
  for(i=1;i<=n;i++){ f=a[i]
    if(f=="-a"||f=="-A"){ v=a[++i]; split(v,x,","); T["a:" (x[1]<x[2] ? x[1] "," x[2] : x[2] "," x[1])]=1 }
    else if(f=="-F"){ v=a[++i]; gsub(/auid!=(unset|4294967295)/,"auid!=-1",v); sub(/\/$/,"",v); T["F:" v]=1 }
    else if(f=="-C"){ v=a[++i]; if(v=="euid!=uid") v="uid!=euid"; T["C:" v]=1 }
    else if(f=="-S"){ v=a[++i]; m=split(v,y,","); for(j=1;j<=m;j++) if(y[j]!="all") S[y[j]]=1 }
    else if(f=="-k"){ v=a[++i]; T["F:key=" v]=1 }
    else if(f=="-w"){ v=a[++i]; T["w:" v]=1 }
    else if(f=="-p"){ v=a[++i]; T["p:" v]=1 } } }
BEGIN { parse(want, ET, ES) }
/^[ \t]*#/ { next }
{ parse($0, CT, CS); ok=1; for(t in ET) if(!(t in CT)) {ok=0; break}
  if(ok) for(s in ES) if(!(s in CS)) {ok=0; break}
  if(ok){ found=1; exit } }
END { exit !found }'
rule_in() { awk -v want="$1" "$AWK_RULE"; } # stdin = candidate rules
disk_rules() { cat /etc/audit/rules.d/*.rules 2>/dev/null; }
declare -A AR_RULES=() AR_FILE=()
UIDM="$(uid_min)"
AR_FILE[6.2.3.1]=50-scope.rules
AR_RULES[6.2.3.1]="-a always,exit -F arch=b64 -S all -F path=/etc/sudoers -F perm=wa -k scope
-a always,exit -F arch=b64 -S all -F dir=/etc/sudoers.d -F perm=wa -k scope"
AR_FILE[6.2.3.2]=50-user_emulation.rules
AR_RULES[6.2.3.2]="-a always,exit -F arch=b64 -C euid!=uid -F auid!=unset -S execve -k user_emulation"
AR_FILE[6.2.3.3]=50-sudo.rules
AR_FILE[6.2.3.4]=50-time-change.rules
AR_RULES[6.2.3.4]="-a always,exit -F arch=b64 -S adjtimex,settimeofday -k time-change
-a always,exit -F arch=b64 -S clock_settime -F a0=0x0 -k time-change
-a always,exit -F arch=b64 -S all -F path=/etc/localtime -F perm=wa -k localtime-change"
AR_FILE[6.2.3.5]=50-system_locale.rules
AR_RULES[6.2.3.5]="-a always,exit -F arch=b64 -S sethostname,setdomainname -k system-locale"
AR_FILE[6.2.3.6]=50-etc_issue_system_locale.rules
AR_RULES[6.2.3.6]="-a always,exit -F arch=b64 -S all -F path=/etc/issue -F perm=wa -k system-locale
-a always,exit -F arch=b64 -S all -F path=/etc/issue.net -F perm=wa -k system-locale"
AR_FILE[6.2.3.7]=50-etc_host_system_locale.rules
AR_RULES[6.2.3.7]="-a always,exit -F arch=b64 -S all -F path=/etc/hosts -F perm=wa -k system-locale
-a always,exit -F arch=b64 -S all -F path=/etc/hostname -F perm=wa -k system-locale"
AR_FILE[6.2.3.8]=50-etc_sysconfig_system_locale.rules
AR_RULES[6.2.3.8]="-a always,exit -F arch=b64 -S all -F path=/etc/network/interfaces -F perm=wa -k system-locale
-a always,exit -F arch=b64 -S all -F dir=/etc/network/interfaces.d -F perm=wa -k system-locale
-a always,exit -F arch=b64 -S all -F dir=/etc/netplan/ -F perm=wa -k system-locale"
AR_FILE[6.2.3.9]=50-etc_NetworkManager_system_locale.rules
AR_RULES[6.2.3.9]="-a always,exit -F arch=b64 -S all -F dir=/etc/NetworkManager/ -F perm=wa -k system-locale"
AR_FILE[6.2.3.10]=50-privileged.rules
AR_FILE[6.2.3.11]=50-access.rules
AR_RULES[6.2.3.11]="-a always,exit -F arch=b64 -S creat,open,openat,truncate,ftruncate -F exit=-EACCES -F auid>=$UIDM -F auid!=unset -k access
-a always,exit -F arch=b64 -S creat,open,openat,truncate,ftruncate -F exit=-EPERM -F auid>=$UIDM -F auid!=unset -k access"
AR_FILE[6.2.3.12]=50-identity.rules; AR_RULES[6.2.3.12]="-a always,exit -F arch=b64 -S all -F path=/etc/group -F perm=wa -k identity"
AR_FILE[6.2.3.13]=50-identity.rules; AR_RULES[6.2.3.13]="-a always,exit -F arch=b64 -S all -F path=/etc/passwd -F perm=wa -k identity"
AR_FILE[6.2.3.14]=50-identity.rules; AR_RULES[6.2.3.14]="-a always,exit -F arch=b64 -S all -F path=/etc/gshadow -F perm=wa -k identity
-a always,exit -F arch=b64 -S all -F path=/etc/shadow -F perm=wa -k identity"
AR_FILE[6.2.3.15]=50-identity.rules; AR_RULES[6.2.3.15]="-a always,exit -F arch=b64 -S all -F path=/etc/security/opasswd -F perm=wa -k identity"
AR_FILE[6.2.3.16]=50-identity.rules; AR_RULES[6.2.3.16]="-a always,exit -F arch=b64 -S all -F path=/etc/nsswitch.conf -F perm=wa -k identity"
AR_FILE[6.2.3.17]=50-identity.rules; AR_RULES[6.2.3.17]="-a always,exit -F arch=b64 -S all -F path=/etc/pam.conf -F perm=wa -k identity
-a always,exit -F arch=b64 -S all -F dir=/etc/pam.d -F perm=wa -k identity"
AR_FILE[6.2.3.18]=50-perm_mod.rules; AR_RULES[6.2.3.18]="-a always,exit -F arch=b64 -S chmod,fchmod,fchmodat,fchmodat2 -F auid>=$UIDM -F auid!=unset -k perm_mod"
AR_FILE[6.2.3.19]=50-perm_mod.rules; AR_RULES[6.2.3.19]="-a always,exit -F arch=b64 -S chown,fchown,lchown,fchownat -F auid>=$UIDM -F auid!=unset -k perm_mod"
AR_FILE[6.2.3.20]=50-perm_mod.rules; AR_RULES[6.2.3.20]="-a always,exit -F arch=b64 -S setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr -F auid>=$UIDM -F auid!=unset -k perm_mod"
AR_FILE[6.2.3.21]=50-mounts.rules; AR_RULES[6.2.3.21]="-a always,exit -F arch=b64 -S mount -F auid>=$UIDM -F auid!=unset -k mounts"
AR_FILE[6.2.3.22]=50-session.rules; AR_RULES[6.2.3.22]="-a always,exit -F arch=b64 -S all -F path=/var/run/utmp -F perm=wa -k session
-a always,exit -F arch=b64 -S all -F path=/var/log/wtmp -F perm=wa -k session
-a always,exit -F arch=b64 -S all -F path=/var/log/btmp -F perm=wa -k session"
AR_FILE[6.2.3.23]=50-login.rules; AR_RULES[6.2.3.23]="-a always,exit -F arch=b64 -S all -F path=/var/log/lastlog -F perm=wa -k logins
-a always,exit -F arch=b64 -S all -F path=/var/run/faillock -F perm=wa -k logins"
AR_FILE[6.2.3.24]=50-delete.rules; AR_RULES[6.2.3.24]="-a always,exit -F arch=b64 -S unlink,unlinkat -F auid>=$UIDM -F auid!=unset -k delete"
AR_FILE[6.2.3.25]=50-delete.rules; AR_RULES[6.2.3.25]="-a always,exit -F arch=b64 -S rename,renameat,renameat2 -F auid>=$UIDM -F auid!=unset -k delete"
AR_FILE[6.2.3.26]=50-MAC-policy.rules; AR_RULES[6.2.3.26]="-a always,exit -F arch=b64 -S all -F path=/etc/apparmor -F perm=wa -k MAC-policy
-a always,exit -F arch=b64 -S all -F dir=/etc/apparmor.d -F perm=wa -k MAC-policy"
AR_FILE[6.2.3.27]=50-perm_chng.rules; AR_RULES[6.2.3.27]="-a always,exit -F arch=b64 -S all -F path=/usr/bin/chcon -F perm=x -F auid>=$UIDM -F auid!=unset -k perm_chng"
AR_FILE[6.2.3.28]=50-perm_chng.rules; AR_RULES[6.2.3.28]="-a always,exit -F arch=b64 -S all -F path=/usr/bin/setfacl -F perm=x -F auid>=$UIDM -F auid!=unset -k perm_chng"
AR_FILE[6.2.3.29]=50-perm_chng.rules; AR_RULES[6.2.3.29]="-a always,exit -F arch=b64 -S all -F path=/usr/bin/chacl -F perm=x -F auid>=$UIDM -F auid!=unset -k perm_chng"
AR_FILE[6.2.3.30]=50-usermod.rules; AR_RULES[6.2.3.30]="-a always,exit -F arch=b64 -S all -F path=/usr/sbin/usermod -F perm=x -F auid>=$UIDM -F auid!=unset -k usermod"
AR_FILE[6.2.3.31]=50-kernel_modules.rules; AR_RULES[6.2.3.31]="-a always,exit -F arch=b64 -S all -F path=/usr/bin/kmod -F perm=x -F auid>=$UIDM -F auid!=unset -k kernel_modules"
AR_FILE[6.2.3.32]=50-kernel_modules.rules; AR_RULES[6.2.3.32]="-a always,exit -F arch=b64 -S init_module,finit_module -F auid>=$UIDM -F auid!=unset -k kernel_modules"
AR_FILE[6.2.3.33]=50-kernel_modules.rules; AR_RULES[6.2.3.33]="-a always,exit -F arch=b64 -S delete_module -F auid>=$UIDM -F auid!=unset -k kernel_modules"
AR_FILE[6.2.3.34]=50-kernel_modules.rules; AR_RULES[6.2.3.34]="-a always,exit -F arch=b64 -S query_module -F auid>=$UIDM -F auid!=unset -k kernel_modules"

sudo_logfile() { local l; l="$(grep -rPhos '^\s*Defaults\s+([^#\n\r]+,\s*)?logfile\s*=\s*"?\K[^",\s]+' /etc/sudoers /etc/sudoers.d/ 2>/dev/null | tail -1)"; echo "${l:-$CIS_SUDO_LOGFILE}"; }
priv_rules() {
  local part; for part in $(findmnt -n -l -k -it "$(awk '/nodev/ { print $2 }' /proc/filesystems | paste -sd,)" 2>/dev/null | grep -Pv "noexec|nosuid" | awk '{print $1}'); do
    find "$part" -xdev -perm /6000 -type f 2>/dev/null | awk -v U="$UIDM" '{print "-a always,exit -F arch=b64 -S all -F path=" $1 " -F perm=x -F auid>=" U " -F auid!=unset -k privileged"}'
  done | sort -u
}
ar_expected() { case "$1" in
  6.2.3.3)  echo "-a always,exit -F arch=b64 -S all -F path=$(sudo_logfile) -F perm=wa -k sudo_log_file";;
  6.2.3.10) priv_rules;;
  *) printf '%s\n' "${AR_RULES[$1]}";; esac; }
a_auditrule() { # id
  pkg_ok auditd || { out "auditd is not installed"; return $FAIL; }
  local rc=$PASS r d run miss_d=0 miss_r=0; d="$(disk_rules)"; run="$(auditctl -l 2>/dev/null)"
  while IFS= read -r r; do [ -z "$r" ] && continue
    rule_in "$r" <<< "$d" || { miss_d=$((miss_d+1)); [ $miss_d -le 5 ] && out "missing on disk: $r"; rc=$FAIL; }
    rule_in "$r" <<< "$run" || { miss_r=$((miss_r+1)); [ $miss_r -le 5 ] && out "not loaded: $r"; rc=$FAIL; }
  done < <(ar_expected "$1")
  [ $miss_d -gt 5 ] && out "... $((miss_d-5)) more missing on disk"; [ $miss_r -gt 5 ] && out "... $((miss_r-5)) more not loaded"
  [ $rc = $PASS ] && out "all rules present on disk and loaded"; return $rc
}
r_auditrule() { # id
  pkg_ok auditd || apt_inst auditd audispd-plugins
  local f="/etc/audit/rules.d/${AR_FILE[$1]}" r d; ensure_dir /etc/audit/rules.d; bk "$f"; touch "$f"; d="$(disk_rules)"
  while IFS= read -r r; do [ -z "$r" ] && continue; rule_in "$r" <<< "$d" || printf '%s\n' "$r" >> "$f"; done < <(ar_expected "$1")
  [ "$1" = 6.2.3.3 ] && ! grep -rPqs '^\s*Defaults\s+([^#\n\r]+,\s*)?logfile\s*=' /etc/sudoers /etc/sudoers.d/ && sudo_add "Defaults logfile=\"$CIS_SUDO_LOGFILE\""
  chmod 0640 "$f"; augenrules --load >/dev/null 2>&1
  [[ "$(auditctl -s 2>/dev/null | awk '/^enabled/{print $2}')" == 2 ]] && { out "audit config is immutable: reboot to load the new rules"; return 4; }; return 0
}
reg 6.2.3.1  "L2S L2W" A "Ensure modification of the /etc/sudoers file is collected" a_auditrule r_auditrule 6.2.3.1
reg 6.2.3.2  "L2S L2W" A "Ensure actions as another user are always logged" a_auditrule r_auditrule 6.2.3.2
reg 6.2.3.3  "L2S L2W" A "Ensure events that modify the sudo log file are collected" a_auditrule r_auditrule 6.2.3.3
reg 6.2.3.4  "L2S L2W" A "Ensure events that modify date and time information are collected" a_auditrule r_auditrule 6.2.3.4
reg 6.2.3.5  "L2S L2W" A "Ensure events that modify sethostname and setdomainname are collected" a_auditrule r_auditrule 6.2.3.5
reg 6.2.3.6  "L2S L2W" A "Ensure events that modify /etc/issue and /etc/issue.net are collected" a_auditrule r_auditrule 6.2.3.6
reg 6.2.3.7  "L2S L2W" A "Ensure events that modify /etc/hosts and /etc/hostname are collected" a_auditrule r_auditrule 6.2.3.7
reg 6.2.3.8  "L2S L2W" A "Ensure events that modify the system's network environment are collected" a_auditrule r_auditrule 6.2.3.8
reg 6.2.3.9  "L2S L2W" A "Ensure events that modify /etc/NetworkManager directory are collected" a_auditrule r_auditrule 6.2.3.9
reg 6.2.3.10 "L2S L2W" A "Ensure use of privileged commands are collected" a_auditrule r_auditrule 6.2.3.10
reg 6.2.3.11 "L2S L2W" A "Ensure unsuccessful file access attempts are collected" a_auditrule r_auditrule 6.2.3.11
reg 6.2.3.12 "L2S L2W" A "Ensure events that modify /etc/group information are collected" a_auditrule r_auditrule 6.2.3.12
reg 6.2.3.13 "L2S L2W" A "Ensure events that modify /etc/passwd information are collected" a_auditrule r_auditrule 6.2.3.13
reg 6.2.3.14 "L2S L2W" A "Ensure events that modify /etc/shadow and /etc/gshadow are collected" a_auditrule r_auditrule 6.2.3.14
reg 6.2.3.15 "L2S L2W" A "Ensure events that modify /etc/security/opasswd are collected" a_auditrule r_auditrule 6.2.3.15
reg 6.2.3.16 "L2S L2W" A "Ensure events that modify /etc/nsswitch.conf file are collected" a_auditrule r_auditrule 6.2.3.16
reg 6.2.3.17 "L2S L2W" A "Ensure events that modify /etc/pam.conf and /etc/pam.d/ information are collected" a_auditrule r_auditrule 6.2.3.17
reg 6.2.3.18 "L2S L2W" A "Ensure discretionary access control permission modification events chmod,fchmod,fchmodat,fchmodat2 are collected" a_auditrule r_auditrule 6.2.3.18
reg 6.2.3.19 "L2S L2W" A "Ensure discretionary access control permission modification events chown,fchown,lchown,fchownat are collected" a_auditrule r_auditrule 6.2.3.19
reg 6.2.3.20 "L2S L2W" A "Ensure discretionary access control permission modification events setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr collected" a_auditrule r_auditrule 6.2.3.20
reg 6.2.3.21 "L2S L2W" A "Ensure successful file system mounts are collected" a_auditrule r_auditrule 6.2.3.21
reg 6.2.3.22 "L2S L2W" A "Ensure session initiation information is collected" a_auditrule r_auditrule 6.2.3.22
reg 6.2.3.23 "L2S L2W" A "Ensure login and logout events are collected" a_auditrule r_auditrule 6.2.3.23
reg 6.2.3.24 "L2S L2W" A "Ensure unlink file deletion events by users are collected" a_auditrule r_auditrule 6.2.3.24
reg 6.2.3.25 "L2S L2W" A "Ensure rename file deletion events by users are collected" a_auditrule r_auditrule 6.2.3.25
reg 6.2.3.26 "L2S L2W" A "Ensure events that modify the system's Mandatory Access Controls are collected" a_auditrule r_auditrule 6.2.3.26
reg 6.2.3.27 "L2S L2W" A "Ensure successful and unsuccessful attempts to use the chcon command are collected" a_auditrule r_auditrule 6.2.3.27
reg 6.2.3.28 "L2S L2W" A "Ensure successful and unsuccessful attempts to use the setfacl command are collected" a_auditrule r_auditrule 6.2.3.28
reg 6.2.3.29 "L2S L2W" A "Ensure successful and unsuccessful attempts to use the chacl command are collected" a_auditrule r_auditrule 6.2.3.29
reg 6.2.3.30 "L2S L2W" A "Ensure successful and unsuccessful attempts to use the usermod command are collected" a_auditrule r_auditrule 6.2.3.30
reg 6.2.3.31 "L2S L2W" A "Ensure kernel module loading unloading and modification is collected" a_auditrule r_auditrule 6.2.3.31
reg 6.2.3.32 "L2S L2W" A "Ensure kernel \"init_module\" and \"finit_module\" loading unloading and modification is collected" a_auditrule r_auditrule 6.2.3.32
reg 6.2.3.33 "L2S L2W" A "Ensure kernel \"delete_module\" loading unloading and modification is collected" a_auditrule r_auditrule 6.2.3.33
reg 6.2.3.34 "L2S L2W" A "Ensure kernel query_module loading unloading and modification is collected" a_auditrule r_auditrule 6.2.3.34
a_6_2_3_35() { pkg_ok auditd || { out "auditd not installed"; return $FAIL; }; grep -Phqs '^\s*-c\b' /etc/audit/rules.d/*.rules && { out "-c set"; return $PASS; }; out "-c not set in /etc/audit/rules.d"; return $FAIL; }
r_6_2_3_35() { ensure_dir /etc/audit/rules.d; bk /etc/audit/rules.d/01-initialize.rules; printf '%s\n' "" "-c" >> /etc/audit/rules.d/01-initialize.rules; augenrules --load >/dev/null 2>&1; return 0; }
reg 6.2.3.35 "L2S L2W" A "Ensure the audit configuration is loaded regardless of errors" a_6_2_3_35 r_6_2_3_35
a_6_2_3_36() { pkg_ok auditd || { out "auditd not installed"; return $FAIL; }; local l; l="$(grep -Ph -- '^\s*-e\s+[0-9]\b' /etc/audit/rules.d/*.rules 2>/dev/null | tail -1)"
  grep -Pq -- '-e\s+2\b' <<< "$l" && { out "-e 2 is the last -e setting"; return $PASS; }; out "-e 2 not set as the final rule"; return $FAIL; }
r_6_2_3_36() { ensure_dir /etc/audit/rules.d; bk /etc/audit/rules.d/99-finalize.rules; printf '\n%s\n' "-e 2" >> /etc/audit/rules.d/99-finalize.rules; augenrules --load >/dev/null 2>&1; out "immutable audit config: rule changes now need a reboot"; return 4; }
reg 6.2.3.36 "L2S L2W" A "Ensure the audit configuration is immutable" a_6_2_3_36 r_6_2_3_36
a_6_2_3_37() { has augenrules || { out "auditd not installed"; return $FAIL; }; local o; o="$(augenrules --check 2>&1)"; out "$o"; grep -q 'No change' <<< "$o" && return $PASS; return $FAIL; }
r_6_2_3_37() { augenrules --load >/dev/null 2>&1; [[ "$(auditctl -s 2>/dev/null | awk '/^enabled/{print $2}')" == 2 ]] && return 4; return 0; }
reg 6.2.3.37 "L2S L2W" M "Ensure the running and on disk configuration is the same" a_6_2_3_37 r_6_2_3_37

# ---- 6.2.4 audit file access
audit_log_dir() { local f; f="$(awk -F= '/^\s*log_file\s*=/{print $2}' $AUDCONF 2>/dev/null | xargs)"; [ -n "$f" ] || f=/var/log/audit/audit.log; dirname "$f"; }
a_6_2_4_x() { # mode: mode|owner|group|dirmode|confmode|confowner|confgroup|toolmode|toolowner|toolgroup
  local d l; pkg_ok auditd && [ -f $AUDCONF ] || { out "auditd not installed"; return $FAIL; }; d="$(audit_log_dir)"; [ -d "$d" ] || { out "audit log directory $d does not exist"; return $FAIL; }
  case "$1" in
    mode)  l="$(find "$d" -maxdepth 1 -type f -perm /0137 2>/dev/null)";;
    owner) l="$(find "$d" -maxdepth 1 -type f ! -user root 2>/dev/null)";;
    group) l="$(find "$d" -maxdepth 1 -type f ! -group root ! -group adm 2>/dev/null)"; local g; g="$(get_kv $AUDCONF log_group)"; [[ "$g" =~ ^(adm|root)$ ]] || l+=$'\n'"log_group=$g in auditd.conf";;
    dirmode) l="$(find "$d" -maxdepth 0 -perm /0027 2>/dev/null)";;
    confmode)  l="$(find /etc/audit/ -type f \( -name '*.conf' -o -name '*.rules' \) -perm /0137 2>/dev/null)";;
    confowner) l="$(find /etc/audit/ -type f \( -name '*.conf' -o -name '*.rules' \) ! -user root 2>/dev/null)";;
    confgroup) l="$(find /etc/audit/ -type f \( -name '*.conf' -o -name '*.rules' \) ! -group root 2>/dev/null)";;
    toolmode)  l="$(for f in /sbin/auditctl /sbin/aureport /sbin/ausearch /sbin/auditd /sbin/augenrules; do [ -e "$f" ] && (( 8#$(stat -Lc %a "$f") & 8#022 )) && echo "$f"; done)";;
    toolowner) l="$(for f in /sbin/auditctl /sbin/aureport /sbin/ausearch /sbin/auditd /sbin/augenrules; do [ -e "$f" ] && [ "$(stat -Lc %U "$f")" != root ] && echo "$f"; done)";;
    toolgroup) l="$(for f in /sbin/auditctl /sbin/aureport /sbin/ausearch /sbin/auditd /sbin/augenrules; do [ -e "$f" ] && [ "$(stat -Lc %G "$f")" != root ] && echo "$f"; done)";;
  esac
  l="$(sed '/^$/d' <<< "$l")"; [ -z "$l" ] && { out "OK"; return $PASS; }; out "non-compliant: $(paste -sd' ' <<< "$l")"; return $FAIL; }
r_6_2_4_x() { local d; audit_ready || return 2; d="$(audit_log_dir)"; [ -d "$d" ] && [ "$d" != . ] && [ "$d" != / ] || { out "audit log directory not found"; return 2; }; local T="/sbin/auditctl /sbin/aureport /sbin/ausearch /sbin/auditd /sbin/augenrules"
  case "$1" in
    mode)  find "$d" -maxdepth 1 -type f -perm /0137 -exec chmod u-x,g-wx,o-rwx {} +;;
    owner) find "$d" -maxdepth 1 -type f ! -user root -exec chown root {} +;;
    group) find "$d" -maxdepth 1 -type f ! -group adm ! -group root -exec chgrp adm {} +; bk $AUDCONF; sed -ri 's/^\s*#?\s*log_group\s*=\s*\S+(\s*#.*)?.*$/log_group = adm\1/' $AUDCONF; grep -Pq '^\s*log_group' $AUDCONF || echo "log_group = adm" >> $AUDCONF; systemctl restart auditd >/dev/null 2>&1;;
    dirmode) chmod g-w,o-rwx "$d";;
    confmode)  find /etc/audit/ -type f \( -name '*.conf' -o -name '*.rules' \) -exec chmod u-x,g-wx,o-rwx {} +;;
    confowner) find /etc/audit/ -type f \( -name '*.conf' -o -name '*.rules' \) ! -user root -exec chown root {} +;;
    confgroup) find /etc/audit/ -type f \( -name '*.conf' -o -name '*.rules' \) ! -group root -exec chgrp root {} +;;
    toolmode)  chmod go-w $T 2>/dev/null;;
    toolowner) chown root $T 2>/dev/null;;
    toolgroup) chgrp root $T 2>/dev/null;;
  esac; return 0; }
reg 6.2.4.1  "L2S L2W" A "Ensure audit log files mode is configured" a_6_2_4_x r_6_2_4_x mode
reg 6.2.4.2  "L2S L2W" A "Ensure audit log files owner is configured" a_6_2_4_x r_6_2_4_x owner
reg 6.2.4.3  "L2S L2W" A "Ensure audit log files group owner is configured" a_6_2_4_x r_6_2_4_x group
reg 6.2.4.4  "L2S L2W" A "Ensure the audit log file directory mode is configured" a_6_2_4_x r_6_2_4_x dirmode
reg 6.2.4.5  "L2S L2W" A "Ensure audit configuration files mode is configured" a_6_2_4_x r_6_2_4_x confmode
reg 6.2.4.6  "L2S L2W" A "Ensure audit configuration files owner is configured" a_6_2_4_x r_6_2_4_x confowner
reg 6.2.4.7  "L2S L2W" A "Ensure audit configuration files group owner is configured" a_6_2_4_x r_6_2_4_x confgroup
reg 6.2.4.8  "L2S L2W" A "Ensure audit tools mode is configured" a_6_2_4_x r_6_2_4_x toolmode
reg 6.2.4.9  "L2S L2W" A "Ensure audit tools owner is configured" a_6_2_4_x r_6_2_4_x toolowner
reg 6.2.4.10 "L2S L2W" A "Ensure audit tools group owner is configured" a_6_2_4_x r_6_2_4_x toolgroup

# ---- 6.3 Integrity checking (AIDE)
reg 6.3.1 "L1S L1W" A "Ensure AIDE is installed" a_pkg_present r_6_3_1 aide aide-common
r_6_3_1() { apt_inst aide aide-common; if [ "$CIS_AIDE_INIT" = yes ] && [ ! -f /var/lib/aide/aide.db ]; then info "Initialising AIDE database (this can take a while)..."; aideinit -y -f >/dev/null 2>&1; [ -f /var/lib/aide/aide.db.new ] && mv /var/lib/aide/aide.db.new /var/lib/aide/aide.db; fi; return 0; }
a_6_3_2() { pkg_ok aide || { out "aide not installed"; return $FAIL; }; local rc=$PASS
  systemctl is-enabled dailyaidecheck.timer 2>/dev/null | grep -q '^enabled' || { out "dailyaidecheck.timer not enabled"; rc=$FAIL; }
  systemctl is-active dailyaidecheck.timer 2>/dev/null | grep -q '^active' || { out "dailyaidecheck.timer not active"; rc=$FAIL; }
  [ $rc = $PASS ] && out "dailyaidecheck.timer enabled and active"; return $rc; }
r_6_3_2() { systemctl unmask dailyaidecheck.timer dailyaidecheck.service >/dev/null 2>&1; systemctl --now enable dailyaidecheck.timer >/dev/null 2>&1; return 0; }
reg 6.3.2 "L1S L1W" A "Ensure filesystem integrity is regularly checked" a_6_3_2 r_6_3_2
AIDE_TOOLS="auditctl auditd ausearch aureport augenrules"
a_6_3_3() { has aide || { out "aide not installed"; return $FAIL; }; local d t rc=$PASS o i; d="$(readlink -f /sbin)"
  for t in $AIDE_TOOLS; do [ -f "$d/$t" ] || continue
    o="$(aide --config /etc/aide/aide.conf -p "f:$d/$t" 2>/dev/null)"; [ -z "$o" ] && o="$(grep -Ph "^\s*$d/$t\s" /etc/aide/aide.conf /etc/aide/aide.conf.d/* 2>/dev/null)"
    for i in p i n u g s b acl xattrs sha512; do grep -Psiq -- "(\s+|\+)$i(\s+|\+|$)" <<< "$o" || { out "$t missing option $i"; rc=$FAIL; break; }; done; done
  [ $rc = $PASS ] && out "audit tools protected with p+i+n+u+g+s+b+acl+xattrs+sha512"; return $rc; }
r_6_3_3() { local d t f=/etc/aide/aide.conf; d="$(readlink -f /sbin)"; bk "$f"; grep -q '^# CIS Audit Tools' "$f" || printf '\n%s\n' "# CIS Audit Tools" >> "$f"
  for t in $AIDE_TOOLS; do grep -Pq "^\s*$d/$t\s" "$f" && sed -ri "s|^\s*$d/$t\s.*|$d/$t p+i+n+u+g+s+b+acl+xattrs+sha512|" "$f" || echo "$d/$t p+i+n+u+g+s+b+acl+xattrs+sha512" >> "$f"; done; return 0; }
reg 6.3.3 "L2S L2W" A "Ensure cryptographic mechanisms are used to protect the integrity of audit tools" a_6_3_3 r_6_3_3

# =============================================================================
# 7 System Maintenance
# =============================================================================
reg 7.1.1  "L1S L1W" A "Ensure access to /etc/passwd is configured"   a_perm r_perm /etc/passwd 644 root root
reg 7.1.2  "L1S L1W" A "Ensure access to /etc/passwd- is configured"  a_perm r_perm /etc/passwd- 644 root root
reg 7.1.3  "L1S L1W" A "Ensure access to /etc/group is configured"    a_perm r_perm /etc/group 644 root root
reg 7.1.4  "L1S L1W" A "Ensure access to /etc/group- is configured"   a_perm r_perm /etc/group- 644 root root
reg 7.1.5  "L1S L1W" A "Ensure access to /etc/shadow is configured"   a_perm r_perm /etc/shadow 640 root 'shadow|root'
reg 7.1.6  "L1S L1W" A "Ensure access to /etc/shadow- is configured"  a_perm r_perm /etc/shadow- 640 root 'shadow|root'
reg 7.1.7  "L1S L1W" A "Ensure access to /etc/gshadow is configured"  a_perm r_perm /etc/gshadow 640 root 'shadow|root'
reg 7.1.8  "L1S L1W" A "Ensure access to /etc/gshadow- is configured" a_perm r_perm /etc/gshadow- 640 root 'shadow|root'
reg 7.1.9  "L1S L1W" A "Ensure access to /etc/shells is configured"   a_perm r_perm /etc/shells 644 root root
a_7_1_10() { local rc=$PASS; a_perm /etc/security/opasswd 600 root root || rc=$FAIL; a_perm /etc/security/opasswd.old 600 root root || rc=$FAIL; return $rc; }
r_7_1_10() { r_perm /etc/security/opasswd 600 root root; r_perm /etc/security/opasswd.old 600 root root; }
reg 7.1.10 "L1S L1W" A "Ensure access to /etc/security/opasswd is configured" a_7_1_10 r_7_1_10

# local, non-virtual mounts to scan
scan_mounts() { findmnt -Dkerno fstype,target 2>/dev/null | awk '($1 !~ /^\s*(nfs|proc|smb|vfat|iso9660|efivarfs|selinuxfs|cifs|ncpfs|tmpfs|devtmpfs|sysfs|cgroup2?|overlay|squashfs|autofs|fuse.*|nsfs|debugfs|tracefs|securityfs|pstore|bpf|configfs|mqueue|hugetlbfs|ramfs|binfmt_misc|rpc_pipefs)$/ && $2 !~ /^\/run\/user\//){print $2}' | sort -u; }
PRUNE=( -path "*/containers/storage/*" -o -path "*/containerd/*" -o -path "*/kubelet/*" -o -path "/sys/*" -o -path "/snap/*" -o -path "/boot/efi/*" -o -path "/proc/*" )
ww_find() { local m; for m in $(scan_mounts); do find "$m" -xdev \( "${PRUNE[@]}" \) -prune -o \( -type f -perm -0002 -print \) -o \( -type d -perm -0002 ! -perm -1000 -print \) 2>/dev/null; done; }
a_7_1_11() { local l n; l="$(ww_find)"; n="$(grep -c . <<< "$l")"; [ -z "$l" ] && { out "no world-writable files, and all world-writable directories have the sticky bit"; return $PASS; }
  out "$n item(s): $(head -10 <<< "$l" | paste -sd' ')$([ "$n" -gt 10 ] && echo ' ...')"; return $FAIL; }
r_7_1_11() { local f; while IFS= read -r f; do [ -z "$f" ] && continue; if [ -f "$f" ]; then chmod o-w "$f"; elif [ -d "$f" ]; then chmod a+t "$f"; fi; done < <(ww_find); return 0; }
reg 7.1.11 "L1S L1W" A "Ensure world writable files and directories are secured" a_7_1_11 r_7_1_11
a_7_1_12() { local l m n; l="$(for m in $(scan_mounts); do find "$m" -xdev \( "${PRUNE[@]}" \) -prune -o \( -nouser -o -nogroup \) -print 2>/dev/null; done)"
  [ -z "$l" ] && { out "no unowned or ungrouped files"; return $PASS; }; n="$(grep -c . <<< "$l")"; out "$n item(s): $(head -10 <<< "$l" | paste -sd' ')"; out "Assign them to a valid user/group or remove them"; return $FAIL; }
reg 7.1.12 "L1S L1W" A "Ensure no files or directories without an owner and a group exist" a_7_1_12 -
a_7_1_13() { local m l; l="$(for m in $(findmnt -Dkerno fstype,target,options 2>/dev/null | awk '$3 !~ /noexec|nosuid/ && $1 !~ /^(proc|sysfs|tmpfs|devtmpfs|nfs|cifs|squashfs|overlay)$/{print $2}'); do find "$m" -xdev -type f -perm /6000 2>/dev/null; done | sort -u)"
  out "$(grep -c . <<< "$l") SUID/SGID files - review that each is expected and from a package:"; local f; while IFS= read -r f; do [ -z "$f" ] && continue; out "  $(stat -c '%A %U:%G' "$f") $f $(dpkg -S "$f" >/dev/null 2>&1 || echo '[NOT FROM A PACKAGE]')"; done <<< "$l"; return $MANUAL; }
reg 7.1.13 "L1S L1W" M "Ensure SUID and SGID files are reviewed" a_7_1_13 -

a_7_2_1() { local l; l="$(awk -F: '($2 != "x") {print $1}' /etc/passwd | paste -sd' ')"; [ -z "$l" ] && { out "all accounts use shadowed passwords"; return $PASS; }; out "not shadowed: $l"; return $FAIL; }
r_7_2_1() { pwconv; }
reg 7.2.1 "L1S L1W" A "Ensure accounts in /etc/passwd use shadowed passwords" a_7_2_1 r_7_2_1
a_7_2_2() { local l; l="$(awk -F: '($2 == "") {print $1}' /etc/shadow | paste -sd' ')"; [ -z "$l" ] && { out "no empty password fields"; return $PASS; }; out "empty password: $l"; return $FAIL; }
r_7_2_2() { local u; for u in $(awk -F: '($2 == "") {print $1}' /etc/shadow); do passwd -l "$u" >/dev/null; out "locked $u - investigate why it had no password"; done; return 0; }
reg 7.2.2 "L1S L1W" A "Ensure /etc/shadow password fields are not empty" a_7_2_2 r_7_2_2
a_7_2_3() { local l; l="$(comm -23 <(awk -F: '{print $4}' /etc/passwd | sort -u) <(awk -F: '{print $3}' /etc/group | sort -u) | paste -sd' ')"; [ -z "$l" ] && { out "all passwd GIDs exist in /etc/group"; return $PASS; }; out "GIDs missing from /etc/group: $l"; return $FAIL; }
reg 7.2.3 "L1S L1W" A "Ensure all groups in /etc/passwd exist in /etc/group" a_7_2_3 -
a_7_2_4() { local m g u; m="$(awk -F: '($1=="shadow"){print $NF}' /etc/group)"; g="$(getent group shadow | awk -F: '{print $3}')"; u="$(awk -F: -v g="$g" '($4==g){print $1}' /etc/passwd | paste -sd' ')"
  [ -z "$m" ] && [ -z "$u" ] && { out "shadow group is empty"; return $PASS; }; [ -n "$m" ] && out "shadow members: $m"; [ -n "$u" ] && out "primary group shadow: $u"; return $FAIL; }
r_7_2_4() { bk /etc/group /etc/gshadow; sed -ri 's/(^shadow:[^:]*:[^:]*:)([^:]+$)/\1/' /etc/group; sed -ri 's/(^shadow:[^:]*:[^:]*:)([^:]+$)/\1/' /etc/gshadow 2>/dev/null
  local g u; g="$(getent group shadow | awk -F: '{print $3}')"; u="$(awk -F: -v g="$g" '($4==g){print $1}' /etc/passwd)"; [ -n "$u" ] && { out "change the primary group of: $u (usermod -g <group> <user>)"; return 2; }; return 0; }
reg 7.2.4 "L1S L1W" A "Ensure shadow group is empty" a_7_2_4 r_7_2_4
a_dup() { local l; l="$(cut -d: -f"$2" "$1" | sort | uniq -d | paste -sd' ')"; [ -z "$l" ] && { out "no duplicates in $1 field $2"; return $PASS; }; out "duplicates: $l"; return $FAIL; }
reg 7.2.5 "L1S L1W" A "Ensure no duplicate UIDs exist" a_dup - /etc/passwd 3
reg 7.2.6 "L1S L1W" A "Ensure no duplicate GIDs exist" a_dup - /etc/group 3
reg 7.2.7 "L1S L1W" A "Ensure no duplicate user names exist" a_dup - /etc/passwd 1
reg 7.2.8 "L1S L1W" A "Ensure no duplicate group names exist" a_dup - /etc/group 1
interactive_users() { awk -v pat="$(valid_shells_re)" -F: '$(NF) ~ pat { print $1 " " $(NF-1) }' /etc/passwd; }
a_7_2_9() { local u h rc=$PASS; while read -r u h; do [ -z "$u" ] && continue
    if [ ! -d "$h" ]; then out "$u: home $h does not exist"; rc=$FAIL; continue; fi
    local o m; read -r o m < <(stat -Lc '%U %a' "$h"); [ "$o" != "$u" ] && { out "$u: $h owned by $o"; rc=$FAIL; }; (( 8#$m & 8#027 )) && { out "$u: $h mode $m (max 750)"; rc=$FAIL; }
  done < <(interactive_users); [ $rc = $PASS ] && out "interactive users' home directories OK"; return $rc; }
r_7_2_9() { local u h; while read -r u h; do [ -d "$h" ] || { out "$u: create $h or lock the account per policy"; continue; }; chown "$u" "$h"; chmod g-w,o-rwx "$h"; done < <(interactive_users); return 0; }
reg 7.2.9 "L1S L1W" A "Ensure local interactive user home directories are configured" a_7_2_9 r_7_2_9
dot_check() { # fix
  local fix="$1" bad=0 u h f g m o gg
  while read -r u h; do [ -d "$h" ] || continue; g="$(id -gn "$u" 2>/dev/null)"
    while IFS= read -r -d '' f; do read -r m o gg < <(stat -Lc '%a %U %G' "$f"); local b=""
      case "$(basename "$f")" in
        .forward|.rhost|.rhosts) out "$f exists - review and remove"; bad=$((bad+1)); continue;;
        .netrc) (( 8#$m & 8#177 )) && b="mode $m>600" && [ "$fix" = 1 ] && chmod u-x,go-rwx "$f";;
        .bash_history) (( 8#$m & 8#177 )) && b="mode $m>600" && [ "$fix" = 1 ] && chmod u-x,go-rwx "$f";;
        *) (( 8#$m & 8#133 )) && b="mode $m>644" && [ "$fix" = 1 ] && chmod u-x,go-wx "$f";;
      esac
      [ "$o" != "$u" ] && { b="$b owner $o"; [ "$fix" = 1 ] && chown "$u" "$f"; }
      [ "$gg" != "$g" ] && { b="$b group $gg"; [ "$fix" = 1 ] && chgrp "$g" "$f"; }
      [ -n "$b" ] && { bad=$((bad+1)); [ $bad -le 15 ] && out "$f:$b"; }
    done < <(find "$h" -xdev -type f -name '.*' -print0 2>/dev/null)
  done < <(interactive_users); [ "$bad" -eq 0 ]; }
a_7_2_10() { dot_check 0 && { out "dot files OK"; return $PASS; }; return $FAIL; }
r_7_2_10() { dot_check 1; local f; for f in $(interactive_users | awk '{print $2}'); do ls "$f"/.forward "$f"/.rhost "$f"/.rhosts 2>/dev/null; done | grep -q . && { out ".forward/.rhost files must be reviewed and removed manually"; return 2; }; return 0; }
reg 7.2.10 "L1S L1W" A "Ensure local interactive user dot files access is configured" a_7_2_10 r_7_2_10

# =============================================================================
# Evidence collection (--evidence): records the current configuration that
# proves each item's result. Default: PASS items only (--evidence-all = every item).
# =============================================================================
ev() { printf '$ %s\n' "$*"; local o; o="$(eval "$*" 2>&1)"; if [ -n "$o" ]; then printf '%s\n' "$o" | head -n "${EV_MAX:-60}"; [ "$(printf '%s\n' "$o" | wc -l)" -gt "${EV_MAX:-60}" ] && echo "... (truncated)"; else echo "(no output)"; fi; }
ev_files() { local f; for f in "$@"; do [ -e "$f" ] && echo "$f"; done; }
mask_hash() { sed -E 's/(grub\.pbkdf2\.sha512\.[0-9]+\.)[A-F0-9.]+/\1<hash masked>/; s/(password_pbkdf2\s+\S+\s+)\S+/\1<hash masked>/'; }

# --- evidence by audit helper (args are the same as the audit function) ------
ev_a_perm()      { ev "stat -Lc '%n  mode=%a  owner=%U  group=%G' '$1'"; }
ev_a_glob_perm() { ev "stat -Lc '%n  mode=%a  owner=%U  group=%G' $1/$2"; }
ev_a_kmod()      { ev "find /usr/lib/modules/\$(uname -r) -name '${1}.ko*' -o -name '${1//-/_}.ko*'"; ev "lsmod | grep -Ew '${1//-/_}|$1' || echo 'not loaded'"; ev "modprobe --showconfig | grep -P '^\s*(install|blacklist)\s+(${1}|${1//-/_})\b'"; }
ev_a_mount_sep() { ev "findmnt -kn '$1'"; }
ev_a_mount_opt() { ev "findmnt -kn -o TARGET,SOURCE,FSTYPE,OPTIONS '$1'"; ev "grep -E '\s$1\s' /etc/fstab || echo 'not in /etc/fstab'"; }
ev_a_sysctl()    { ev "sysctl '$1'"; ev "grep -RHs -E '^\s*${1//./[./]}\s*=' /etc/sysctl.conf /etc/sysctl.d/ /usr/lib/sysctl.d/ /run/sysctl.d/ /etc/ufw/sysctl.conf"; }
ev_a_pkg_present() { ev "dpkg-query -W -f='\${Package} \${Version} \${db:Status-Status}\n' $*"; }
ev_a_pkg_absent()  { ev "dpkg-query -W -f='\${Package} \${db:Status-Status}\n' $* 2>&1 | sed 's/^dpkg-query: no packages found matching/not installed:/'"; }
ev_a_rs_pkg()      { ev_a_pkg_present "$@"; }
ev_a_svc_off()   { ev "dpkg-query -W -f='\${Package} \${db:Status-Status}\n' $1 2>&1 | sed 's/^dpkg-query: no packages found matching/not installed:/'"; ev "for u in $2; do printf '%s enabled=%s active=%s\n' \$u \$(systemctl is-enabled \$u 2>/dev/null || true) \$(systemctl is-active \$u 2>/dev/null || true); done"; }
ev_a_svc_on()    { ev "for u in $*; do printf '%s enabled=%s active=%s\n' \$u \$(systemctl is-enabled \$u 2>/dev/null || true) \$(systemctl is-active \$u 2>/dev/null || true); done"; }
ev_a_coredump()  { ev "systemd-analyze cat-config systemd/coredump.conf | grep -E '^\s*(#\s*/|$1\s*=)'"; }
ev_a_jd()        { ev "systemd-analyze cat-config systemd/journald.conf | grep -E '^\s*(#\s*/|$1\s*=)'"; }
ev_a_banner()    { ev "cat '$1'"; }
ev_a_sshd()      { ev "sshd -T 2>/dev/null | grep -i '^${1,,} '"; ev "grep -RHis '^\s*$1\b' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/"; }
ev_a_sshd_le()   { ev_a_sshd "$1"; }
ev_a_pwq()       { ev "grep -RHs -E '^\s*$1\s*=' /etc/security/pwquality.conf /etc/security/pwquality.conf.d/"; ev "grep -H pam_pwquality /etc/pam.d/common-password"; }
ev_a_pwq_not0()  { ev "grep -RHs -E '^\s*$1\b' /etc/security/pwquality.conf /etc/security/pwquality.conf.d/ || echo '$1 not set (default = enabled)'"; }
ev_a_ld()        { ev "grep -E '^\s*$1\b' /etc/login.defs"; }
ev_a_ufw_default() { ev "ufw status verbose | grep -i '^Default'"; }
ev_a_audconf()   { ev "grep -E '^\s*$1\s*=' /etc/audit/auditd.conf"; }
ev_a_auditrule() { local k; k="$(ar_expected "$1" | grep -Po -- '-k \K\S+' | sort -u | paste -sd'|')"
  ev "grep -HE -- '-k ($k)\b' /etc/audit/rules.d/*.rules"; ev "auditctl -l | grep -E -- 'key=($k)\b'"; }
ev_a_6_2_4_x()   { case "$1" in
    mode|owner|group) ev "stat -c '%n mode=%a owner=%U group=%G' $(audit_log_dir)/*"; ev "grep -E '^\s*log_(file|group)' /etc/audit/auditd.conf";;
    dirmode) ev "stat -c '%n mode=%a owner=%U group=%G' $(audit_log_dir)";;
    conf*) ev "find /etc/audit/ -type f \( -name '*.conf' -o -name '*.rules' \) -exec stat -c '%n mode=%a owner=%U group=%G' {} +";;
    tool*) ev "stat -Lc '%n mode=%a owner=%U group=%G' /sbin/auditctl /sbin/aureport /sbin/ausearch /sbin/auditd /sbin/augenrules";;
  esac; }
ev_a_dup()       { ev "cut -d: -f$2 $1 | sort | uniq -d || true"; echo "(empty output = no duplicates)"; }

# --- evidence for items with their own audit function -----------------------
ev_1_2_1_2()  { ev "apt-config dump | grep -E 'APT::Install-(Recommends|Suggests) '"; ev "grep -RHs 'Install-' /etc/apt/apt.conf /etc/apt/apt.conf.d/"; }
ev_1_2_1_3()  { ev "find -L /usr/share/keyrings/ /etc/apt/trusted.gpg.d/ -type f -name '*gpg' -exec stat -Lc '%n mode=%a owner=%U group=%G' {} +"; }
ev_1_2_1_1()  { ev "grep -RHis 'signed-by' /etc/apt/sources.list /etc/apt/sources.list.d/"; }
ev_1_2_2_1()  { ev "apt-get -s upgrade | grep -c '^Inst ' || true"; }
ev_1_3_1_2()  { ev "cat /sys/module/apparmor/parameters/enabled"; ev "grep -o 'apparmor=[0-9]' /proc/cmdline || echo 'apparmor=0 not on kernel command line'"; }
ev_1_3_1_3()  { ev "aa-status | grep -E 'profiles are|processes are'"; }
ev_1_4_1()    { ev "grep -E '^\s*(set superusers|password_pbkdf2)' /boot/grub/grub.cfg | mask_hash"; }
ev_1_5_6()    { ev_a_pkg_absent prelink; }
ev_1_5_7()    { ev "dpkg-query -W -f='\${Package} \${db:Status-Status}\n' apport 2>&1"; }
ev_1_5_11()   { ev "grep -RHs -E '^\s*[^#]\S*\s+hard\s+core' /etc/security/limits.conf /etc/security/limits.d/"; }
ev_1_7_1()    { ev_a_pkg_absent gdm3; }
ev_1_7_10()   { ev "grep -HiE '^\s*Enable\s*=' /etc/gdm3/custom.conf /etc/gdm3/daemon.conf 2>&1 || echo 'XDMCP Enable not set'"; }
ev_2_1_22()   { ev "ss -plntu | grep -E ':(25|465|587)\b' || echo 'no MTA ports listening'"; ev "postconf -n inet_interfaces 2>/dev/null || echo 'postfix not installed'"; }
ev_2_3_1_1()  { ev_a_svc_on chrony.service systemd-timesyncd.service; }
ev_2_3_2_1()  { ev "systemd-analyze cat-config systemd/timesyncd.conf | grep -E '^\s*(#\s*/|NTP=|FallbackNTP=)'"; }
ev_2_3_2_2()  { ev_a_svc_on systemd-timesyncd.service; }
ev_2_3_3_1()  { ev "grep -RHs -E '^\s*(server|pool)\s' /etc/chrony/"; }
ev_2_3_3_2()  { ev "ps -eo user,comm | grep chronyd"; }
ev_2_3_3_3()  { ev_a_svc_on chrony.service; }
ev_2_4_1_1()  { ev_a_svc_on "$(cron_unit)"; }
ev_2_4_1_9()  { ev "stat -Lc '%n mode=%a owner=%U group=%G' /etc/cron.allow /etc/cron.deny"; }
ev_2_4_2_1()  { ev "stat -Lc '%n mode=%a owner=%U group=%G' /etc/at.allow /etc/at.deny"; }
ev_3_1_2()    { ev "find /sys/class/net/*/ -maxdepth 1 -type d -name wireless || true"; echo "(empty output = no wireless interfaces)"; }
ev_4_1_2()    { ev_a_svc_on ufw.service; ev "ufw status verbose | head -8"; }
ev_5_1_1()    { ev "stat -Lc '%n mode=%a owner=%U group=%G' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*"; }
ev_5_1_2()    { ev "for k in \$(sshd -T 2>/dev/null | awk '\$1==\"hostkey\"{print \$2}'); do stat -Lc '%n mode=%a owner=%U group=%G' \$k; done"; }
ev_5_1_3()    { ev "for k in \$(sshd -T 2>/dev/null | awk '\$1==\"hostkey\"{print \$2}'); do stat -Lc '%n mode=%a owner=%U group=%G' \$k.pub; done"; }
ev_5_1_4()    { ev "sshd -T 2>/dev/null | grep -Ei '^(allow|deny)(users|groups) '"; }
ev_5_1_5()    { ev "sshd -T 2>/dev/null | grep -i '^banner '"; ev "cat \"\$(sshd -T 2>/dev/null | awk '\$1==\"banner\"{print \$2}')\""; }
ev_5_1_6()    { ev "sshd -T 2>/dev/null | grep -i '^ciphers '"; }
ev_5_1_7()    { ev "sshd -T 2>/dev/null | grep -Ei '^clientalive(interval|countmax) '"; }
ev_5_1_12()   { ev "sshd -T 2>/dev/null | grep -i '^kexalgorithms '"; }
ev_5_1_13()   { ev "sshd -V 2>&1 | head -1"; ev "sshd -T 2>/dev/null | grep -i '^kexalgorithms '"; }
ev_5_1_14()   { ev_a_sshd LoginGraceTime; }
ev_5_1_16()   { ev "sshd -T 2>/dev/null | grep -i '^macs '"; }
ev_5_1_19()   { ev_a_sshd MaxStartups; }
ev_5_2_1()    { ev "dpkg-query -W -f='\${Package} \${Version} \${db:Status-Status}\n' sudo sudo-ldap 2>&1"; }
ev_5_2_2()    { ev "grep -RHs -E '^\s*Defaults.*use_pty' /etc/sudoers /etc/sudoers.d/"; }
ev_5_2_3()    { ev "grep -RHs -E '^\s*Defaults.*logfile' /etc/sudoers /etc/sudoers.d/"; }
ev_5_2_4()    { ev "grep -RHs NOPASSWD /etc/sudoers /etc/sudoers.d/ | grep -v ':\s*#' || echo 'no NOPASSWD entries'"; }
ev_5_2_5()    { ev "grep -RHs '!authenticate' /etc/sudoers /etc/sudoers.d/ | grep -v ':\s*#' || echo 'no !authenticate entries'"; }
ev_5_2_6()    { ev "grep -RHs 'timestamp_timeout' /etc/sudoers /etc/sudoers.d/ || sudo -V | grep -i 'timestamp timeout'"; }
ev_5_2_7()    { ev "grep -E 'pam_wheel' /etc/pam.d/su"; ev "getent group \$(grep -Po 'pam_wheel.*group=\K\S+' /etc/pam.d/su | head -1)"; }
ev_5_3_1_1()  { ev_a_pkg_present libpam-runtime; }
ev_5_3_1_2()  { ev_a_pkg_present libpam-modules; }
ev_5_3_1_3()  { ev_a_pkg_present libpam-pwquality; }
ev_pam()      { ev "grep -HE '$1' /etc/pam.d/common-auth /etc/pam.d/common-account /etc/pam.d/common-password /etc/pam.d/common-session"; }
ev_5_3_2_1()  { ev_pam pam_unix; }
ev_5_3_2_2()  { ev_pam pam_faillock; }
ev_5_3_2_3()  { ev_pam pam_pwquality; }
ev_5_3_2_4()  { ev_pam pam_pwhistory; }
ev_5_3_3_1_1() { ev "grep -E '^\s*deny\s*=' /etc/security/faillock.conf"; ev_pam pam_faillock; }
ev_5_3_3_1_2() { ev "grep -E '^\s*unlock_time\s*=' /etc/security/faillock.conf"; ev_pam pam_faillock; }
ev_5_3_3_1_3() { ev "grep -E '^\s*(even_deny_root|root_unlock_time)' /etc/security/faillock.conf"; }
ev_5_3_3_2_3() { ev "grep -RHs -E '^\s*(minclass|[dulo]credit)\s*=' /etc/security/pwquality.conf /etc/security/pwquality.conf.d/"; }
ev_5_3_3_2_8() { ev "grep -RHs enforce_for_root /etc/security/pwquality.conf /etc/security/pwquality.conf.d/"; }
ev_5_3_3_3_1() { ev "grep -E '^\s*remember' /etc/security/pwhistory.conf"; ev_pam pam_pwhistory; }
ev_5_3_3_3_2() { ev "grep -E '^\s*enforce_for_root' /etc/security/pwhistory.conf"; ev_pam pam_pwhistory; }
ev_5_3_3_3_3() { ev_pam pam_pwhistory; }
ev_5_3_3_4_1() { ev_pam pam_unix; }
ev_5_3_3_4_2() { ev_pam pam_unix; }
ev_5_3_3_4_3() { ev "grep -H pam_unix /etc/pam.d/common-password"; }
ev_5_3_3_4_4() { ev "grep -H pam_unix /etc/pam.d/common-password"; }
ev_5_4_1_1()  { ev_a_ld PASS_MAX_DAYS; ev "awk -F: '(\$2~/^\\\$.+\\\$/){print \$1\": maxdays=\"\$5}' /etc/shadow"; }
ev_5_4_1_2()  { ev_a_ld PASS_MIN_DAYS; ev "awk -F: '(\$2~/^\\\$.+\\\$/){print \$1\": mindays=\"\$4}' /etc/shadow"; }
ev_5_4_1_3()  { ev_a_ld PASS_WARN_AGE; ev "awk -F: '(\$2~/^\\\$.+\\\$/){print \$1\": warndays=\"\$6}' /etc/shadow"; }
ev_5_4_1_4()  { ev_a_ld ENCRYPT_METHOD; }
ev_5_4_1_5()  { ev "useradd -D | grep INACTIVE"; ev "awk -F: '(\$2~/^\\\$.+\\\$/){print \$1\": inactive=\"\$7}' /etc/shadow"; }
ev_5_4_1_6()  { ev "awk -F: '(\$2~/^\\\$.+\\\$/){print \$1\": lastchange_day=\"\$3}' /etc/shadow"; echo "today (days since epoch): $(( $(date +%s) / 86400 ))"; }
ev_5_4_2_1()  { ev "awk -F: '(\$3 == 0){print \$1}' /etc/passwd"; }
ev_5_4_2_2()  { ev "awk -F: '(\$4 == \"0\"){print \$1}' /etc/passwd"; }
ev_5_4_2_3()  { ev "awk -F: '(\$3 == \"0\"){print \$1}' /etc/group"; }
ev_5_4_2_4()  { ev "passwd -S root"; }
ev_5_4_2_5()  { ev "sudo -Hiu root env | grep '^PATH='"; }
ev_5_4_2_6()  { ev "grep -H umask /root/.bash_profile /root/.bashrc /root/.profile 2>/dev/null || echo 'no umask lines'"; }
ev_5_4_2_7()  { ev "awk -F: '(\$3<1000 && \$1!=\"root\"){print \$1\" \"\$NF}' /etc/passwd"; }
ev_5_4_2_8()  { ev "awk -F: '(\$NF ~ /nologin|false/){print \$1}' /etc/passwd | xargs -r -n1 passwd -S"; }
ev_5_4_3_1()  { ev "cat /etc/shells"; }
ev_5_4_3_2()  { ev "grep -HE 'TMOUT' /etc/bash.bashrc /etc/profile /etc/profile.d/*.sh"; }
ev_5_4_3_3()  { ev "grep -HiE '^\s*umask' /etc/profile.d/*.sh /etc/profile /etc/bash.bashrc"; ev "grep -E '^\s*UMASK' /etc/login.defs"; }
ev_6_1_1_1_2() { ev "find /var/log/journal -type f -name '*.journal' -exec stat -c '%n mode=%a' {} + | head -5"; }
ev_6_1_1_1_4() { ev_a_jd ForwardToSyslog; }
ev_6_1_1_2_1() { ev_a_pkg_present systemd-journal-remote; }
ev_6_1_1_2_3() { ev_a_svc_on systemd-journal-upload.service; }
ev_6_1_1_2_4() { ev_a_svc_on systemd-journal-remote.socket systemd-journal-remote.service; }
ev_6_1_2_2()  { ev_a_svc_on rsyslog.service; }
ev_6_1_2_3()  { ev_a_jd ForwardToSyslog; }
ev_6_1_2_4()  { ev "grep -RHs FileCreateMode /etc/rsyslog.conf /etc/rsyslog.d/"; }
ev_6_1_2_7()  { ev "grep -RHs -E 'imtcp|InputTCPServerRun' /etc/rsyslog.conf /etc/rsyslog.d/ || echo 'no remote log reception configured'"; }
ev_6_1_3_1()  { ev "find -L /var/log -type f \( -perm /0137 -o ! -user root -o ! -group root \) -exec stat -Lc '%n mode=%a owner=%U group=%G' {} + | head -40"; }
ev_6_2_1_3()  { ev "grep -E '^\s*linux' /boot/grub/grub.cfg | grep -o 'audit=[0-9]' | sort | uniq -c"; ev "grep -o 'audit=[0-9]' /proc/cmdline"; }
ev_6_2_1_4()  { ev "grep -E '^\s*linux' /boot/grub/grub.cfg | grep -o 'audit_backlog_limit=[0-9]*' | sort | uniq -c"; ev "grep -o 'audit_backlog_limit=[0-9]*' /proc/cmdline"; }
ev_6_2_2_3()  { ev "grep -E '^\s*disk_(full|error)_action' /etc/audit/auditd.conf"; }
ev_6_2_2_4()  { ev "grep -E '^\s*(admin_)?space_left_action' /etc/audit/auditd.conf"; }
ev_6_2_3_35() { ev "grep -H -- '^\s*-c' /etc/audit/rules.d/*.rules"; }
ev_6_2_3_36() { ev "grep -H -- '^\s*-e' /etc/audit/rules.d/*.rules"; ev "auditctl -s | grep enabled"; }
ev_6_2_3_37() { ev "augenrules --check"; }
ev_6_3_2()    { ev_a_svc_on dailyaidecheck.timer; }
ev_6_3_3()    { ev "grep -E '(auditctl|auditd|ausearch|aureport|augenrules)\s' /etc/aide/aide.conf /etc/aide/aide.conf.d/* 2>/dev/null"; }
ev_7_1_10()   { ev "stat -Lc '%n mode=%a owner=%U group=%G' /etc/security/opasswd /etc/security/opasswd.old"; }
ev_7_1_11()   { echo "Scan of local filesystems found no world-writable files and no world-writable directories without the sticky bit."; }
ev_7_1_12()   { echo "Scan of local filesystems found no files without a valid owner or group."; }
ev_7_2_1()    { ev "awk -F: '(\$2 != \"x\"){print \$1}' /etc/passwd"; echo "(empty output = all accounts use shadowed passwords)"; }
ev_7_2_2()    { ev "awk -F: '(\$2 == \"\"){print \$1}' /etc/shadow"; echo "(empty output = no empty password fields)"; }
ev_7_2_3()    { echo "All GIDs referenced in /etc/passwd exist in /etc/group."; }
ev_7_2_4()    { ev "getent group shadow"; }
ev_7_2_9()    { ev "while read -r u h; do stat -Lc \"\$u %n mode=%a owner=%U\" \"\$h\"; done < <(interactive_users)"; }
ev_7_2_10()   { echo "All dot files in interactive users' home directories have the required mode and ownership; no .forward/.rhost files."; }

collect_evidence() { # index status
  local i="$1" st="$2" id="${R_ID[$1]}" aud="${R_AUD[$1]}" args="${R_ARGS[$1]}" fn
  {
    printf '\n==============================================================================\n'
    printf '%s  %s\nProfile: %s   Result: %s   Collected: %s\n' "$id" "${R_TITLE[$i]}" "${R_PROF[$i]}" "$st" "$(date '+%F %T %Z')"
    printf -- '------------------------------------------------------------------------------\n'
    printf 'Audit findings:\n'; [ ${#DETAIL[@]} -gt 0 ] && printf '  %s\n' "${DETAIL[@]}"
    printf '\nCurrent configuration:\n'
    fn="ev_${id//./_}"
    if declare -F "$fn" >/dev/null; then "$fn"
    elif declare -F "ev_$aud" >/dev/null; then eval "ev_$aud $args"
    else echo "(see audit findings above)"; fi
  } >> "$EVIDENCE" 2>&1
}
evidence_header() {
  {
    echo "CIS Debian Linux 13 Benchmark v1.0.0 - configuration evidence"
    echo "Host: $(hostname -f 2>/dev/null || hostname)   IP: $(hostname -I 2>/dev/null)"
    echo "OS: $(. /etc/os-release; echo "$PRETTY_NAME")   Kernel: $(uname -r)"
    echo "Collected: $(date '+%F %T %Z')   Level $LEVEL $PROFILE   Items: $([ "$EVIDENCE_ALL" = 1 ] && echo all || echo PASS only)"
  } > "$EVIDENCE"; chmod 600 "$EVIDENCE"
}

# =============================================================================
# main
# =============================================================================

if [ "$MODE" = list ]; then
  printf '%-11s %-8s %-4s %s\n' ID PROFILE TYPE TITLE
  for i in "${!R_ID[@]}"; do printf '%-11s %-8s %-4s %s\n' "${R_ID[$i]}" "${R_PROF[$i]// /,}" "${R_TYPE[$i]}" "${R_TITLE[$i]}"; done
  exit 0
fi

[ "$(id -u)" -eq 0 ] || die "run as root (sudo $0 $MODE ...)"
grep -qi '^ID=debian' /etc/os-release 2>/dev/null || warn "this does not look like Debian; results may be wrong"
grep -q '^VERSION_ID="13"' /etc/os-release 2>/dev/null || warn "benchmark targets Debian 13 (trixie)"
TS="$(date +%Y%m%d-%H%M%S)"
[ -z "$REPORT" ] && REPORT="/var/log/cis-debian13-$MODE-$TS.csv"
{ [ -d "$REPORT" ] || [[ "$REPORT" == */ ]]; } && { mkdir -p "$REPORT"; REPORT="${REPORT%/}/cis-debian13-$(hostname)-$MODE-$TS.csv"; }
if [ -n "$EVIDENCE" ]; then
  { [ -d "$EVIDENCE" ] || [[ "$EVIDENCE" == */ ]]; } && { mkdir -p "$EVIDENCE"; EVIDENCE="${EVIDENCE%/}/cis-debian13-$(hostname)-evidence-$TS.txt"; }
  mkdir -p "$(dirname "$EVIDENCE")"; evidence_header || die "cannot write evidence file $EVIDENCE"
fi

if [ "$MODE" = remediate ] && [ "$ASSUME_YES" != 1 ]; then
  warn "REMEDIATE mode will change this system (level $LEVEL $PROFILE). Backups go to $CIS_BACKUP_DIR"
  warn "Keep a console/out-of-band session open: SSH, PAM, sudo and firewall settings will change."
  read -r -p "Type YES to continue: " ans; [ "$ans" = YES ] || die "aborted"
fi
[ "$MODE" = remediate ] && mkdir -p "$CIS_BACKUP_DIR"

info "CIS Debian Linux 13 Benchmark v1.0.0 - mode: $MODE, level $LEVEL, profile $PROFILE, host $(hostname)"
for i in "${!R_ID[@]}"; do
  id="${R_ID[$i]}"
  applies "${R_PROF[$i]}" || continue
  [ -n "$INCLUDE" ] && ! match_list "$id" "$INCLUDE" && continue
  if [ -n "$EXCLUDE" ] && match_list "$id" "$EXCLUDE"; then COUNT[EXCLUDED]=$(( ${COUNT[EXCLUDED]:-0} + 1 )); print_result EXCLUDED "$id" "${R_TITLE[$i]}"; continue; fi
  run_item "$i"
done
post_actions

if { echo '"id","profile","type","title","result","details"'; printf '%s\n' "${CSV_ROWS[@]}"; } > "$REPORT"; then chmod 600 "$REPORT"; else warn "could not write CSV report to $REPORT"; fi
echo
info "Summary: PASS=${COUNT[PASS]:-0} FIXED=${COUNT[FIXED]:-0} FAIL=${COUNT[FAIL]:-0} REBOOT=${COUNT[REBOOT]:-0} MANUAL=${COUNT[MANUAL]:-0} N/A=${COUNT[N/A]:-0} EXCLUDED=${COUNT[EXCLUDED]:-0}"
info "CSV report: $REPORT"
[ -n "$EVIDENCE" ] && info "Evidence file: $EVIDENCE"
[ "$MODE" = remediate ] && info "Backups of changed files: $CIS_BACKUP_DIR"
[ "$MODE" = remediate ] && [ "${COUNT[REBOOT]:-0}" -gt 0 ] && warn "Some changes take effect only after a reboot"
[ "${COUNT[FAIL]:-0}" -gt 0 ] && exit 1; exit 0
