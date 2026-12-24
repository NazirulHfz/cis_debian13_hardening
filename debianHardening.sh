#!/bin/bash
# =============================================================================
#  debianHardening.sh - server hardening for Debian 13 (trixie)
#  Based on CIS Debian Linux 13 Benchmark v1.0.0, Level 2 Server, with the
#  values that the MBSS compliance scan (Nessus) expects.
#  Upgraded from the Debian 11 version; same usage:
#
#      ./debianHardening.sh          # firewall server (fw)
#      ./debianHardening.sh ids      # IDS server (nginx, postgresql, grafana)
#
#  - Safe to run again: it only changes what is not already right.
#  - Every file is copied to $BACKUP_DIR before it is changed.
#  - Items that can stop the SS7/Diameter, web or database services are NOT
#    applied unless you switch them on in SETTINGS. They are listed at the end.
#  - Keep a second root session open while it runs, and reboot afterwards.
# =============================================================================

# ------------------------------- SETTINGS ------------------------------------
# Edit here, or set on the command line:  ENABLE_UFW=yes ./debianHardening.sh ids

# Accounts allowed to log in with SSH. Used only when sshd has no AllowUsers yet;
# an existing AllowUsers list is always kept.
: "${SSH_ALLOW_USERS:=sguser mnouser}"

# GRUB user and password (1.4.1). Kept here in plain text for our records; the server
# only stores the PBKDF2 hash that the script makes from it, as CIS requires.
# A GRUB password that is already on the server is kept. To replace it with this one,
# run once with GRUB_PASSWORD_CHANGE=yes.
: "${GRUB_USER:=user}"
: "${GRUB_PASSWORD:=P@ssw0rdgrub}"
: "${GRUB_PASSWORD_CHANGE:=no}"
# Optional: a ready-made grub.pbkdf2.sha512... text, used instead of GRUB_PASSWORD
: "${GRUB_PASSWORD_HASH:=}"

# Time servers (space separated). Empty = keep what is configured.
: "${NTP_SERVERS:=}"

# rsyslog or journald. The MBSS scan checks for rsyslog and its rules (6.1.2).
: "${LOGGING:=rsyslog}"
# Remote log host for rsyslog, "host" or "host:port" (TCP). Empty = not configured.
: "${RSYSLOG_REMOTE:=}"

# Password policy
: "${PASS_MAX_DAYS:=60}"
: "${PASS_MIN_DAYS:=7}"
: "${PASS_WARN_DAYS:=7}"
: "${PASS_INACTIVE_DAYS:=30}"
: "${PASS_MINLEN:=15}"
: "${PASS_REMEMBER:=24}"           # CIS 13 asks for 24 (was 10)
: "${LOCK_ATTEMPTS:=5}"
: "${LOCK_SECONDS:=900}"
: "${UMASK_VALUE:=027}"            # MBSS 5.4.3.3 accepts only 027 (was 037)
: "${SHELL_TIMEOUT:=600}"

# --- Off by default: these can interrupt service. Read the note first. ---
: "${DISABLE_SCTP:=no}"            # 3.2.5   SS7 (SIGTRAN) and Diameter normally run over SCTP
: "${ENABLE_UFW:=no}"              # 4.1.2   check UFW_ALLOW_IN before switching on
: "${UFW_ALLOW_IN:=22/tcp 80/tcp 443/tcp 3000/tcp 8086/tcp 10050/tcp 4118/tcp}"
: "${UFW_DENY_OUTGOING:=no}"       # 4.1.4   also blocks NTP, LDAP, Zabbix, updates unless allowed
: "${UFW_ALLOW_OUT:=53 80/tcp 443/tcp 123/udp}"
: "${AUDIT_HALT_WHEN_FULL:=no}"    # 6.2.2.3 stops the whole server when the audit disk is full
: "${ENFORCE_APPARMOR:=no}"        # 1.3.1.3 profiles in complain mode start blocking
: "${NOLOGIN_SYSTEM_ACCOUNTS:=no}" # 5.4.2.7 "su - postgres" stops working
: "${REPLACE_CERTIFICATE:=no}"     # yes = overwrite /opt/secgen/etc/ssl with a new self-signed one
: "${DISABLE_IPV6:=no}"            # the Debian 11 script disabled IPv6; CIS does not require it

# Services that must not run on this server (CIS 2.1). Remove a name to keep it.
: "${UNUSED_SERVICES:=autofs avahi-daemon isc-dhcp-server kea-dhcp4-server kea-dhcp6-server kea-dhcp-ddns-server named dnsmasq vsftpd slapd dovecot nfs-server ypserv cups rpcbind rsync smbd snmpd inetutils-inetd tftpd-hpa squid apache2 xinetd bluetooth}"
: "${UNUSED_PACKAGES:=telnet inetutils-telnet ftp tnftp nis rsh-client talk ldap-utils prelink}"

# Text shown before login (/etc/issue and /etc/issue.net). The MBSS scan compares it
# word for word (1.6.2, 1.6.3, 5.1.5). KEEP_LOGIN_BANNER=yes keeps the Operator text there.
: "${KEEP_LOGIN_BANNER:=no}"
: "${LOGIN_BANNER:=All activities performed on this system will be monitored.}"

# Text shown after login (/etc/motd). Also used before login with KEEP_LOGIN_BANNER=yes.
BANNER="This computer system is the property of the Operator. It is for authorized use only. By using this system, all users acknowledge notice of, and agree to comply with, the Operator policies. Unauthorized or improper use of this system may result in administrative disciplinary action, civil charges/criminal penalties, and/or other sanctions as set forth in the Operator policies. By continuing to use this system you indicate your awareness of and consent to these terms and conditions of use. LOG OFF IMMEDIATELY if you do not agree to the conditions stated in this warning."

# ------------------------------- START UP ------------------------------------

TYPE="fw"
case "${1:-fw}" in
    fw|ids) TYPE="${1:-fw}" ;;
    *) echo "Usage: $0 [fw|ids]" >&2; exit 1 ;;
esac

export LC_ALL=C DEBIAN_FRONTEND=noninteractive
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

[ "$(id -u)" -eq 0 ] || { echo "Run this script as root." >&2; exit 1; }
. /etc/os-release
if [ "${ID}" != "debian" ] || [ "${VERSION_ID%%.*}" != "13" ]
then
    echo "This script is for Debian 13. This system is: ${PRETTY_NAME}" >&2
    exit 1
fi

# Do not let the restrictive umask below, or the caller's, leak into new config files
umask 022

STAMP="$(date +%Y%m%d-%H%M%S)"
BACKUP_DIR="/var/backups/debianHardening-${STAMP}"
LOG="/var/log/debianHardening-${STAMP}.log"

# This file holds the GRUB password, so only its owner may read it
[ -f "$0" ] && chmod go-rwx "$0"
mkdir -p "${BACKUP_DIR}" && chmod 700 "${BACKUP_DIR}"
( umask 077; : > "${LOG}" )
LEFT=()
WARNINGS=()
REBOOT="no"

section() { printf '\n== %s\n' "$*" | tee -a "${LOG}"; }
info()    { printf '   %s\n' "$*" | tee -a "${LOG}"; }
warn()    { printf '   WARNING: %s\n' "$*" | tee -a "${LOG}"; WARNINGS+=("$*"); }
left()    { LEFT+=("$*"); }
run()     { "$@" >> "${LOG}" 2>&1; }

backup() {
    local f
    for f in "$@"
    do
        [ -f "${f}" ] && [ ! -e "${BACKUP_DIR}${f}" ] || continue
        mkdir -p "${BACKUP_DIR}$(dirname "${f}")"
        cp -a "${f}" "${BACKUP_DIR}${f}"
    done
}

restore() { [ -e "${BACKUP_DIR}$1" ] && cp -a "${BACKUP_DIR}$1" "$1"; }

# edit FILE SED-ARGS... : sed -i with a backup, only when the result differs. Returns 1 if nothing changed.
edit() {
    local f="$1" tmp
    shift
    [ -f "${f}" ] || return 1
    tmp="$(mktemp)"
    if ! sed "$@" "${f}" > "${tmp}" || cmp -s "${tmp}" "${f}"
    then
        rm -f "${tmp}"
        return 1
    fi
    backup "${f}"
    cat "${tmp}" > "${f}"
    rm -f "${tmp}"
    info "changed ${f}"
}

# put FILE MODE : write stdin to FILE when the content differs. Returns 1 if nothing changed.
put() {
    local f="$1" mode="$2" tmp rc=1
    tmp="$(mktemp)"
    cat > "${tmp}"
    if ! cmp -s "${tmp}" "${f}"
    then
        backup "${f}"
        mkdir -p "$(dirname "${f}")"
        cat "${tmp}" > "${f}"
        info "wrote ${f}"
        rc=0
    fi
    rm -f "${tmp}"
    chmod "${mode}" "${f}"
    return "${rc}"
}

# setval FILE KEY VALUE SEPARATOR : one active "KEY<sep>VALUE" line in FILE
setval() {
    local f="$1" k="$2" v="$3" s="$4" tmp
    [ -f "${f}" ] || { mkdir -p "$(dirname "${f}")"; : > "${f}"; }
    tmp="$(mktemp)"
    awk -v k="${k}" -v line="${k}${s}${v}" '
        { t=$0; sub(/^[ \t]+/,"",t); split(t,a,/[ \t=]+/) }
        a[1]==k { if (!done) { print line; done=1 } ; next }
        { print }
        END { if (!done) print line }' "${f}" > "${tmp}"
    if ! cmp -s "${tmp}" "${f}"
    then
        backup "${f}"
        cat "${tmp}" > "${f}"
        info "${f}: ${k}${s}${v}"
    fi
    rm -f "${tmp}"
}
getval() { awk -v k="$2" '{ sub(/^[ \t]+/,""); split($0,a,/[ \t=]+/) } a[1]==k { v=a[2] } END { print v }' "$1" 2>/dev/null; }

installed() { dpkg-query -W -f='${db:Status-Status}' "$1" 2>/dev/null | grep -qx installed; }
APT_UPDATED="no"
need() {
    local p missing=()
    for p in "$@"; do installed "${p}" || missing+=("${p}"); done
    [ ${#missing[@]} -eq 0 ] && return 0
    [ "${APT_UPDATED}" = "yes" ] || { run apt-get update; APT_UPDATED="yes"; }
    info "installing ${missing[*]}"
    # Keep changed configuration files; a question from dpkg would be hidden in the log
    run apt-get install -y --no-install-recommends -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold "${missing[@]}" < /dev/null && return 0
    warn "could not install: ${missing[*]} (see ${LOG})"
    return 1
}

exec 9> /run/debianHardening.lock
flock -n 9 || { echo "Another run is in progress." >&2; exit 1; }

echo "Debian 13 hardening, server type: ${TYPE}"
echo "Backups: ${BACKUP_DIR}   Log: ${LOG}"

# ------------------------------- 1.1 KERNEL MODULES --------------------------

section "Kernel modules (1.1.1, 3.2)"

MODULES="cramfs freevxfs hfs hfsplus jffs2 squashfs udf firewire-core usb-storage atm can dccp rds tipc"
{ installed docker.io || installed docker-ce || installed podman; } || MODULES="${MODULES} overlay"
[ -d /sys/firmware/efi ] || findmnt -t vfat > /dev/null || MODULES="${MODULES} vfat"
if [ "${DISABLE_SCTP}" = "yes" ]
then
    MODULES="${MODULES} sctp"
else
    left "3.2.5    sctp stays available for SS7/Diameter (DISABLE_SCTP=yes)"
fi

for M in ${MODULES}
do
    RE="${M//[-_]/[-_]}"
    # The Debian 11 script used "/bin/true" and had no blacklist line
    for F in /etc/modprobe.d/*.conf
    do
        [ "${F}" = "/etc/modprobe.d/60-cis-${M}.conf" ] && continue
        edit "${F}" -E "/^[[:space:]]*install[[:space:]]+${RE}[[:space:]]+(\/usr)?\/bin\/true/d"
    done
    CFG="$(modprobe --showconfig 2>/dev/null)"
    if ! grep -Eq "^install ${RE} (/usr)?/bin/false" <<< "${CFG}" || ! grep -Eq "^blacklist ${RE}\$" <<< "${CFG}"
    then
        printf 'install %s /bin/false\nblacklist %s\n' "${M}" "${M}" | put "/etc/modprobe.d/60-cis-${M}.conf" 644
    fi
    if awk '{print $1}' /proc/modules 2>/dev/null | grep -Eqx "${RE}"
    then
        run modprobe -r "${M}" || { warn "module ${M} is in use now; it will not load after a reboot"; REBOOT="yes"; }
    fi
done

# ------------------------------- 1.1.2 MOUNT OPTIONS -------------------------

section "Mount options (1.1.2)"

mount_opts() {
    local mp="$1" o tmp
    shift
    if ! findmnt -kn "${mp}" > /dev/null
    then
        warn "${mp} is not a separate partition (CIS 1.1.2); plan this when the server is installed"
        return
    fi
    local missing=()
    for o in "$@"; do findmnt -kno OPTIONS "${mp}" | tail -1 | tr ',' '\n' | grep -qx "${o}" || missing+=("${o}"); done
    if awk -v m="${mp}" '$1 !~ /^#/ && $2==m {f=1} END {exit !f}' /etc/fstab
    then
        tmp="$(mktemp)"
        awk -v m="${mp}" -v want="$*" '
            $1 !~ /^#/ && $2==m { n=split(want,w," "); for (i=1;i<=n;i++) if ((","$4",") !~ (","w[i]",")) { $4=$4","w[i] } }
            { print }' /etc/fstab > "${tmp}"
        cmp -s "${tmp}" /etc/fstab || { backup /etc/fstab; cat "${tmp}" > /etc/fstab; info "/etc/fstab: ${mp} $*"; run systemctl daemon-reload; }
        rm -f "${tmp}"
    elif [ ${#missing[@]} -eq 0 ]
    then
        return
    elif [ "${mp}" = "/tmp" ]
    then
        printf '[Mount]\nOptions=mode=1777,strictatime,size=50%%%%,nr_inodes=1m,nosuid,nodev,noexec\n' | put /etc/systemd/system/tmp.mount.d/60-cis.conf 644
        run systemctl daemon-reload
    elif [ "${mp}" = "/dev/shm" ]
    then
        backup /etc/fstab
        echo "tmpfs /dev/shm tmpfs defaults,rw,nosuid,nodev,noexec,relatime 0 0" >> /etc/fstab
        run systemctl daemon-reload
    else
        warn "${mp} is mounted but not in /etc/fstab; add: $*"
        return
    fi
    if [ ${#missing[@]} -gt 0 ]
    then
        run mount -o "remount,$(IFS=,; echo "${missing[*]}")" "${mp}" || { warn "${mp} could not be remounted; active after a reboot"; REBOOT="yes"; }
    fi
}
mount_opts /tmp           nodev nosuid noexec
mount_opts /dev/shm       nodev nosuid noexec
mount_opts /home          nodev nosuid
mount_opts /var           nodev nosuid
mount_opts /var/tmp       nodev nosuid noexec
mount_opts /var/log       nodev nosuid noexec
mount_opts /var/log/audit nodev nosuid noexec

# ------------------------------- 1.2 APT -------------------------------------

section "Package manager (1.2)"

printf 'APT::Install-Recommends "0";\nAPT::Install-Suggests "0";\n' | put /etc/apt/apt.conf.d/60-no-weak-dependencies 644
for D in /etc/apt/trusted.gpg.d /etc/apt/auth.conf.d /usr/share/keyrings /etc/apt/sources.list.d
do
    [ -d "${D}" ] || continue
    chown root:root "${D}"
    chmod go-w "${D}"
    find -L "${D}" -maxdepth 1 -type f \( ! -user root -o ! -group root -o -perm /133 \) -exec chown root:root {} + -exec chmod u-x,go-wx {} +
done
find /etc/apt/auth.conf.d -type f -exec chmod o-rwx {} + 2>/dev/null

# ------------------------------- 1.3 APPARMOR --------------------------------

section "AppArmor (1.3)"

need apparmor apparmor-utils
if [ "${ENFORCE_APPARMOR}" = "yes" ]
then
    run aa-enforce /etc/apparmor.d/*
elif aa-status --complaining 2>/dev/null | grep -qv '^0$'
then
    left "1.3.1.3  AppArmor profiles in complain mode are not enforced (ENFORCE_APPARMOR=yes)"
fi

# ------------------------------- 1.4 GRUB ------------------------------------

section "Boot loader (1.4, 6.2.1.3, 6.2.1.4)"

if [ -f /etc/default/grub ] && command -v update-grub > /dev/null
then
    GRUB_NEW="no"
    # Normal boot must never ask for the password; only editing an entry does
    edit /etc/grub.d/10_linux -E '/--unrestricted/! s/^CLASS="(.*)"$/CLASS="\1 --unrestricted"/' && GRUB_NEW="yes"
    edit /etc/default/grub -E 's/^#?GRUB_DISABLE_RECOVERY=.*/GRUB_DISABLE_RECOVERY="true"/' && GRUB_NEW="yes"

    CMDLINE="$(for F in /etc/default/grub /etc/default/grub.d/*.cfg; do [ -f "${F}" ] && [ "${F}" != /etc/default/grub.d/60-hardening.cfg ] && . "${F}"; done; echo "${GRUB_CMDLINE_LINUX} ${GRUB_CMDLINE_LINUX_DEFAULT}")"
    ADD=""
    for P in panic=0 audit=1 audit_backlog_limit=8192
    do
        [[ " ${CMDLINE} " == *" ${P} "* ]] || ADD="${ADD} ${P}"
    done
    if [ -n "${ADD}" ]
    then
        echo "GRUB_CMDLINE_LINUX=\"\${GRUB_CMDLINE_LINUX}${ADD}\"" | put /etc/default/grub.d/60-hardening.cfg 644 && { GRUB_NEW="yes"; REBOOT="yes"; }
    fi

    HAS_GRUB_PASSWORD="no"
    grep -Eqs '^[[:space:]]*password_pbkdf2 ' /etc/grub.d/* /boot/grub/custom.cfg && HAS_GRUB_PASSWORD="yes"
    if [ -z "${GRUB_PASSWORD_HASH}" ] && [ -n "${GRUB_PASSWORD}" ] && { [ "${HAS_GRUB_PASSWORD}" = "no" ] || [ "${GRUB_PASSWORD_CHANGE}" = "yes" ]; }
    then
        # Iteration count and salt length recommended by CIS 1.4.1
        GRUB_PASSWORD_HASH="$(printf '%s\n%s\n' "${GRUB_PASSWORD}" "${GRUB_PASSWORD}" | grub-mkpasswd-pbkdf2 --iteration-count=600000 --salt=64 2>/dev/null | awk '/grub\.pbkdf2/ {print $NF}')"
        [ -n "${GRUB_PASSWORD_HASH}" ] || warn "grub-mkpasswd-pbkdf2 failed; the GRUB password was not set"
    fi

    if [ -n "${GRUB_PASSWORD_HASH}" ]
    then
        case "${GRUB_PASSWORD_HASH}" in
            grub.pbkdf2.sha512.*)
                # Remove the block(s) the Debian 11 script appended on every run
                edit /etc/grub.d/40_custom -E '/^#define (superusers|users)$/d; /^set superusers=/d; /^password_pbkdf2 /d'
                printf '#!/bin/sh\ncat <<EOF\nset superusers="%s"\npassword_pbkdf2 %s %s\nEOF\n' "${GRUB_USER}" "${GRUB_USER}" "${GRUB_PASSWORD_HASH}" | put /etc/grub.d/01_hardening_password 700 && GRUB_NEW="yes"
                ;;
            *) warn "GRUB_PASSWORD_HASH must start with grub.pbkdf2.sha512. ; not used" ;;
        esac
    elif [ "${HAS_GRUB_PASSWORD}" = "no" ]
    then
        left "1.4.1    No GRUB password: set GRUB_PASSWORD"
    fi

    if [ "${GRUB_NEW}" = "yes" ]
    then
        backup /boot/grub/grub.cfg
        run update-grub || warn "update-grub failed; see ${LOG}"
    fi
    if [ -f /boot/grub/grub.cfg ]
    then
        chown root:root /boot/grub/grub.cfg
        chmod og-rwx /boot/grub/grub.cfg
        if grep -q '^set superusers' /boot/grub/grub.cfg && grep -E "^[[:space:]]*(menuentry|submenu) .*gnulinux" /boot/grub/grub.cfg | grep -v '^submenu' | grep -qv -- '--unrestricted'
        then
            warn "a GRUB entry has no --unrestricted: the server may ask for the GRUB password at boot. Check /boot/grub/grub.cfg before you reboot"
        fi
    fi
else
    warn "GRUB not found; boot loader items skipped"
fi

# ------------------------------- 1.5, 3.3 SYSCTL -----------------------------

section "Kernel and network parameters (1.5, 3.3)"

# Installed before the values are set, because ufw brings its own /etc/ufw/sysctl.conf
[ "${TYPE}" = "ids" ] && need ufw

# Debian 13 no longer reads /etc/sysctl.conf at boot, so everything goes in /etc/sysctl.d.
SYSCTL_FILE=/etc/sysctl.d/99-zz-hardening.conf
FORWARD=0
if [ "${TYPE}" = "fw" ]
then
    FORWARD=1
    left "3.3.1.1  IPv4 forwarding stays on because this is a firewall server (also 3.3.1.2, 3.3.1.3)"
fi
# Forwarding must come first: changing it resets other settings in the kernel
SYSCTL="net.ipv4.ip_forward=${FORWARD}
net.ipv4.conf.all.forwarding=${FORWARD}
net.ipv4.conf.default.forwarding=${FORWARD}
net.ipv6.conf.all.forwarding=0
net.ipv6.conf.default.forwarding=0
net.ipv4.conf.all.accept_redirects=0
net.ipv4.conf.default.accept_redirects=0
net.ipv4.conf.all.accept_source_route=0
net.ipv4.conf.default.accept_source_route=0
net.ipv4.conf.all.log_martians=1
net.ipv4.conf.default.log_martians=1
net.ipv4.conf.all.rp_filter=1
net.ipv4.conf.default.rp_filter=1
net.ipv4.conf.all.secure_redirects=0
net.ipv4.conf.default.secure_redirects=0
net.ipv4.conf.all.send_redirects=0
net.ipv4.conf.default.send_redirects=0
net.ipv4.icmp_echo_ignore_broadcasts=1
net.ipv4.icmp_ignore_bogus_error_responses=1
net.ipv4.tcp_syncookies=1
net.ipv4.tcp_timestamps=0
net.ipv6.conf.all.accept_ra=0
net.ipv6.conf.default.accept_ra=0
net.ipv6.conf.all.accept_redirects=0
net.ipv6.conf.default.accept_redirects=0
net.ipv6.conf.all.accept_source_route=0
net.ipv6.conf.default.accept_source_route=0
fs.protected_hardlinks=1
fs.protected_symlinks=1
fs.suid_dumpable=0
kernel.dmesg_restrict=1
kernel.kptr_restrict=2
kernel.randomize_va_space=2
kernel.yama.ptrace_scope=1
kernel.apparmor_restrict_unprivileged_unconfined=1"
if [ "${DISABLE_IPV6}" = "yes" ]
then
    SYSCTL="${SYSCTL}
net.ipv6.conf.all.disable_ipv6=1
net.ipv6.conf.default.disable_ipv6=1
net.ipv6.conf.lo.disable_ipv6=1"
fi

SYSCTL_OUT="# Written by debianHardening.sh"
while IFS='=' read -r K V
do
    if [ ! -e "/proc/sys/${K//.//}" ]
    then
        info "${K} does not exist on this kernel, skipped"
        continue
    fi
    SYSCTL_OUT="${SYSCTL_OUT}
${K} = ${V}"
    # A different value in another file (for example /etc/ufw/sysctl.conf) would win or confuse a scan
    KRE="${K//./[.\/]}"
    for F in /etc/sysctl.conf /etc/sysctl.d/*.conf /etc/ufw/sysctl.conf
    do
        [ "${F}" = "${SYSCTL_FILE}" ] || [ -L "${F}" ] && continue
        edit "${F}" -E "s|^([[:space:]]*${KRE}[[:space:]]*=[[:space:]]*).*|\\1${V}|"
    done
done <<< "${SYSCTL}"
echo "${SYSCTL_OUT}" | put "${SYSCTL_FILE}" 644
run sysctl -p "${SYSCTL_FILE}" || warn "some kernel parameters were not accepted; see ${LOG}"
run sysctl -w net.ipv4.route.flush=1
[ -e /proc/sys/net/ipv6/route/flush ] && run sysctl -w net.ipv6.route.flush=1

for F in /etc/security/limits.conf /etc/security/limits.d/*.conf; do edit "${F}" -E 's/^([[:space:]]*\*[[:space:]]+hard[[:space:]]+core[[:space:]]+)[^[:space:]]+[[:space:]]*$/\10/'; done
printf '* hard core 0\n' | put /etc/security/limits.d/60-cis-limits.conf 644
printf '[Coredump]\nStorage=none\nProcessSizeMax=0\n' | put /etc/systemd/coredump.conf.d/60-cis-coredump.conf 644

# ------------------------------- 1.6 BANNERS ---------------------------------

section "Banners (1.6)"

for F in /etc/motd /etc/issue /etc/issue.net
do
    if [ "${F}" != "/etc/motd" ] && [ "${KEEP_LOGIN_BANNER}" != "yes" ]
    then
        echo "${LOGIN_BANNER}" | put "${F}" 644
    # Keep a banner that already carries the Operator text and shows no system details
    elif ! grep -qs 'property of the Operator' "${F}" || grep -Eqi '\\[vrms]|debian' "${F}"
    then
        echo "${BANNER}" | put "${F}" 644
    fi
    chown root:root "${F}"
    chmod 644 "${F}"
done

# ------------------------------- 2.1, 2.2 SERVICES ---------------------------

section "Unused services and packages (2.1, 2.2)"

for S in ${UNUSED_SERVICES}
do
    for U in "${S}.socket" "${S}.service"
    do
        if systemctl is-enabled "${U}" 2>/dev/null | grep -q '^enabled' || systemctl is-active -q "${U}" 2>/dev/null
        then
            warn "${U} was in use and is now stopped and masked (undo: systemctl unmask --now ${U})"
            run systemctl stop "${U}"
            run systemctl mask "${U}"
        fi
    done
done
if systemctl is-active -q nginx 2>/dev/null
then
    left "2.1.19   nginx is needed by this server; record it as an accepted exception"
fi

for P in ${UNUSED_PACKAGES}
do
    installed "${P}" || continue
    EXTRA="$(apt-get -s purge "${P}" 2>/dev/null | awk '/^(Remv|Purg) /{print $2}' | grep -vx "${P}" | paste -sd' ')"
    # telnet is only a pointer to inetutils-telnet, so removing both is expected
    if [ -n "${EXTRA}" ] && [ "${EXTRA}" != "telnet" ]
    then
        warn "${P} not removed because this would also remove: ${EXTRA}"
    else
        info "removing ${P}"
        run apt-get purge -y "${P}"
    fi
done

# ------------------------------- 2.3 TIME ------------------------------------

section "Time synchronisation (2.3)"

# Debian 13 replaced the ntp package with ntpsec; CIS accepts only systemd-timesyncd or chrony
if [ -z "${NTP_SERVERS}" ] && { installed ntpsec || installed ntp; }
then
    NTP_SERVERS="$(awk '$1=="server" || $1=="pool" {print $2}' /etc/ntpsec/ntp.conf /etc/ntp.conf 2>/dev/null | grep -v '^127\.' | sort -u | paste -sd' ')"
fi
if ! installed chrony
then
    need systemd-timesyncd
    if [ -n "${NTP_SERVERS}" ]
    then
        edit /etc/systemd/timesyncd.conf -E 's/^[[:space:]]*NTP=/#&/'
        printf '[Time]\nNTP=%s\n' "${NTP_SERVERS}" | put /etc/systemd/timesyncd.conf.d/60-hardening.conf 644 && run systemctl restart systemd-timesyncd
    elif ! systemd-analyze cat-config systemd/timesyncd.conf 2>/dev/null | grep -Eq '^(Fallback)?NTP=.'
    then
        left "2.3.2.1  No time server configured: set NTP_SERVERS"
    fi
    run systemctl enable --now systemd-timesyncd || warn "systemd-timesyncd did not start"
fi

# ------------------------------- 2.4 CRON ------------------------------------

section "Cron and at (2.4)"

[ -e /etc/crontab ] && { chown root:root /etc/crontab; chmod og-rwx /etc/crontab; }
for D in hourly daily weekly monthly yearly d
do
    [ -d "/etc/cron.${D}" ] && { chown root:root "/etc/cron.${D}"; chmod og-rwx "/etc/cron.${D}"; }
done
[ -e /etc/cron.allow ] || touch /etc/cron.allow
chown "root:$(getent group crontab > /dev/null && echo crontab || echo root)" /etc/cron.allow
chmod 640 /etc/cron.allow
if installed at
then
    [ -e /etc/at.allow ] || touch /etc/at.allow
    chown root:daemon /etc/at.allow
    chmod 640 /etc/at.allow
fi

# ------------------------------- 4 FIREWALL ----------------------------------

section "Host firewall (4)"

[ "${TYPE}" = "ids" ] && need ufw
if [ "${ENABLE_UFW}" != "yes" ]
then
    left "4.1.2    ufw is not switched on; check UFW_ALLOW_IN, then use ENABLE_UFW=yes"
elif [ "${TYPE}" = "fw" ]
then
    warn "ufw is not switched on for the fw type: its rules would block forwarded traffic"
elif need ufw
then
    for P in ${UFW_ALLOW_IN}; do run ufw allow in "${P}"; done
    run ufw default deny incoming
    run ufw default deny routed
    if [ "${UFW_DENY_OUTGOING}" = "yes" ]
    then
        for P in ${UFW_ALLOW_OUT}; do run ufw allow out "${P}"; done
        run ufw default deny outgoing
    else
        left "4.1.4    outgoing traffic is still allowed (UFW_DENY_OUTGOING=yes)"
    fi
    run systemctl unmask ufw
    run systemctl enable --now ufw
    run ufw --force enable || warn "ufw could not be enabled"
fi

# ------------------------------- 5.1 SSH -------------------------------------

section "SSH server (5.1)"

SSHD=/etc/ssh/sshd_config
if installed openssh-server && [ -f "${SSHD}" ]
then
    mkdir -p -m 755 /run/sshd
    backup "${SSHD}"
    SSHD_TMP="$(mktemp)"
    # sshd uses the first value it reads, so the settings go above Include and Match
    sed -E '/^# BEGIN debianHardening$/,/^# END debianHardening$/d; s/^[[:space:]]*Protocol[[:space:]].*/#&/I' "${SSHD}" > "${SSHD_TMP}"

    ACCESS=""
    if ! /usr/sbin/sshd -T -f "${SSHD_TMP}" 2>/dev/null | grep -Eq '^allow(users|groups) '
    then
        USABLE=""
        for U in ${SSH_ALLOW_USERS}
        do
            if getent passwd "${U}" | grep -Evq ':[^:]*(nologin|false)$'; then USABLE="${USABLE} ${U}"; else info "SSH user ${U} does not exist on this server"; fi
        done
        if [ -n "${USABLE}" ]
        then
            ACCESS="AllowUsers${USABLE}"
        else
            left "5.1.4    No AllowUsers set: none of \"${SSH_ALLOW_USERS}\" can log in here. Set SSH_ALLOW_USERS"
        fi
    fi
    # Never close root login while nobody else can get in
    ROOTLOGIN="PermitRootLogin no
DenyUsers root
DenyGroups root"
    if ! awk -F: '$3>=1000 && $3<65534 && $NF !~ /(nologin|false)$/ {f=1} END {exit !f}' /etc/passwd
    then
        ROOTLOGIN=""
        warn "root SSH login not disabled: this server has no other login account"
    fi

    {
        cat <<EOF
# BEGIN debianHardening
Banner /etc/issue.net
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512,hmac-sha2-256
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp521,ecdh-sha2-nistp384,ecdh-sha2-nistp256,diffie-hellman-group18-sha512,diffie-hellman-group16-sha512,diffie-hellman-group14-sha256,diffie-hellman-group-exchange-sha256
ClientAliveInterval 30
ClientAliveCountMax 3
DisableForwarding yes
GSSAPIAuthentication no
HostbasedAuthentication no
IgnoreRhosts yes
LoginGraceTime 60
LogLevel INFO
MaxAuthTries 4
MaxSessions 10
MaxStartups 10:30:60
PasswordAuthentication yes
PermitEmptyPasswords no
PermitUserEnvironment no
UsePAM yes
${ROOTLOGIN}
${ACCESS}
EOF
        echo "# END debianHardening"
    } | sed '/^$/d' | cat - "${SSHD_TMP}" > "${SSHD_TMP}.new"

    if ! /usr/sbin/sshd -t -f "${SSHD_TMP}.new" >> "${LOG}" 2>&1
    then
        warn "the new sshd_config did not pass 'sshd -t' and was NOT installed; see ${LOG}"
    elif ! cmp -s "${SSHD_TMP}.new" "${SSHD}"
    then
        cat "${SSHD_TMP}.new" > "${SSHD}"
        info "changed ${SSHD}"
        run systemctl reload ssh || run systemctl try-restart ssh
    fi
    rm -f "${SSHD_TMP}" "${SSHD_TMP}.new"

    chown root:root "${SSHD}"
    chmod 600 "${SSHD}"
    find /etc/ssh/sshd_config.d -type f -exec chown root:root {} + -exec chmod 600 {} + 2>/dev/null
    find /etc/ssh -maxdepth 1 -name 'ssh_host_*_key' -exec chown root:root {} + -exec chmod 600 {} +
    find /etc/ssh -maxdepth 1 -name 'ssh_host_*_key.pub' -exec chown root:root {} + -exec chmod 644 {} +
fi

# ------------------------------- 5.2 SUDO, SU --------------------------------

section "sudo and su (5.2)"

need sudo
SUDO_ADD=""
grep -Ehqs '^[[:space:]]*Defaults[[:space:]]+([^#]*,[[:space:]]*)?use_pty' /etc/sudoers || SUDO_ADD="Defaults use_pty"$'\n'
grep -Ehqs '^[[:space:]]*Defaults[[:space:]]+([^#]*,[[:space:]]*)?logfile=' /etc/sudoers || SUDO_ADD="${SUDO_ADD}Defaults logfile=\"/var/log/sudo.log\""$'\n'
if [ -n "${SUDO_ADD}" ]
then
    SUDO_TMP="$(mktemp)"
    printf '%s' "${SUDO_ADD}" > "${SUDO_TMP}"
    if visudo -cf "${SUDO_TMP}" >> "${LOG}" 2>&1
    then
        put /etc/sudoers.d/60-hardening 440 < "${SUDO_TMP}"
    else
        warn "sudo settings did not pass visudo and were not installed"
    fi
    rm -f "${SUDO_TMP}"
fi
NOPASS="$(grep -Els '^[^#]*NOPASSWD' /etc/sudoers /etc/sudoers.d/* | paste -sd' ')"
[ -n "${NOPASS}" ] && left "5.2.4    NOPASSWD rules are kept, the applications may need them: ${NOPASS}"

getent group sugroup > /dev/null || groupadd sugroup
if ! grep -Eq '^auth[[:space:]]+required[[:space:]]+pam_wheel\.so[[:space:]].*use_uid.*group=' /etc/pam.d/su
then
    edit /etc/pam.d/su -E '0,/^#?[[:space:]]*auth[[:space:]]+required[[:space:]]+pam_wheel\.so[[:space:]]*$/s//auth       required   pam_wheel.so use_uid group=sugroup/' || warn "pam_wheel line not found in /etc/pam.d/su"
fi
[ -z "$(getent group sugroup | cut -d: -f4)" ] || warn "group sugroup must be empty (CIS 5.2.7)"

# ------------------------------- 5.3 PAM -------------------------------------

section "PAM and password quality (5.3)"

# Debian 13 has no pam_cracklib. Values now live in /etc/security/*.conf, not on the PAM lines.
# The dictionary comes from cracklib-runtime. Without it Debian 13 rejects every new password.
if need libpam-pwquality cracklib-runtime
then
    [ -s /var/cache/cracklib/cracklib_dict.pwd ] || run update-cracklib
    if [ ! -s /var/cache/cracklib/cracklib_dict.pwd ]
    then
        need wamerican && run update-cracklib
    fi
    [ -s /var/cache/cracklib/cracklib_dict.pwd ] || warn "no password dictionary in /var/cache/cracklib: users cannot change passwords until 'update-cracklib' works"
    setval /etc/security/faillock.conf deny "${LOCK_ATTEMPTS}" " = "
    setval /etc/security/faillock.conf unlock_time "${LOCK_SECONDS}" " = "
    setval /etc/security/faillock.conf root_unlock_time "${LOCK_SECONDS}" " = "
    grep -Eq '^[[:space:]]*even_deny_root' /etc/security/faillock.conf || { backup /etc/security/faillock.conf; echo "even_deny_root" >> /etc/security/faillock.conf; }

    PWQ=/etc/security/pwquality.conf
    for KV in "minlen=${PASS_MINLEN}" difok=3 minclass=4 maxrepeat=3 maxsequence=3
    do
        # pwquality.conf.d files are read as well, so keep one value only
        for F in /etc/security/pwquality.conf.d/*.conf; do edit "${F}" -E "s/^[[:space:]]*${KV%%=*}[[:space:]]*=/#&/"; done
        setval "${PWQ}" "${KV%%=*}" "${KV#*=}" " = "
    done
    edit "${PWQ}" -E 's/^[[:space:]]*(dictcheck|enforcing)[[:space:]]*=[[:space:]]*0/#&/'
    grep -Eqs '^[[:space:]]*enforce_for_root' "${PWQ}" || { backup "${PWQ}"; echo "enforce_for_root" >> "${PWQ}"; }

    setval /etc/security/pwhistory.conf remember "${PASS_REMEMBER}" " = "
    grep -Eq '^[[:space:]]*enforce_for_root' /etc/security/pwhistory.conf || { backup /etc/security/pwhistory.conf; echo "enforce_for_root" >> /etc/security/pwhistory.conf; }

    PAMD="/etc/pam.d/common-auth /etc/pam.d/common-account /etc/pam.d/common-password /etc/pam.d/common-session /etc/pam.d/common-session-noninteractive"
    backup ${PAMD}

    pam_ready() {
        grep -Eq '^auth.*pam_faillock\.so.*preauth' /etc/pam.d/common-auth &&
        grep -Eq '^auth.*pam_faillock\.so.*authfail' /etc/pam.d/common-auth &&
        grep -Eq '^account.*pam_faillock\.so' /etc/pam.d/common-account &&
        grep -Eq '^password.*pam_pwquality\.so' /etc/pam.d/common-password &&
        grep -Eq '^password.*pam_pwhistory\.so' /etc/pam.d/common-password &&
        ! grep -Eq '^[^#]*pam_cracklib' /etc/pam.d/common-password
    }
    if ! pam_ready
    then
        put /usr/share/pam-configs/faillock 644 <<'EOF'
Name: Lock account after failed logins
Default: yes
Priority: 0
Auth-Type: Primary
Auth:
	[default=die]	pam_faillock.so authfail
EOF
        put /usr/share/pam-configs/faillock_notify 644 <<'EOF'
Name: Report failed logins and reset the count on success
Default: yes
Priority: 1024
Auth-Type: Primary
Auth:
	requisite	pam_faillock.so preauth
Account-Type: Primary
Account:
	required	pam_faillock.so
EOF
        put /usr/share/pam-configs/pwhistory 644 <<'EOF'
Name: Password history
Default: yes
Priority: 1023
Password-Type: Primary
Password:
	requisite	pam_pwhistory.so
EOF
        run pam-auth-update --package --enable unix faillock faillock_notify pwquality pwhistory
        # Files edited by hand (as the Debian 11 script did) are skipped by pam-auth-update without --force
        pam_ready || run pam-auth-update --force --enable unix faillock faillock_notify pwquality pwhistory
    fi

    # Values on the PAM lines override the .conf files, so both carry the same policy.
    # The MBSS scan reads both places (5.3.3.1.1 to 5.3.3.2.5).
    edit /etc/pam.d/common-auth -E '/^[^#]*pam_faillock\.so/ s/[[:space:]]+(deny|unlock_time|root_unlock_time)=[^[:space:]]+//g; /^[^#]*pam_faillock\.so/ { s/[[:space:]]+even_deny_root//g; s/[[:space:]]*$/ deny='"${LOCK_ATTEMPTS}"' unlock_time='"${LOCK_SECONDS}"'/ }; /^[^#]*pam_unix\.so/ s/[[:space:]]+nullok(_secure)?\b//g'
    edit /etc/pam.d/common-password -E '/^[^#]*pam_pwquality\.so/ { s/[[:space:]]+(minlen|difok|minclass|maxrepeat|maxsequence|[dulo]credit|dictcheck|enforcing)=[^[:space:]]+//g; s/[[:space:]]*$/ minlen='"${PASS_MINLEN}"' difok=3 maxrepeat=3 maxsequence=3/ }; /^[^#]*pam_pwhistory\.so/ s/[[:space:]]+(remember=[^[:space:]]+|enforce_for_root|use_authtok)//g; /^[^#]*pam_unix\.so/ s/[[:space:]]+(remember=[^[:space:]]+|minlen=[^[:space:]]+|nullok|md5|bigcrypt|sha256|blowfish)\b//g'
    edit /etc/pam.d/common-password -E '/^[^#]*pam_unix\.so/ { /use_authtok/! s/pam_unix\.so/& use_authtok/; /yescrypt|sha512/! s/$/ yescrypt/ }'
    # MBSS 5.3.3.3.3 allows use_authtok only once, and pam_unix needs it (5.3.3.4.4). pam_pwhistory still
    # checks the password that pam_pwquality asked for, because that one is already set.
    edit /etc/security/pwhistory.conf -E 's/^[[:space:]]*use_authtok/#&/'
    edit /usr/share/pam-configs/pwhistory -E '/pam_pwhistory\.so/ s/[[:space:]]+use_authtok\b//g'
    # Same for the templates, so a later pam-auth-update does not bring nullok back
    edit /usr/share/pam-configs/unix -E '/pam_unix\.so/ s/[[:space:]]+nullok\b//g'

    PAM_BAD="$(sed -nE 's/^[^#]*[[:space:]](pam_[a-z0-9_]+\.so).*/\1/p' ${PAMD} | sort -u | while read -r SO; do find /usr/lib -path "*/security/${SO}" | grep -q . || echo "${SO}"; done)"
    if [ -n "${PAM_BAD}" ] || ! pam_ready
    then
        warn "PAM check failed (${PAM_BAD:-modules missing}); the previous PAM files were restored"
        for F in ${PAMD}; do restore "${F}"; done
    fi
fi

# ------------------------------- 5.4 ACCOUNTS --------------------------------

section "Accounts and passwords (5.4)"

setval /etc/login.defs PASS_MAX_DAYS "${PASS_MAX_DAYS}" $'\t'
setval /etc/login.defs PASS_MIN_DAYS "${PASS_MIN_DAYS}" $'\t'
setval /etc/login.defs PASS_WARN_AGE "${PASS_WARN_DAYS}" $'\t'
setval /etc/login.defs ENCRYPT_METHOD YESCRYPT " "
setval /etc/login.defs USERGROUPS_ENAB no " "
useradd -D | grep -qx "INACTIVE=${PASS_INACTIVE_DAYS}" || useradd -D -f "${PASS_INACTIVE_DAYS}"

# Password ageing for every account that has a password.
# An old password would expire (or lock the account) the moment the limit is set, so those are reported instead.
TODAY=$(( $(date +%s) / 86400 ))
while IFS=: read -r U HASH LAST MIN MAX WARN INACT _
do
    [[ "${HASH}" == \$* ]] || continue
    LIMIT="${PASS_MAX_DAYS}"
    # An expired root password also stops root's cron jobs, so root keeps any value CIS accepts (1-365)
    [ "${U}" = "root" ] && LIMIT=365
    [ "${MIN:-0}" -ge 1 ] || run chage --mindays "${PASS_MIN_DAYS}" "${U}"
    [ "${WARN:-0}" -ge 7 ] || run chage --warndays "${PASS_WARN_DAYS}" "${U}"
    NEWMAX="${MAX}"
    { [ -n "${MAX}" ] && [ "${MAX}" -ge 1 ] && [ "${MAX}" -le "${LIMIT}" ]; } || NEWMAX="${LIMIT}"
    NEWINACT="${INACT}"
    { [ -n "${INACT}" ] && [ "${INACT}" -ge 0 ] && [ "${INACT}" -le 45 ]; } || NEWINACT="${PASS_INACTIVE_DAYS}"
    [ "${NEWMAX}" = "${MAX}" ] && [ "${NEWINACT}" = "${INACT}" ] && continue
    AGE=$(( TODAY - ${LAST:-0} ))
    if [ "${AGE}" -ge "${NEWMAX}" ]
    then
        left "5.4.1.1  ${U}: password is ${AGE} days old, limit ${NEWMAX}. Change it (passwd ${U}), then run this script again"
        continue
    fi
    run chage --maxdays "${NEWMAX}" --inactive "${NEWINACT}" "${U}" && info "${U}: password expires after ${NEWMAX} days, locked ${NEWINACT} days later"
done < /etc/shadow

# umask and shell timeout: moved from /etc/profile (appended on every run) to /etc/profile.d
edit /etc/profile -E '/^umask 037$/d; /^readonly TMOUT=[0-9]+ ; export TMOUT$/d'
edit /etc/bash.bashrc -E '/^umask 037$/d'
echo "umask ${UMASK_VALUE}" | put /etc/profile.d/60-umask.sh 644
if ! grep -Eqs '\bTMOUT=' /etc/profile /etc/bash.bashrc /etc/profile.d/*.sh || [ -f /etc/profile.d/60-tmout.sh ]
then
    echo "readonly TMOUT=${SHELL_TIMEOUT} ; export TMOUT" | put /etc/profile.d/60-tmout.sh 644
fi
setval /etc/login.defs UMASK "${UMASK_VALUE}" " "
# In Debian 13 pam_umask gives the group the same rights as the owner (037 becomes 007) unless "nousergroups" is set
for F in /etc/pam.d/common-session /etc/pam.d/common-session-noninteractive
do
    grep -Eq '^session.*pam_umask\.so' "${F}" || { backup "${F}"; echo "session optional			pam_umask.so nousergroups" >> "${F}"; }
    edit "${F}" -E '/^session.*pam_umask\.so/ { s/[[:space:]]+umask=[0-7]+//; s/[[:space:]]+usergroups\b//; /nousergroups/! s/[[:space:]]*$/ nousergroups/ }'
done
for F in /root/.bashrc /root/.profile /root/.bash_profile; do edit "${F}" -E 's/^([[:space:]]*umask[[:space:]]+)0?(0[0-7][0-7]|[0-7][01][0-7]|[0-7][0-7][0-6])[[:space:]]*$/\1027/'; done

edit /etc/shells '/nologin/d'
LOGIN_SYS="$(awk -F: '$3>0 && $3<1000 && $1 !~ /^(sync|shutdown|halt)$/ && $NF !~ /(nologin|false|sync)$/ {print $1}' /etc/passwd | paste -sd' ')"
if [ -n "${LOGIN_SYS}" ]
then
    if [ "${NOLOGIN_SYSTEM_ACCOUNTS}" = "yes" ]
    then
        for U in ${LOGIN_SYS}; do run usermod -s /usr/sbin/nologin "${U}"; done
    else
        left "5.4.2.7  system accounts keep their login shell: ${LOGIN_SYS} (NOLOGIN_SYSTEM_ACCOUNTS=yes)"
    fi
fi
awk -F: '$1!="root" && $NF ~ /(nologin|false)$/ {print $1}' /etc/passwd | while read -r U
do
    passwd -S "${U}" 2>/dev/null | awk '$2 !~ /^L/ {exit 1}' || run usermod -L "${U}"
done

# ------------------------------- IDS SERVER ----------------------------------

if [ "${TYPE}" = "ids" ]
then
    section "IDS server (nginx, postgresql, tsg-ui, grafana)"

    # --- certificate: created only when there is none, so a real one is never lost
    if [ -d /opt/secgen/etc/ssl ] && { [ "${REPLACE_CERTIFICATE}" = "yes" ] || [ ! -s /opt/secgen/etc/ssl/cert.pem ] || [ ! -s /opt/secgen/etc/ssl/cert.key ]; }
    then
        need ssl-cert
        backup /opt/secgen/etc/ssl/cert.pem /opt/secgen/etc/ssl/cert.key
        run make-ssl-cert generate-default-snakeoil --force-overwrite
        cp -pf /etc/ssl/certs/ssl-cert-snakeoil.pem /opt/secgen/etc/ssl/cert.pem
        cp -pf /etc/ssl/private/ssl-cert-snakeoil.key /opt/secgen/etc/ssl/cert.key
        chown root:ssl-cert /opt/secgen/etc/ssl/cert.key
    fi
    # Same access as on production, root:ssl-cert 0640, so that postgres can read the key.
    # /opt/ssl may be a link to the other folder or a copy. A key with another owner or group is left alone.
    for KEY in /opt/secgen/etc/ssl/cert.key /opt/ssl/cert.key
    do
        [ -f "${KEY}" ] || continue
        KEY="$(readlink -f "${KEY}")"
        chmod o-rwx "${KEY}"
        if [ "$(stat -c %U:%G "${KEY}")" = "root:root" ] && need ssl-cert
        then
            chown root:ssl-cert "${KEY}" && chmod 640 "${KEY}" && info "${KEY}: now root:ssl-cert 0640 (was root:root)"
        fi
    done
    # Debian's postgresql package does this too; the running server only sees it after a restart
    if getent passwd postgres > /dev/null && getent group ssl-cert > /dev/null && ! id -nG postgres | grep -qw ssl-cert
    then
        run usermod -aG ssl-cert postgres && REBOOT="yes"
    fi

    # --- nginx
    if installed nginx || installed nginx-extras || installed nginx-core || installed nginx-full
    then
        NG=/etc/nginx/nginx.conf
        SITE=/etc/nginx/sites-available/default
        backup "${NG}" "${SITE}"
        NG_NEW="no"
        edit "${NG}" -E 's/^([[:space:]]*)ssl_protocols[[:space:]][^;]*;/\1ssl_protocols TLSv1.2 TLSv1.3;/' && NG_NEW="yes"
        if ! grep -Eq '^[[:space:]]*ssl_ciphers' "${NG}"
        then
            edit "${NG}" "/^[[:space:]]*ssl_protocols/a \\\tssl_ciphers 'TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:DHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384';" && NG_NEW="yes"
        fi
        if ! grep -qs 'Strict-Transport-Security' "${SITE}"
        then
            edit "${SITE}" 's#add_header X-Frame-Options SAMEORIGIN;#&\nadd_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;#' && NG_NEW="yes"
        fi
        if grep -qs 'gzip_vary on;' "${SITE}" && ! grep -q 'more_set_headers' "${SITE}" && need libnginx-mod-http-headers-more-filter
        then
            edit "${SITE}" 's#gzip_vary on;#&\n\n    more_set_headers "Server: TSG";\n    if ( $request_method !~ ^(GET|POST|PUT|DELETE)$ ) {\n        return 405;\n    }#' && NG_NEW="yes"
        fi
        if [ "${NG_NEW}" = "yes" ]
        then
            if run nginx -t
            then
                run systemctl reload nginx
            else
                warn "the new nginx configuration did not pass 'nginx -t'; the previous files were restored"
                restore "${NG}"; restore "${SITE}"
            fi
        fi
    fi

    # --- postgresql: any version, not only 13
    for PGCONF in /etc/postgresql/*/tsg/postgresql.conf
    do
        [ -f "${PGCONF}" ] || continue
        CERTDIR=""
        for D in /opt/ssl /opt/secgen/etc/ssl; do [ -z "${CERTDIR}" ] && [ -s "${D}/cert.pem" ] && [ -s "${D}/cert.key" ] && CERTDIR="${D}"; done
        if [ -n "${CERTDIR}" ] && grep -Eq '^ssl_(cert|key)_file.*ssl-cert-snakeoil' "${PGCONF}"
        then
            # PostgreSQL does not start with a key that belongs to another certificate
            if [ "$(openssl x509 -in "${CERTDIR}/cert.pem" -noout -pubkey 2>/dev/null)" != "$(openssl pkey -in "${CERTDIR}/cert.key" -passin pass: -pubout 2>/dev/null)" ]
            then
                warn "${CERTDIR}/cert.key does not belong to cert.pem; postgresql.conf not changed"
            elif runuser -u postgres -- test -r "${CERTDIR}/cert.key"
            then
                edit "${PGCONF}" -e "s#/etc/ssl/certs/ssl-cert-snakeoil.pem#${CERTDIR}/cert.pem#" -e "s#/etc/ssl/private/ssl-cert-snakeoil.key#${CERTDIR}/cert.key#" && run systemctl reload postgresql
            else
                warn "postgres cannot read ${CERTDIR}/cert.key; postgresql.conf not changed"
            fi
        fi
    done
    if getent passwd postgres > /dev/null
    then
        [ -d /var/log/postgresql ] && { chown postgres:postgres /var/log/postgresql; chmod 750 /var/log/postgresql; }
        [ -d /var/lib/postgresql ] && chmod 750 /var/lib/postgresql
        # An override in /etc survives package upgrades; the file in /usr/lib does not
        [ -f /usr/lib/tmpfiles.d/postgresql.conf ] && sed -E 's#^d /var/log/postgresql .*#d /var/log/postgresql 0750 postgres postgres - -#' /usr/lib/tmpfiles.d/postgresql.conf | put /etc/tmpfiles.d/postgresql.conf 644
    fi

    # --- service accounts
    getent group ss7ui > /dev/null || groupadd -g 3434 ss7ui
    getent passwd ss7ui > /dev/null || useradd -u 3434 -g ss7ui -d /nonexistent -s /usr/sbin/nologin ss7ui
    # Primary group is grafana, no longer 0 (CIS 5.4.2.2: only root may have GID 0)
    getent group grafana > /dev/null || groupadd -g 472 grafana
    getent passwd grafana > /dev/null || useradd -u 472 -g grafana -d /nonexistent -s /usr/sbin/nologin grafana

    # --- docker-compose monitoring stack, only where it is used
    if [ -d /monitor/tick ]
    then
        [ -d /monitor/tick/grafana/data ] && chown -R grafana:root /monitor/tick/grafana/data
        if ! grep -q 'TMPDIR=/monitor/tmp' /root/.bashrc 2>/dev/null
        then
            backup /root/.bashrc
            printf '\n# docker-compose cannot run from /tmp because it is mounted noexec\nmkdir -p /monitor/tmp\nexport TMPDIR=/monitor/tmp\n' >> /root/.bashrc
        fi
        put /monitor/tick/tick-start.sh "$(stat -c %a /monitor/tick/tick-start.sh 2>/dev/null || echo 750)" <<'EOF'
#!/usr/bin/env bash

# docker-compose cannot run from /tmp because it is mounted noexec
mkdir -p /monitor/tmp
export TMPDIR=/monitor/tmp

exec docker-compose up -d
EOF
    fi
fi

# ------------------------------- 6.1 LOGS ------------------------------------

section "System logs (6.1)"

info "log system: ${LOGGING}"
FWD="no"
[ "${LOGGING}" = "rsyslog" ] && FWD="yes"

# Drop-in files are read after journald.conf, sorted by name
edit /etc/systemd/journald.conf -E "s/^(ForwardToSyslog)=.*/\\1=${FWD}/"
printf '[Journal]\nStorage=persistent\nCompress=yes\nForwardToSyslog=%s\n' "${FWD}" | put /etc/systemd/journald.conf.d/zz-hardening.conf 644 && run systemctl restart systemd-journald

if [ "${LOGGING}" = "rsyslog" ]
then
    need rsyslog rsyslog-gnutls
    need logrotate
    # File names that MBSS 6.1.2.5 expects, the same as the Debian 11 script used
    edit /etc/rsyslog.conf -E 's|^(auth,authpriv\.\*[[:space:]]+)-?/var/log/auth\.log|\1/var/log/secure|; s|^#?(cron\.\*[[:space:]]+)-?/var/log/cron\.log|\1/var/log/cron|; s|^(mail\.\*[[:space:]]+)-?/var/log/mail\.log|\1-/var/log/mail|; s|^mail\.warn([[:space:]])|mail.warning\1|'
    RS_FILE=/etc/rsyslog.d/60-hardening.conf
    RS_OTHER="$(find /etc/rsyslog.conf /etc/rsyslog.d -type f -name '*.conf' ! -path "${RS_FILE}")"
    RS_ADD="$(while read -r SEL TARGET
    do
        # Only rules that no other file has yet
        awk -v s="${SEL}" '$1==s {f=1} END {exit !f}' ${RS_OTHER} || printf '%-32s %s\n' "${SEL}" "${TARGET}"
    done <<'EOF'
auth,authpriv.* /var/log/secure
cron.* /var/log/cron
mail.* -/var/log/mail
mail.info -/var/log/mail.info
mail.warning -/var/log/mail.warn
mail.err /var/log/mail.err
news.crit -/var/log/news/news.crit
news.err -/var/log/news/news.err
news.notice -/var/log/news/news.notice
*.=warning;*.=err -/var/log/warn
*.crit /var/log/warn
*.*;mail.none;news.none -/var/log/messages
local0,local1.* -/var/log/localmessages
local2,local3.* -/var/log/localmessages
local4,local5.* -/var/log/localmessages
local6,local7.* -/var/log/localmessages
*.emerg :omusrmsg:*
EOF
    )"
    RS_SUM="$(cat /etc/rsyslog.conf ${RS_FILE} 2>/dev/null | md5sum)"
    [ -z "${RS_ADD}" ] || printf '# Written by debianHardening.sh\n$FileCreateMode 0640\n%s\n' "${RS_ADD}" | put "${RS_FILE}" 640
    [ "${RS_SUM}" = "$(cat /etc/rsyslog.conf ${RS_FILE} 2>/dev/null | md5sum)" ] || RS_NEW="yes"
    # Without this the extra files grow for ever: Debian only rotates its own names
    ROTATE=""
    for F in /var/log/secure /var/log/warn /var/log/messages /var/log/localmessages /var/log/news/news.crit /var/log/news/news.err /var/log/news/news.notice /var/log/cron /var/log/mail /var/log/mail.info /var/log/mail.warn /var/log/mail.err
    do
        grep -Fqs "${F}" /etc/rsyslog.conf /etc/rsyslog.d/*.conf || continue
        grep -Eqs "^${F}([[:space:]]|\$)" $(find /etc/logrotate.d -type f ! -name hardening) && continue
        grep -Ehs "[[:space:]]-?${F}[[:space:]]*\$" /etc/rsyslog.conf /etc/rsyslog.d/*.conf | grep -qv '^#' && ROTATE="${ROTATE}${F}"$'\n'
    done
    if [ -n "${ROTATE}" ]
    then
        printf '%s{\n\trotate 4\n\tweekly\n\tmissingok\n\tnotifempty\n\tcompress\n\tdelaycompress\n\tsharedscripts\n\tcreate 0640 root adm\n\tpostrotate\n\t\t/usr/lib/rsyslog/rsyslog-rotate\n\tendscript\n}\n' "${ROTATE}" | put /etc/logrotate.d/hardening 644
    fi
    if [ -n "${RSYSLOG_REMOTE}" ]
    then
        RHOST="${RSYSLOG_REMOTE%%:*}"
        RPORT="514"
        [[ "${RSYSLOG_REMOTE}" == *:* ]] && RPORT="${RSYSLOG_REMOTE##*:}"
        printf '*.* action(type="omfwd" target="%s" port="%s" protocol="tcp" action.resumeRetryCount="100" queue.type="LinkedList" queue.size="1000")\n' "${RHOST}" "${RPORT}" | put /etc/rsyslog.d/70-hardening-remote.conf 640 && RS_NEW="yes"
    elif ! grep -Eqs '^[^#]*(@@|omfwd)' /etc/rsyslog.conf /etc/rsyslog.d/*.conf
    then
        left "6.1.2.6  logs are not sent to a remote log host (RSYSLOG_REMOTE=host:port)"
    fi
    grep -Eqs 'StreamDriver[[:space:]]*=[[:space:]]*"gtls"' /etc/rsyslog.conf /etc/rsyslog.d/*.conf ||
        left "6.1.2.10 log forwarding is not encrypted: needs TLS on your log server and its CA certificate"
    left "6.1.1    the journald items 6.1.1.1.4, 6.1.1.2.1 and 6.1.1.2.3 fail while rsyslog is used: ask for an exception"
    if [ "${RS_NEW:-no}" = "yes" ]
    then
        if run rsyslogd -N1; then run systemctl restart rsyslog; else warn "rsyslog configuration has an error; see ${LOG}"; fi
    fi
    run systemctl enable --now rsyslog
else
    left "6.1.1.2  logs are not sent to a remote host: systemd-journal-upload needs your log server and certificates"
fi

# New log files are created 0640; the old script added "0640" again on every run
edit /etc/logrotate.conf -E 's/^create([[:space:]]+0640)*[[:space:]]*$/create 0640/'
for F in /etc/logrotate.d/dpkg /etc/logrotate.d/alternatives /etc/logrotate.d/apt; do edit "${F}" -E 's/^([[:space:]]*create[[:space:]]+)0?644/\10640/'; done

# ------------------------------- 6.2 AUDITD ----------------------------------

section "Audit (6.2)"

# AIDE is installed first because it adds set-user-ID programs that need an audit rule
need aide aide-common
if need auditd audispd-plugins
then
    AC=/etc/audit/auditd.conf
    AC_SUM="$(md5sum < "${AC}")"
    setval "${AC}" max_log_file 32 " = "
    setval "${AC}" max_log_file_action keep_logs " = "
    setval "${AC}" log_group adm " = "
    case "$(getval "${AC}" space_left_action | tr 'A-Z' 'a-z')" in
        email|exec|single|halt) : ;;
        *) setval "${AC}" space_left_action email " = " ;;
    esac
    case "$(getval "${AC}" disk_error_action | tr 'A-Z' 'a-z')" in
        syslog|single|halt) : ;;
        *) setval "${AC}" disk_error_action syslog " = " ;;
    esac
    if [ "${AUDIT_HALT_WHEN_FULL}" = "yes" ]
    then
        setval "${AC}" disk_full_action halt " = "
        setval "${AC}" admin_space_left_action single " = "
    else
        left "6.2.2.3  the server keeps running when the audit disk is full (also 6.2.2.4; AUDIT_HALT_WHEN_FULL=yes)"
    fi
    [ "${AC_SUM}" = "$(md5sum < "${AC}")" ] || run service auditd restart || run systemctl restart auditd

    # Rules in the "-a ... -F path=" form of the Debian 13 benchmark. The older "-w path" form is reported as missing.
    # auditctl refuses a dir= rule when the directory does not exist
    mkdir -p /etc/netplan /etc/NetworkManager /etc/network/interfaces.d
    SUDOLOG="$(grep -Ehos '^[[:space:]]*Defaults.*logfile="?[^",[:space:]]+' /etc/sudoers /etc/sudoers.d/* | tail -1 | sed -E 's/.*logfile="?//')"
    A="-a always,exit -F arch=b64"
    USR="-F auid>=1000 -F auid!=unset"
    w() { echo "${A} -S all -F $1 -F perm=wa -k $2"; }
    x() { echo "${A} -S all -F path=$1 -F perm=x ${USR} -k $2"; }
    WANTED="$(
        w path=/etc/sudoers scope; w dir=/etc/sudoers.d scope
        echo "${A} -C euid!=uid -F auid!=unset -S execve -k user_emulation"
        w "path=${SUDOLOG:-/var/log/sudo.log}" sudo_log_file
        echo "${A} -S adjtimex,settimeofday -k time-change"
        echo "${A} -S clock_settime -F a0=0x0 -k time-change"
        w path=/etc/localtime localtime-change
        echo "${A} -S sethostname,setdomainname -k system-locale"
        for F in issue issue.net hosts hostname network/interfaces; do w "path=/etc/${F}" system-locale; done
        for F in network/interfaces.d netplan NetworkManager; do w "dir=/etc/${F}" system-locale; done
        echo "${A} -S creat,open,openat,truncate,ftruncate -F exit=-EACCES ${USR} -k access"
        echo "${A} -S creat,open,openat,truncate,ftruncate -F exit=-EPERM ${USR} -k access"
        for F in group passwd gshadow shadow security/opasswd nsswitch.conf pam.conf; do w "path=/etc/${F}" identity; done
        w dir=/etc/pam.d identity
        echo "${A} -S chmod,fchmod,fchmodat,fchmodat2 ${USR} -k perm_mod"
        echo "${A} -S chown,fchown,lchown,fchownat ${USR} -k perm_mod"
        echo "${A} -S setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr ${USR} -k perm_mod"
        echo "${A} -S mount ${USR} -k mounts"
        w path=/var/run/utmp session; w path=/var/log/wtmp session; w path=/var/log/btmp session
        w path=/var/log/lastlog logins; w path=/var/run/faillock logins
        echo "${A} -S unlink,unlinkat ${USR} -k delete"
        echo "${A} -S rename,renameat,renameat2 ${USR} -k delete"
        w path=/etc/apparmor MAC-policy; w dir=/etc/apparmor.d MAC-policy
        for F in chcon setfacl chacl; do x "/usr/bin/${F}" perm_chng; done
        x /usr/sbin/usermod usermod
        x /usr/bin/kmod kernel_modules
        echo "${A} -S init_module,finit_module ${USR} -k kernel_modules"
        echo "${A} -S delete_module ${USR} -k kernel_modules"
        echo "${A} -S query_module ${USR} -k kernel_modules"
        for MP in $(findmnt -rnk -o TARGET,FSTYPE,OPTIONS | awk '$2 ~ /^(ext[234]|xfs|btrfs|overlay)$/ && $3 !~ /noexec|nosuid/ {print $1}')
        do
            find "${MP}" -xdev -type f -perm /6000 2>/dev/null
        done | sort -u | while read -r F; do x "${F}" privileged; done
    )"

    RULES=/etc/audit/rules.d/50-hardening.rules
    # Is this rule already in another file? Compares fields, not text, so order and syscall lists do not matter.
    has_rule() {
        cat $(find /etc/audit/rules.d -name '*.rules' ! -name 50-hardening.rules) /dev/null | awk -v want="$1" '
        function parse(line, T, S,   n,a,i,f,v,y,m,j) {
            split("",T); split("",S); n=split(line,a,/[ \t]+/)
            for (i=1;i<=n;i++) { f=a[i]
                if (f=="-S") { m=split(a[++i],y,","); for (j=1;j<=m;j++) if (y[j]!="all") S[y[j]]=1 }
                else if (f ~ /^-[aFCk]$/) { v=a[++i]; if (f=="-k") { f="-F"; v="key=" v }; if (v=="exit,always") v="always,exit"; gsub(/auid!=(unset|4294967295)/,"auid!=-1",v); sub(/\/$/,"",v); T[f v]=1 } } }
        BEGIN { parse(want,ET,ES) }
        /^[ \t]*-a/ { parse($0,CT,CS); ok=1
            for (t in ET) if (!(t in CT)) ok=0; for (t in CT) if (!(t in ET)) ok=0; for (s in ES) if (!(s in CS)) ok=0
            if (ok) { found=1; exit } }
        END { exit !found }'
    }
    # Turn off "-w" lines that the new rules replace, otherwise each event is logged twice
    while read -r P
    do
        for F in /etc/audit/rules.d/*.rules; do edit "${F}" -E "s|^[[:space:]]*-w[[:space:]]+${P//./\\.}/?[[:space:]]|#&|"; done
    done < <(grep -oE ' (path|dir)=[^ ]+' <<< "${WANTED}" | sed 's/.*=//' | sort -u)

    {
        echo "# Written by debianHardening.sh"
        while read -r R; do has_rule "${R}" || echo "${R}"; done <<< "${WANTED}"
    } | put "${RULES}" 640
    grep -Eqs '^[[:space:]]*-c\b' /etc/audit/rules.d/*.rules || echo "-c" | put /etc/audit/rules.d/01-initialize.rules 640
    [ "$(cat $(printf '%s\n' /etc/audit/rules.d/*.rules | sort -V) | grep -E '^[[:space:]]*-e[[:space:]]' | tail -1 | tr -d ' \t')" = "-e2" ] || echo "-e 2" | put /etc/audit/rules.d/99-finalize.rules 640

    if ! augenrules --check 2>/dev/null | grep -q 'No change'
    then
        if [ "$(auditctl -s 2>/dev/null | awk '$1=="enabled" {print $2}')" = "2" ]
        then
            # Locked until reboot; only refresh /etc/audit/audit.rules
            run augenrules
            REBOOT="yes"
            info "the running audit rules are locked; the new rules load at the next reboot"
        else
            run augenrules --load
        fi
    fi
    run systemctl enable auditd

    AUDITDIR="$(dirname "$(getval "${AC}" log_file)")"
    if [ -d "${AUDITDIR}" ] && [ "${AUDITDIR}" != "." ] && [ "${AUDITDIR}" != "/" ]
    then
        chmod g-w,o-rwx "${AUDITDIR}"
        find "${AUDITDIR}" -maxdepth 1 -type f -exec chown root:adm {} + -exec chmod u-x,g-wx,o-rwx {} +
    fi
    find /etc/audit -type f \( -name '*.conf' -o -name '*.rules' \) -exec chown root:root {} + -exec chmod u-x,g-wx,o-rwx {} +
fi

# ------------------------------- 6.3 AIDE ------------------------------------

section "File integrity (6.3)"

if need aide aide-common
then
    AIDE_NEW=""
    for T in auditctl auditd ausearch aureport augenrules
    do
        OPTS="$(aide --config /etc/aide/aide.conf -p "f:/usr/sbin/${T}" 2>/dev/null)"
        for O in p i n u g s b acl xattrs sha512
        do
            grep -Eq "(^|[+[:space:]])${O}([+[:space:]]|\$)" <<< "${OPTS}" || { AIDE_NEW="${AIDE_NEW}/usr/sbin/${T} p+i+n+u+g+s+b+acl+xattrs+sha512"$'\n'; break; }
        done
    done
    [ -n "${AIDE_NEW}" ] && printf '%s' "${AIDE_NEW}" | put /etc/aide/aide.conf.d/10_hardening_audit_tools 644
    if [ ! -s /var/lib/aide/aide.db ]
    then
        info "creating the AIDE database, this can take several minutes"
        run aideinit -y -f
        [ -s /var/lib/aide/aide.db ] || [ ! -s /var/lib/aide/aide.db.new ] || cp -p /var/lib/aide/aide.db.new /var/lib/aide/aide.db
        [ -s /var/lib/aide/aide.db ] || warn "the AIDE database was not created; see ${LOG}"
    fi
    run systemctl unmask dailyaidecheck.timer
    run systemctl enable --now dailyaidecheck.timer
fi

# ------------------------------- 7 FILES -------------------------------------

section "File and folder permissions (6.1.3, 7.1, 7.2)"

for F in /etc/passwd /etc/passwd- /etc/group /etc/group- /etc/shells; do [ -e "${F}" ] && { chown root:root "${F}"; chmod u-x,go-wx "${F}"; }; done
for F in /etc/shadow /etc/shadow- /etc/gshadow /etc/gshadow-; do [ -e "${F}" ] && { chown root:shadow "${F}"; chmod u-x,g-wx,o-rwx "${F}"; }; done
for F in /etc/security/opasswd /etc/security/opasswd.old; do [ -e "${F}" ] && { chown root:root "${F}"; chmod u-x,go-rwx "${F}"; }; done

# Application folders
[ -d /var/www/ss7 ] && chmod -R o-w /var/www/ss7
[ -e /var/www/help ] && chown root:root /var/www/help
chown -f root:root /var/lib/dpkg/info/tsg-*
if getent passwd telegraf > /dev/null && [ -d /etc/telegraf ]
then
    chown -R telegraf:telegraf /etc/telegraf
    chmod 750 /etc/telegraf
    if ! id -nG telegraf | grep -qw root
    then
        run usermod -a -G root telegraf
        run systemctl try-restart telegraf
    fi
fi

# World-writable files, and folders without the sticky bit, on local disks
SCAN="$(findmnt -rnk -o TARGET,FSTYPE | awk '$2 ~ /^(ext[234]|xfs|btrfs)$/ {print $1}')"
for MP in ${SCAN}
do
    find "${MP}" -xdev \( -path '*/containerd/*' -o -path '*/docker/*' \) -prune -o -type f -perm -0002 -print -exec chmod o-w {} + >> "${LOG}" 2>/dev/null
    find "${MP}" -xdev \( -path '*/containerd/*' -o -path '*/docker/*' \) -prune -o -type d -perm -0002 ! -perm -1000 -print -exec chmod a+t {} + >> "${LOG}" 2>/dev/null
done
UNOWNED="$(for MP in ${SCAN}; do find "${MP}" -xdev \( -path '*/containerd/*' -o -path '*/docker/*' \) -prune -o \( -nouser -o -nogroup \) -print 2>/dev/null; done)"
if [ -n "${UNOWNED}" ]
then
    printf 'Files without an owner:\n%s\n' "${UNOWNED}" >> "${LOG}"
    left "7.1.12   $(wc -l <<< "${UNOWNED}") files have no valid owner, first: $(head -1 <<< "${UNOWNED}") (full list in the log)"
fi

# Log files. Owners are not changed: postgresql and zabbix must keep writing to their own logs.
find /var/log -xdev -type f ! -name 'wtmp*' ! -name 'btmp*' ! -name 'lastlog*' -perm /0137 -exec chmod u-x,g-wx,o-rwx {} +
find /var/log -xdev -type f \( -name 'wtmp*' -o -name 'btmp*' -o -name 'lastlog*' \) -perm /0113 -exec chmod ug-x,o-wx {} +
find /var/log -xdev -mindepth 1 -type d -perm /0007 -exec chmod o-rwx {} +
chmod 755 /var/log

UPDATES="$(apt-get -s upgrade 2>/dev/null | grep -c '^Inst ')"
[ "${UPDATES}" = "0" ] || left "1.2.2.1  ${UPDATES} package updates are waiting: plan a maintenance window for apt upgrade"

# Home folders and dot files of people who can log in
awk -F: '$3>=1000 && $3<65534 && $NF !~ /(nologin|false)$/ {print $1":"$6}' /etc/passwd | while IFS=: read -r U H
do
    [ -d "${H}" ] && [ "${H}" != "/" ] || continue
    chown "${U}" "${H}"
    chmod g-w,o-rwx "${H}"
    find "${H}" -maxdepth 1 -type f -name '.*' -exec chmod u-x,go-wx {} +
    find "${H}" -maxdepth 1 -type f \( -name .netrc -o -name .bash_history \) -exec chmod go-rwx {} +
done

# ------------------------------- SUMMARY -------------------------------------

{
    echo
    echo "============================================================"
    if [ ${#WARNINGS[@]} -gt 0 ]
    then
        echo "WARNINGS:"
        printf '  - %s\n' "${WARNINGS[@]}"
    fi
    if [ ${#LEFT[@]} -gt 0 ]
    then
        echo "NOT CHANGED, your decision:"
        printf '  - %s\n' "${LEFT[@]}"
    fi
    echo "Backups: ${BACKUP_DIR}"
    echo "Log:     ${LOG}"
    if [ "${REBOOT}" = "yes" ]; then echo "REBOOT NEEDED to activate all changes."; fi
    echo "Before you close this session, open a new SSH session and test sudo."
} | tee -a "${LOG}"

rmdir "${BACKUP_DIR}" 2>/dev/null

exit 0
