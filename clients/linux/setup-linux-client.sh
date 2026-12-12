#!/usr/bin/env sh
#
# setup-linux-client.sh - point any Linux host at the central syslog server
#
# POSIX sh on purpose, not bash: this has to run on Alpine, busybox
# initramfs, minimal containers and old RHEL where /bin/bash may be absent.
#
# Handles:
#   Debian/Ubuntu/Mint/Pop         apt-get   systemd
#   RHEL/Rocky/Alma/CentOS/Fedora  dnf/yum   systemd
#   SUSE/openSUSE                  zypper    systemd
#   Arch/Manjaro                   pacman    systemd
#   Alpine                         apk       openrc
#   older SysV hosts               (any)     service/init.d
#
# Daemons: rsyslog (preferred) or syslog-ng. If one is already running,
# that one is configured - never both. Two daemons fighting over /dev/log
# is a silent, miserable failure.
#
# Usage:
#   ./setup-linux-client.sh --server 192.0.2.10
#   ./setup-linux-client.sh --server 192.0.2.10 --protocol tcp --dry-run
#   ./setup-linux-client.sh --check
#   ./setup-linux-client.sh --remove
#
set -eu

SCRIPT_VERSION="1.0"
CONF_NAME="90-forward-central.conf"
RSYSLOG_CONF="/etc/rsyslog.d/${CONF_NAME}"
SYSLOGNG_CONF="/etc/syslog-ng/conf.d/${CONF_NAME}"

SERVER=""
PORT="514"
PROTOCOL="udp"
FACILITY="*.*"
DRY_RUN=0
CHECK_ONLY=0
REMOVE=0
NO_INSTALL=0
NO_TEST=0

# ------------------------------------------------------------------ output

if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
    C_RED=$(printf '\033[31m'); C_GRN=$(printf '\033[32m')
    C_YEL=$(printf '\033[33m'); C_BLU=$(printf '\033[34m')
    C_BLD=$(printf '\033[1m');  C_OFF=$(printf '\033[0m')
else
    C_RED=''; C_GRN=''; C_YEL=''; C_BLU=''; C_BLD=''; C_OFF=''
fi

say()  { printf '%s\n' "$*"; }
ok()   { printf '%s  ok  %s %s\n' "$C_GRN" "$C_OFF" "$*"; }
warn() { printf '%s warn %s %s\n' "$C_YEL" "$C_OFF" "$*"; }
err()  { printf '%s fail %s %s\n' "$C_RED" "$C_OFF" "$*" >&2; }
info() { printf '%s  ..  %s %s\n' "$C_BLU" "$C_OFF" "$*"; }
head() { printf '\n%s%s%s\n' "$C_BLD" "$*" "$C_OFF"; }
die()  { err "$*"; exit 1; }

run() {
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '%s would run:%s %s\n' "$C_YEL" "$C_OFF" "$*"
        return 0
    fi
    "$@"
}

usage() {
    cat <<EOF
setup-linux-client.sh v${SCRIPT_VERSION}

Configures this host to forward all syslog to a central collector.

  --server HOST     collector address (required unless --check/--remove)
  --port PORT       default 514
  --protocol udp|tcp
                    default udp. tcp is reliable and queued but needs the
                    collector listening on tcp/514.
  --facility SEL    rsyslog selector, default '*.*' (everything).
                    e.g. '*.info;authpriv.none' to drop debug noise.
  --check           report current state and exit, change nothing
  --remove          delete the forwarding config and restart the daemon
  --no-install      fail rather than installing a syslog daemon
  --no-test         skip the end-to-end test message
  --dry-run         print what would happen
  -h, --help        this

Run as root.
EOF
}

# ------------------------------------------------------------------ args

while [ $# -gt 0 ]; do
    case "$1" in
        --server)   SERVER="${2:-}";   shift 2 ;;
        --server=*) SERVER="${1#*=}";  shift ;;
        --port)     PORT="${2:-}";     shift 2 ;;
        --port=*)   PORT="${1#*=}";    shift ;;
        --protocol)   PROTOCOL="${2:-}";  shift 2 ;;
        --protocol=*) PROTOCOL="${1#*=}"; shift ;;
        --facility)   FACILITY="${2:-}";  shift 2 ;;
        --facility=*) FACILITY="${1#*=}"; shift ;;
        --dry-run)    DRY_RUN=1;    shift ;;
        --check)      CHECK_ONLY=1; shift ;;
        --remove)     REMOVE=1;     shift ;;
        --no-install) NO_INSTALL=1; shift ;;
        --no-test)    NO_TEST=1;    shift ;;
        -h|--help)    usage; exit 0 ;;
        *) die "unknown option: $1  (--help for usage)" ;;
    esac
done

case "$PROTOCOL" in
    udp|tcp) ;;
    *) die "--protocol must be udp or tcp, got '$PROTOCOL'" ;;
esac

case "$PORT" in
    ''|*[!0-9]*) die "--port must be numeric, got '$PORT'" ;;
esac

if [ "$CHECK_ONLY" -eq 0 ] && [ "$REMOVE" -eq 0 ] && [ -z "$SERVER" ]; then
    usage >&2
    die "--server is required"
fi

if [ "$(id -u)" -ne 0 ] && [ "$DRY_RUN" -eq 0 ]; then
    die "must run as root (try: sudo $0 $*)"
fi

# ------------------------------------------------------------------ detect

OS_ID="unknown"; OS_NAME="unknown"; OS_VER=""
detect_os() {
    if [ -r /etc/os-release ]; then
        # shellcheck disable=SC1091
        . /etc/os-release
        OS_ID="${ID:-unknown}"
        OS_NAME="${PRETTY_NAME:-${NAME:-unknown}}"
        OS_VER="${VERSION_ID:-}"
    elif [ -r /etc/redhat-release ]; then
        OS_ID="rhel"
        OS_NAME=$(cat /etc/redhat-release)
    elif [ -r /etc/debian_version ]; then
        OS_ID="debian"
        OS_NAME="Debian $(cat /etc/debian_version)"
    elif [ -r /etc/alpine-release ]; then
        OS_ID="alpine"
        OS_NAME="Alpine $(cat /etc/alpine-release)"
    fi
}

PKG=""
detect_pkg() {
    for p in apt-get dnf yum zypper pacman apk; do
        if command -v "$p" >/dev/null 2>&1; then PKG="$p"; return; fi
    done
}

INIT=""
detect_init() {
    if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
        INIT="systemd"
    elif command -v rc-service >/dev/null 2>&1; then
        INIT="openrc"
    elif command -v service >/dev/null 2>&1; then
        INIT="sysv"
    elif [ -d /etc/init.d ]; then
        INIT="initd"
    else
        INIT="none"
    fi
}

svc_is_running() {
    case "$INIT" in
        systemd) systemctl is-active --quiet "$1" 2>/dev/null ;;
        openrc)  rc-service "$1" status >/dev/null 2>&1 ;;
        sysv)    service "$1" status >/dev/null 2>&1 ;;
        initd)   [ -x "/etc/init.d/$1" ] && "/etc/init.d/$1" status >/dev/null 2>&1 ;;
        *)       return 1 ;;
    esac
}

DAEMON=""
DAEMON_STATE=""
detect_daemon() {
    # Prefer whatever is actually running. An installed-but-stopped
    # syslog-ng alongside a running rsyslog is common on rebuilt hosts,
    # and configuring the stopped one does nothing visible.
    for d in rsyslog syslog-ng; do
        if svc_is_running "$d"; then
            DAEMON="$d"; DAEMON_STATE="running"; return
        fi
    done
    for d in rsyslogd syslog-ng; do
        if command -v "$d" >/dev/null 2>&1; then
            case "$d" in
                rsyslogd) DAEMON="rsyslog" ;;
                *)        DAEMON="syslog-ng" ;;
            esac
            DAEMON_STATE="installed-stopped"; return
        fi
    done
    # journald-only host (common on minimal Fedora/CoreOS). Note it, but
    # we still want a real syslog daemon - journald's own forwarding is
    # less flexible and harder to verify.
    if svc_is_running systemd-journald; then
        DAEMON_STATE="journald-only"
    else
        DAEMON_STATE="absent"
    fi
}

pkg_name_for() {
    case "$1" in
        rsyslog)
            case "$PKG" in
                apk) echo "rsyslog" ;;
                *)   echo "rsyslog" ;;
            esac ;;
        syslog-ng) echo "syslog-ng" ;;
    esac
}

install_daemon() {
    want="$1"
    pkg=$(pkg_name_for "$want")
    info "installing $pkg with $PKG"
    case "$PKG" in
        apt-get)
            run env DEBIAN_FRONTEND=noninteractive apt-get update -qq
            run env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$pkg"
            ;;
        dnf)    run dnf install -y -q "$pkg" ;;
        yum)    run yum install -y -q "$pkg" ;;
        zypper) run zypper --non-interactive --quiet install "$pkg" ;;
        pacman) run pacman -Sy --noconfirm --needed "$pkg" ;;
        apk)    run apk add --no-cache "$pkg" ;;
        *)      die "no supported package manager found; install $pkg manually" ;;
    esac
}

# ------------------------------------------------------------------ config

write_rsyslog_conf() {
    target="@"
    [ "$PROTOCOL" = "tcp" ] && target="@@"

    conf_dir=$(dirname "$RSYSLOG_CONF")
    [ -d "$conf_dir" ] || run mkdir -p "$conf_dir"

    # Disk-assisted queue: if the collector is down the host spools to
    # disk and replays on reconnect rather than dropping. Capped at 256m
    # so a long outage can't fill /var on a small client.
    body=$(cat <<EOF
# Managed by setup-linux-client.sh v${SCRIPT_VERSION}
# Generated $(date -u '+%Y-%m-%d %H:%M:%S') UTC - edits will be overwritten.
#
# Forwards to the central collector. Local logging is unaffected.

\$WorkDirectory /var/spool/rsyslog
\$ActionQueueFileName centralfwd
\$ActionQueueType LinkedList
\$ActionQueueMaxDiskSpace 256m
\$ActionQueueSaveOnShutdown on
\$ActionResumeRetryCount -1
\$ActionResumeInterval 30

${FACILITY} ${target}${SERVER}:${PORT}
EOF
)

    if [ "$DRY_RUN" -eq 1 ]; then
        printf '%s would write %s:%s\n' "$C_YEL" "$RSYSLOG_CONF" "$C_OFF"
        printf '%s\n' "$body" | sed 's/^/    /'
    else
        [ -d /var/spool/rsyslog ] || mkdir -p /var/spool/rsyslog
        printf '%s\n' "$body" > "$RSYSLOG_CONF"
        chmod 644 "$RSYSLOG_CONF"
        ok "wrote $RSYSLOG_CONF"
    fi
}

write_syslogng_conf() {
    proto="udp"
    [ "$PROTOCOL" = "tcp" ] && proto="tcp"

    conf_dir=$(dirname "$SYSLOGNG_CONF")
    [ -d "$conf_dir" ] || run mkdir -p "$conf_dir"

    body=$(cat <<EOF
# Managed by setup-linux-client.sh v${SCRIPT_VERSION}
# Generated $(date -u '+%Y-%m-%d %H:%M:%S') UTC - edits will be overwritten.

destination d_central {
    ${proto}("${SERVER}" port(${PORT})
        disk-buffer(
            mem-buf-size(10485760)
            disk-buf-size(268435456)
            reliable(no)
            dir("/var/lib/syslog-ng")
        )
    );
};

log { source(s_src); destination(d_central); };
EOF
)

    if [ "$DRY_RUN" -eq 1 ]; then
        printf '%s would write %s:%s\n' "$C_YEL" "$SYSLOGNG_CONF" "$C_OFF"
        printf '%s\n' "$body" | sed 's/^/    /'
    else
        [ -d /var/lib/syslog-ng ] || mkdir -p /var/lib/syslog-ng
        printf '%s\n' "$body" > "$SYSLOGNG_CONF"
        chmod 644 "$SYSLOGNG_CONF"
        ok "wrote $SYSLOGNG_CONF"
    fi

    # The source name differs by distro: s_src on Debian/SUSE, s_sys on
    # RHEL, s_system elsewhere. Guessing wrong gives a config that
    # validates but forwards nothing, so check and say so.
    if [ -r /etc/syslog-ng/syslog-ng.conf ]; then
        src=$(grep -oE '^source[[:space:]]+s_[a-z_]+' \
              /etc/syslog-ng/syslog-ng.conf 2>/dev/null \
              | head -1 | awk '{print $2}') || src=""
        if [ -n "$src" ] && [ "$src" != "s_src" ]; then
            warn "syslog-ng source on this host is '$src', not 's_src'"
            warn "edit $SYSLOGNG_CONF and change source(s_src) to source($src)"
        fi
    fi
}

validate_conf() {
    case "$DAEMON" in
        rsyslog)
            if command -v rsyslogd >/dev/null 2>&1; then
                if [ "$DRY_RUN" -eq 1 ]; then
                    info "would validate: rsyslogd -N1"
                elif rsyslogd -N1 >/dev/null 2>&1; then
                    ok "rsyslog config validates"
                else
                    err "rsyslog config is invalid:"
                    rsyslogd -N1 2>&1 | sed 's/^/    /' >&2
                    return 1
                fi
            fi
            ;;
        syslog-ng)
            if command -v syslog-ng >/dev/null 2>&1; then
                if [ "$DRY_RUN" -eq 1 ]; then
                    info "would validate: syslog-ng --syntax-only"
                elif syslog-ng --syntax-only >/dev/null 2>&1; then
                    ok "syslog-ng config validates"
                else
                    err "syslog-ng config is invalid:"
                    syslog-ng --syntax-only 2>&1 | sed 's/^/    /' >&2
                    return 1
                fi
            fi
            ;;
    esac
}

# ------------------------------------------------------------------ service

svc_enable() {
    case "$INIT" in
        systemd) run systemctl enable "$1" >/dev/null 2>&1 || \
                 warn "could not enable $1 at boot" ;;
        openrc)  run rc-update add "$1" default >/dev/null 2>&1 || \
                 warn "could not enable $1 at boot" ;;
        sysv|initd)
            if command -v chkconfig >/dev/null 2>&1; then
                run chkconfig "$1" on >/dev/null 2>&1 || true
            elif command -v update-rc.d >/dev/null 2>&1; then
                run update-rc.d "$1" defaults >/dev/null 2>&1 || true
            fi ;;
    esac
}

svc_restart() {
    case "$INIT" in
        systemd) run systemctl restart "$1" ;;
        openrc)  run rc-service "$1" restart ;;
        sysv)    run service "$1" restart ;;
        initd)   run "/etc/init.d/$1" restart ;;
        *)       warn "no init system detected - restart $1 by hand"; return 1 ;;
    esac
}

# ------------------------------------------------------------------ checks

check_selinux() {
    command -v getenforce >/dev/null 2>&1 || return 0
    [ "$(getenforce 2>/dev/null)" = "Enforcing" ] || return 0

    if [ "$PORT" != "514" ]; then
        warn "SELinux is enforcing and the port is not 514."
        warn "rsyslog will be denied outbound on $PORT until you run:"
        say  "    semanage port -a -t syslogd_port_t -p $PROTOCOL $PORT"
    else
        info "SELinux enforcing; port 514 is already in syslogd_port_t"
    fi
}

check_firewall() {
    # Outbound is almost never blocked by a host firewall, but nftables
    # default-deny-output hosts exist and the symptom is baffling.
    if command -v nft >/dev/null 2>&1; then
        if nft list chain inet filter output 2>/dev/null \
           | grep -qE 'policy[[:space:]]+drop'; then
            warn "nftables output policy is drop - allow $PROTOCOL/$PORT outbound"
        fi
    fi
}

check_connectivity() {
    [ -n "$SERVER" ] || return 0

    if [ "$PROTOCOL" = "tcp" ]; then
        if command -v nc >/dev/null 2>&1; then
            if nc -z -w 5 "$SERVER" "$PORT" 2>/dev/null; then
                ok "tcp/$PORT reachable on $SERVER"
            else
                warn "tcp/$PORT NOT reachable on $SERVER"
                warn "check the collector is listening: ss -lntp | grep :$PORT"
            fi
        else
            info "nc not installed - skipping tcp reachability test"
            info "test from the collector instead: ss -lntp | grep :$PORT"
        fi
    else
        # UDP gives no acknowledgement. A successful sendto() proves
        # nothing about delivery, so don't pretend otherwise - the only
        # real test is looking for the message on the collector.
        info "udp is fire-and-forget; reachability cannot be tested from here"
        if command -v ping >/dev/null 2>&1; then
            if ping -c 1 -W 3 "$SERVER" >/dev/null 2>&1; then
                ok "$SERVER answers ping (does not prove udp/$PORT is open)"
            else
                warn "$SERVER does not answer ping (may just be ICMP-filtered)"
            fi
        fi
    fi
}

send_test() {
    [ "$NO_TEST" -eq 1 ] && return 0
    command -v logger >/dev/null 2>&1 || {
        warn "logger not installed - skipping test message"
        return 0
    }

    token="SYSLOGTEST-$(hostname)-$(date -u '+%H%M%S')-$$"
    if [ "$DRY_RUN" -eq 1 ]; then
        info "would send test message with token $token"
        return 0
    fi

    logger -p local0.notice -t syslog-client-setup "$token"
    sleep 2
    ok "test message sent"
    say ""
    say "Confirm it arrived. On the collector:"
    say "    ${C_BLD}grep -r '$token' <ARCHIVE_DIR>/\$(hostname)/${C_OFF}"
    say "Or in Graylog, search the last 5 minutes for:"
    say "    ${C_BLD}$token${C_OFF}"
}

report_state() {
    head "Host"
    say  "  os          $OS_NAME"
    say  "  id/version  ${OS_ID} ${OS_VER}"
    say  "  hostname    $(hostname)"
    say  "  fqdn        $(hostname -f 2>/dev/null || echo '(unresolved)')"
    say  "  pkg manager ${PKG:-none}"
    say  "  init        ${INIT}"

    head "Syslog daemon"
    if [ -n "$DAEMON" ]; then
        say "  daemon      $DAEMON ($DAEMON_STATE)"
    else
        say "  daemon      none ($DAEMON_STATE)"
    fi

    head "Forwarding config"
    found=0
    for f in "$RSYSLOG_CONF" "$SYSLOGNG_CONF"; do
        if [ -f "$f" ]; then
            found=1
            say "  present     $f"
            grep -vE '^\s*(#|$)' "$f" 2>/dev/null | sed 's/^/              /'
        fi
    done
    [ "$found" -eq 0 ] && say "  present     none"

    # Any other forwarding, however it got there - a stale @oldserver line
    # in rsyslog.conf will keep shipping to a decommissioned host forever.
    head "Other forwarding found"
    other=$(grep -rhoE '^[^#]*[[:space:]]@@?[A-Za-z0-9._-]+(:[0-9]+)?' \
            /etc/rsyslog.conf /etc/rsyslog.d/ 2>/dev/null \
            | grep -v "$CONF_NAME" || true)
    if [ -n "$other" ]; then
        printf '%s\n' "$other" | sed 's/^/  /'
    else
        say "  none"
    fi

    head "Hostname as the collector will see it"
    say  "  The collector files logs by reverse DNS of this host's IP."
    say  "  Without a PTR record it files under the IP address instead."
    for ip in $(hostname -I 2>/dev/null || echo ""); do
        case "$ip" in
            127.*|::1|fe80:*) continue ;;
        esac
        ptr=""
        if command -v dig >/dev/null 2>&1; then
            ptr=$(dig +short -x "$ip" 2>/dev/null | head -1)
        elif command -v nslookup >/dev/null 2>&1; then
            ptr=$(nslookup "$ip" 2>/dev/null | sed -n 's/.*name = \(.*\)\./\1/p' | head -1)
        fi
        if [ -n "$ptr" ]; then
            say "  $ip -> $ptr"
        else
            say "  $ip -> ${C_YEL}no PTR record${C_OFF} (will file under the IP)"
        fi
    done
}

# ------------------------------------------------------------------ remove

do_remove() {
    removed=0
    for f in "$RSYSLOG_CONF" "$SYSLOGNG_CONF"; do
        if [ -f "$f" ]; then
            run rm -f "$f"
            ok "removed $f"
            removed=1
        fi
    done
    if [ "$removed" -eq 0 ]; then
        info "nothing to remove"
        return 0
    fi
    if [ -n "$DAEMON" ]; then
        validate_conf || warn "config invalid after removal - check by hand"
        svc_restart "$DAEMON" && ok "$DAEMON restarted"
    fi
}

# ------------------------------------------------------------------ main

detect_os
detect_pkg
detect_init
detect_daemon

head "Central syslog client setup v${SCRIPT_VERSION}"
[ "$DRY_RUN" -eq 1 ] && warn "dry run - nothing will be changed"

if [ "$CHECK_ONLY" -eq 1 ]; then
    report_state
    check_selinux
    [ -n "$SERVER" ] && { head "Connectivity"; check_connectivity; }
    say ""
    exit 0
fi

if [ "$REMOVE" -eq 1 ]; then
    head "Removing forwarding config"
    do_remove
    say ""
    exit 0
fi

say  "  host      $OS_NAME"
say  "  init      $INIT"
say  "  target    ${SERVER}:${PORT}/${PROTOCOL}"
say  "  selector  $FACILITY"

head "1. Syslog daemon"
if [ -z "$DAEMON" ]; then
    if [ "$DAEMON_STATE" = "journald-only" ]; then
        info "only systemd-journald found - installing rsyslog alongside it"
    else
        info "no syslog daemon found"
    fi
    [ "$NO_INSTALL" -eq 1 ] && die "no syslog daemon and --no-install given"
    install_daemon rsyslog
    DAEMON="rsyslog"
    DAEMON_STATE="installed"
    ok "rsyslog installed"
else
    ok "using $DAEMON ($DAEMON_STATE)"
fi

head "2. Forwarding config"
case "$DAEMON" in
    rsyslog)   write_rsyslog_conf ;;
    syslog-ng) write_syslogng_conf ;;
    *)         die "unsupported daemon: $DAEMON" ;;
esac

head "3. Validate"
validate_conf || die "refusing to restart $DAEMON with an invalid config"

head "4. Enable and start"
svc_enable "$DAEMON"
if svc_restart "$DAEMON"; then
    if [ "$DRY_RUN" -eq 0 ]; then
        sleep 2
        if svc_is_running "$DAEMON"; then
            ok "$DAEMON is running"
        else
            err "$DAEMON failed to start after restart"
            case "$INIT" in
                systemd) systemctl status "$DAEMON" --no-pager -l 2>&1 \
                         | head -20 | sed 's/^/    /' >&2 ;;
            esac
            exit 1
        fi
    else
        info "would restart and verify $DAEMON"
    fi
fi

head "5. Checks"
check_selinux
check_firewall
check_connectivity

head "6. End-to-end test"
send_test

head "Done"
say "  Re-run with --check at any time to see the current state."
say "  Re-run with --remove to undo."
say ""
