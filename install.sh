#!/usr/bin/env bash
# Nirikshak installer
#
# One script that sets up the whole stack on a single Ubuntu server:
#
#   base        rsyslog receiver (UDP/TCP 514) -> flat-file archive on a share,
#               compression (never deletes by default), mount and disk checks
#   graylog     MongoDB 8 + Graylog 7.1 (server + data node), then the preset:
#               parsing pipeline, 16-17 security alerts, dashboards, disk guard
#   grafana     Grafana + Prometheus + SNMP/Windows/FortiGate dashboards
#   collectors  TrueNAS SMB audit, FortiClient EMS Cloud, ShotGrid collectors
#   web         log viewer, TV wall dashboard, user activity search
#   tools       who-was-on, move-to-nas, Windows/Linux client scripts
#
# Usage
#   sudo ./install.sh                         # everything, asks for settings
#   sudo ./install.sh --components base,graylog
#   sudo ./install.sh --config my.conf --yes  # unattended, settings from a file
#   sudo ./install.sh --dry-run               # show what would happen
#   sudo ./install.sh --uninstall             # remove scripts and units (keeps all data)
#
# Safe to run again: every step checks what is already there. Secrets that
# already exist (Graylog password_secret, admin hash, API keys) are never
# replaced.
set -euo pipefail

VERSION="$(cat "$(dirname "$0")/VERSION" 2>/dev/null || echo dev)"
REPO="$(cd "$(dirname "$0")" && pwd)"
PREFIX=/opt/nirikshak
ETC=/etc/nirikshak
CONF="$ETC/nirikshak.conf"
ALL_COMPONENTS="base,graylog,grafana,collectors,web,tools"

COMPONENTS="$ALL_COMPONENTS"
DRY=0
YES=0
UNINSTALL=0
SRC_CONF=""

# ------------------------------------------------------------------ output
if [[ -t 1 ]]; then B=$'\e[1m'; G=$'\e[32m'; Y=$'\e[33m'; R=$'\e[31m'; N=$'\e[0m'; else B=''; G=''; Y=''; R=''; N=''; fi
say()  { printf '\n%s== %s ==%s\n' "$B" "$*" "$N"; }
ok()   { printf '  %sOK%s    %s\n' "$G" "$N" "$*"; }
info() { printf '  ..    %s\n' "$*"; }
warn() { printf '  %sWARN%s  %s\n' "$Y" "$N" "$*"; }
die()  { printf '  %sFAIL%s  %s\n' "$R" "$N" "$*" >&2; exit 1; }
run()  { if (( DRY )); then printf '  [dry-run] %s\n' "$*"; else "$@"; fi; }
has()  { [[ ",$COMPONENTS," == *",$1,"* ]]; }

usage() { sed -n '2,25p' "$0" | sed 's/^# \{0,1\}//'; exit 0; }

while (( $# )); do
    case "$1" in
        --components|-c) COMPONENTS="$2"; shift 2 ;;
        --config)        SRC_CONF="$2"; shift 2 ;;
        --yes|-y|--non-interactive) YES=1; shift ;;
        --dry-run|-n)    DRY=1; shift ;;
        --uninstall)     UNINSTALL=1; shift ;;
        --version)       echo "Nirikshak $VERSION"; exit 0 ;;
        -h|--help)       usage ;;
        *) die "unknown option: $1 (see --help)" ;;
    esac
done
for c in ${COMPONENTS//,/ }; do
    [[ ",$ALL_COMPONENTS," == *",$c,"* ]] || die "unknown component '$c' (choose from $ALL_COMPONENTS)"
done

ask() {   # ask "question" default -> echoes answer
    local q="$1" d="${2:-}" a
    if (( YES )) || [[ ! -t 0 ]]; then echo "$d"; return; fi
    read -r -p "  $q [${d}]: " a </dev/tty
    echo "${a:-$d}"
}
confirm() {
    (( YES )) && return 0
    [[ -t 0 ]] || return 1
    local a; read -r -p "  $* [y/N] " a </dev/tty; [[ $a == [yY]* ]]
}

# install a file only when it changed; returns 0 if it was written
put() {   # put SRC DST MODE
    local src="$1" dst="$2" mode="${3:-644}"
    if [[ -f $dst ]] && cmp -s "$src" "$dst"; then return 1; fi
    run install -D -m "$mode" "$src" "$dst"
    ok "$dst"
    return 0
}
render() {   # render TEMPLATE DST  (replaces @KEY@ with values from the config)
    local tmp; tmp=$(mktemp)
    local text; text=$(cat "$1")
    local k
    for k in ARCHIVE_DIR SYSLOG_PORT GRAYLOG_SYSLOG_PORT; do
        text="${text//@$k@/${!k}}"
    done
    printf '%s\n' "$text" > "$tmp"
    put "$tmp" "$2" 644 && { rm -f "$tmp"; return 0; }
    rm -f "$tmp"; return 1
}

conf_get() { grep -E "^$1=" "$CONF" 2>/dev/null | tail -1 | cut -d= -f2- | sed -e 's/^"//' -e 's/"$//'; }
conf_set() {   # conf_set KEY VALUE (quotes values with spaces or special characters)
    local k="$1" v="$2" line
    if [[ $v =~ [[:space:]\|\(\)\;\&\<\>\$\`\'] ]]; then line="$k=\"${v//\"/}\""; else line="$k=$v"; fi
    if (( DRY )); then info "[dry-run] $k=$v"; return; fi
    if grep -qE "^$k=" "$CONF"; then
        local tmp; tmp=$(mktemp)
        awk -v k="$k" -v l="$line" 'BEGIN{FS="="} $1==k {print l; next} {print}' "$CONF" > "$tmp"
        cat "$tmp" > "$CONF"; rm -f "$tmp"
    else
        printf '%s\n' "$line" >> "$CONF"
    fi
}
load_conf() {
    set -a
    # shellcheck disable=SC1090
    . "$CONF"
    set +a
    SERVER_IP="${SERVER_IP:-$(hostname -I | awk '{print $1}')}"
    ARCHIVE_DIR="${ARCHIVE_DIR:-/mnt/syslogs}"
    SYSLOG_PORT="${SYSLOG_PORT:-514}"
    GRAYLOG_SYSLOG_PORT="${GRAYLOG_SYSLOG_PORT:-5140}"
}

# ================================================================ uninstall
if (( UNINSTALL )); then
    [[ $EUID -eq 0 || $DRY -eq 1 ]] || die "run as root: sudo $0 --uninstall"
    say "uninstall nirikshak scripts and services"
    info "Graylog, Grafana, Prometheus, MongoDB, their data, $ETC and the log archive are NOT touched."
    confirm "Remove the nirikshak-* services, timers, cron jobs, rsyslog rules and $PREFIX?" || { info "nothing changed"; exit 0; }
    for u in nirikshak-logviewer nirikshak-tv-dashboard nirikshak-user-search nirikshak-ems-collector.timer nirikshak-sg-collector.timer nirikshak-truenas-audit.timer; do
        run systemctl disable --now "$u" 2>/dev/null || true
    done
    run rm -f /etc/systemd/system/nirikshak-*.service /etc/systemd/system/nirikshak-*.timer
    run rm -f /usr/local/sbin/nirikshak-* /etc/cron.daily/nirikshak-compress-archive /etc/cron.hourly/nirikshak-check-archive-mount /etc/cron.hourly/nirikshak-disk-check
    if [[ -f /etc/rsyslog.d/30-nirikshak-remote.conf ]] && confirm "Also stop receiving syslog (remove the rsyslog rules)?"; then
        run rm -f /etc/rsyslog.d/10-nirikshak-inputs.conf /etc/rsyslog.d/30-nirikshak-remote.conf
        run systemctl restart rsyslog
    fi
    run rm -rf "$PREFIX"
    run systemctl daemon-reload
    ok "removed. Your settings are still in $ETC; delete that folder by hand if you want them gone."
    exit 0
fi

# ================================================================ preflight
say "Nirikshak $VERSION"
info "components: $COMPONENTS"
(( DRY )) && info "dry run: nothing will be changed"
[[ $EUID -eq 0 || $DRY -eq 1 ]] || die "run as root: sudo $0"
# shellcheck disable=SC1091
. /etc/os-release 2>/dev/null || true
if [[ ${ID:-} != ubuntu ]]; then
    warn "tested on Ubuntu 22.04 / 24.04; this is ${PRETTY_NAME:-unknown}"
    confirm "Continue anyway?" || die "stopped"
fi
CODENAME="${UBUNTU_CODENAME:-${VERSION_CODENAME:-noble}}"
command -v python3 >/dev/null || die "python3 is required"
python3 -c 'import sys; sys.exit(sys.version_info < (3, 9))' || die "python3 3.9 or newer is required"

# ================================================================== config
say "settings ($CONF)"
run install -d -m 700 "$ETC"
if [[ -n $SRC_CONF ]]; then
    [[ -f $SRC_CONF ]] || die "config file not found: $SRC_CONF"
    if [[ -f $CONF ]] && ! cmp -s "$SRC_CONF" "$CONF"; then
        run cp -p "$CONF" "$CONF.bak.$(date +%Y%m%d%H%M%S)"
        info "previous settings backed up next to $CONF"
    fi
    run install -m 600 "$SRC_CONF" "$CONF"
    ok "settings taken from $SRC_CONF"
elif [[ ! -f $CONF ]]; then
    run install -m 600 "$REPO/config/nirikshak.conf.example" "$CONF"
    ok "created $CONF from the example"
else
    ok "using existing $CONF"
fi
run chmod 600 "$CONF"
CONF_PATH="$CONF"
# a dry run on a fresh server reads the example, since nothing was written
if (( DRY )) && [[ ! -f $CONF ]]; then CONF="$REPO/config/nirikshak.conf.example"; fi

# fill in the [ask] values on a first, interactive run
if (( ! YES )) && [[ -t 0 && $DRY -eq 0 ]]; then
    if [[ -z $(conf_get ALERT_TO) ]] || confirm "Review the main settings now?"; then
        info "Press Enter to keep the value in brackets. Everything else: edit $CONF later."
        conf_set ORG_NAME    "$(ask 'Organisation name (dashboard titles, email footer)' "$(conf_get ORG_NAME)")"
        ip_default="$(conf_get SERVER_IP)"; [[ -n $ip_default ]] || ip_default="$(hostname -I | awk '{print $1}')"
        conf_set SERVER_IP   "$(ask "This server's LAN IP" "$ip_default")"
        conf_set AD_DOMAIN   "$(ask 'Active Directory DNS domain' "$(conf_get AD_DOMAIN)")"
        conf_set DC_HOSTS    "$(ask 'Domain controller host names (comma-separated)' "$(conf_get DC_HOSTS)")"
        conf_set ARCHIVE_DIR "$(ask 'Log archive folder (a mounted share)' "$(conf_get ARCHIVE_DIR)")"
        conf_set SMTP_HOST   "$(ask 'Mail relay host' "$(conf_get SMTP_HOST)")"
        conf_set SMTP_FROM   "$(ask 'Alert sender address' "$(conf_get SMTP_FROM)")"
        conf_set ALERT_TO    "$(ask 'Alert recipients (comma-separated)' "$(conf_get ALERT_TO)")"
    fi
fi
load_conf
ok "server $SERVER_IP, archive $ARCHIVE_DIR, org ${ORG_NAME:-Nirikshak}"

# ============================================================ common files
say "files ($PREFIX)"
APT_UPDATED=0
apt_install() {
    local missing=() p
    for p in "$@"; do dpkg -s "$p" >/dev/null 2>&1 || missing+=("$p"); done
    (( ${#missing[@]} )) || return 0
    if (( ! APT_UPDATED )); then run apt-get update -q; APT_UPDATED=1; fi
    run env DEBIAN_FRONTEND=noninteractive apt-get install -y -q "${missing[@]}"
    ok "installed ${missing[*]}"
}
apt_install python3 curl gnupg rsync ca-certificates

for d in graylog grafana collectors tools clients/windows clients/linux docs config; do
    for f in "$REPO/$d"/*; do
        [[ -f $f ]] || continue
        mode=644; [[ $f == *.py || $f == *.sh ]] && mode=755
        put "$f" "$PREFIX/$d/$(basename "$f")" "$mode" || true
    done
done
put "$REPO/VERSION" "$PREFIX/VERSION" 644 || true
link() { [[ -L /usr/local/sbin/$1 && $(readlink "/usr/local/sbin/$1") == "$2" ]] || { run ln -sfn "$2" "/usr/local/sbin/$1"; ok "/usr/local/sbin/$1"; }; }
link nirikshak-graylog-preset   "$PREFIX/graylog/graylog-preset.py"
link nirikshak-graylog-diagnose "$PREFIX/graylog/graylog-diagnose.py"
link nirikshak-grafana-setup    "$PREFIX/grafana/grafana-setup.py"
link nirikshak-who-was-on       "$PREFIX/tools/who-was-on.py"
link nirikshak-move-to-nas      "$PREFIX/tools/move-to-nas.sh"

# ==================================================================== base
if has base; then
    say "base: syslog receiver and archive"
    apt_install rsyslog nfs-common cifs-utils

    if [[ -n ${ARCHIVE_NFS:-} ]] && ! grep -qE "[[:space:]]${ARCHIVE_DIR}[[:space:]]" /etc/fstab; then
        run cp -p /etc/fstab "/etc/fstab.bak.$(date +%Y%m%d%H%M%S)"
        line="$ARCHIVE_NFS $ARCHIVE_DIR nfs rw,hard,proto=tcp,timeo=600,retrans=2,noatime,_netdev 0 0"
        if (( DRY )); then info "[dry-run] fstab += $line"; else echo "$line" >> /etc/fstab; fi
        run mkdir -p "$ARCHIVE_DIR"
        run mount "$ARCHIVE_DIR" && ok "mounted $ARCHIVE_NFS on $ARCHIVE_DIR"
    fi
    if mountpoint -q "$ARCHIVE_DIR" 2>/dev/null; then
        ok "$ARCHIVE_DIR is mounted"
    else
        warn "$ARCHIVE_DIR is not a mount point - logs would fill the local disk."
        warn "Mount your NAS share there (or set ARCHIVE_NFS in $CONF_PATH) before sending logs."
        run mkdir -p "$ARCHIVE_DIR"
    fi

    # rsyslog must not already load the network inputs, or our inputs clash
    other=$(grep -lE '^[[:space:]]*(module\(load="im(udp|tcp)"|\$ModLoad[[:space:]]+im(udp|tcp))' /etc/rsyslog.conf /etc/rsyslog.d/*.conf 2>/dev/null \
            | grep -v '/10-nirikshak-inputs.conf$' || true)
    if [[ -n $other ]]; then
        warn "rsyslog already loads imudp/imtcp in: $other"
        warn "comment those lines out (and their input(...) lines), then run this again."
        warn "the network inputs were NOT changed."
    else
        changed=0
        render "$REPO/rsyslog/10-nirikshak-inputs.conf.in"  /etc/rsyslog.d/10-nirikshak-inputs.conf && changed=1
        render "$REPO/rsyslog/30-remote-ruleset.conf.in" /etc/rsyslog.d/30-nirikshak-remote.conf && changed=1
        # Ubuntu's AppArmor profile for rsyslogd only allows /var/log
        aa=/etc/apparmor.d/local/usr.sbin.rsyslogd
        if [[ -d /etc/apparmor.d/local ]] && ! grep -qF "$ARCHIVE_DIR/** rw," "$aa" 2>/dev/null; then
            if (( DRY )); then info "[dry-run] allow rsyslog to write $ARCHIVE_DIR (AppArmor)"
            else printf '%s/ rw,\n%s/** rw,\n' "$ARCHIVE_DIR" "$ARCHIVE_DIR" >> "$aa"
                 apparmor_parser -r /etc/apparmor.d/usr.sbin.rsyslogd 2>/dev/null || true; fi
            ok "AppArmor: rsyslog may write $ARCHIVE_DIR"
        fi
        if (( changed && DRY )); then
            info "[dry-run] would check the rules with rsyslogd -N1 and restart rsyslog"
        elif (( changed )); then
            if rsyslogd -N1 >/dev/null 2>&1; then
                systemctl restart rsyslog && ok "rsyslog restarted - listening on UDP/TCP $SYSLOG_PORT"
            else
                rm -f /etc/rsyslog.d/10-nirikshak-inputs.conf /etc/rsyslog.d/30-nirikshak-remote.conf
                die "rsyslog rejected the new rules (rsyslogd -N1) - removed them, rsyslog unchanged"
            fi
        else
            ok "rsyslog rules up to date"
        fi
    fi
    put "$REPO/cron/nirikshak-compress-archive"     /etc/cron.daily/nirikshak-compress-archive 755 || true
    put "$REPO/cron/nirikshak-check-archive-mount"  /etc/cron.hourly/nirikshak-check-archive-mount 755 || true
    put "$REPO/cron/nirikshak-disk-check"           /etc/cron.hourly/nirikshak-disk-check 755 || true
    if [[ ${ARCHIVE_RETAIN_DAYS:-0} == 0 ]]; then
        info "archive files are compressed daily and never deleted (ARCHIVE_RETAIN_DAYS=0)"
    else
        info "archive files older than $ARCHIVE_RETAIN_DAYS days are deleted daily"
    fi
fi

# ================================================================= graylog
if has graylog; then
    say "graylog: MongoDB 8 + Graylog 7.1"
    if ! dpkg -s graylog-server >/dev/null 2>&1; then
        # MongoDB 8.0
        if [[ ! -f /etc/apt/sources.list.d/mongodb-org-8.0.list ]]; then
            run bash -c "curl -fsSL https://www.mongodb.org/static/pgp/server-8.0.asc | gpg --dearmor --yes -o /usr/share/keyrings/mongodb-server-8.0.gpg"
            mongo_codename="$CODENAME"; [[ $mongo_codename =~ ^(jammy|noble)$ ]] || mongo_codename=noble
            run bash -c "echo 'deb [ arch=amd64,arm64 signed-by=/usr/share/keyrings/mongodb-server-8.0.gpg ] https://repo.mongodb.org/apt/ubuntu $mongo_codename/mongodb-org/8.0 multiverse' > /etc/apt/sources.list.d/mongodb-org-8.0.list"
            APT_UPDATED=0
        fi
        # Graylog 7.1
        if ! dpkg -s graylog-7.1-repository >/dev/null 2>&1; then
            run curl -fsSL -o /tmp/graylog-repo.deb https://packages.graylog2.org/repo/packages/graylog-7.1-repository_latest.deb
            run dpkg -i /tmp/graylog-repo.deb
            APT_UPDATED=0
        fi
        apt_install mongodb-org graylog-datanode graylog-server
        run apt-mark hold mongodb-org >/dev/null
    else
        ok "Graylog already installed ($(dpkg-query -W -f='${Version}' graylog-server))"
    fi

    # kernel setting the data node needs
    if [[ $(sysctl -n vm.max_map_count 2>/dev/null || echo 0) -lt 262144 ]]; then
        run bash -c "echo 'vm.max_map_count=262144' > /etc/sysctl.d/99-graylog-datanode.conf && sysctl -q --system"
        ok "vm.max_map_count=262144"
    fi

    # shared secret + admin password: created once, never replaced
    sconf=/etc/graylog/server/server.conf
    dconf=/etc/graylog/datanode/datanode.conf
    getv() { grep -E "^[[:space:]]*$1[[:space:]]*=" "$2" 2>/dev/null | tail -1 | cut -d= -f2- | tr -d '[:space:]'; }
    setv() {   # setv KEY VALUE FILE
        if grep -qE "^[[:space:]]*#?[[:space:]]*$1[[:space:]]*=" "$3"; then
            sed -i -E "s|^[[:space:]]*#?[[:space:]]*$1[[:space:]]*=.*|$1 = $2|" "$3"
        else echo "$1 = $2" >> "$3"; fi
    }
    if (( ! DRY )) && [[ -f $sconf && -f $dconf ]]; then
        secret=$(getv password_secret "$sconf"); [[ -n $secret ]] || secret=$(getv password_secret "$dconf")
        if [[ -z $secret ]]; then
            secret=$(head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 64)
            ok "generated password_secret"
        fi
        [[ $(getv password_secret "$sconf") == "$secret" ]] || setv password_secret "$secret" "$sconf"
        [[ $(getv password_secret "$dconf") == "$secret" ]] || setv password_secret "$secret" "$dconf"
        if [[ -z $(getv root_password_sha2 "$sconf") ]]; then
            pw="${GL_PASS:-}"
            if [[ -z $pw ]]; then
                (( YES )) && die "set GL_PASS (the Graylog admin password) for an unattended install"
                read -r -s -p "  Choose the Graylog admin password: " pw </dev/tty; echo
                read -r -s -p "  Again: " pw2 </dev/tty; echo
                [[ $pw == "$pw2" && ${#pw} -ge 8 ]] || die "passwords differ or are shorter than 8 characters"
            fi
            setv root_password_sha2 "$(printf '%s' "$pw" | sha256sum | cut -d' ' -f1)" "$sconf"
            export GL_PASS="$pw"
            ok "admin password set (user: admin)"
        fi
        ok "password_secret identical in server.conf and datanode.conf"
    fi

    for s in mongod graylog-datanode graylog-server; do
        if ! systemctl is-active -q "$s" 2>/dev/null; then
            run systemctl enable --now "$s"; ok "started $s"
            [[ $s == graylog-datanode ]] && run sleep 20
        fi
    done

    # first start: Graylog needs its one-page preflight (certificate authority for the data node)
    if (( ! DRY )); then
        info "waiting for the Graylog API..."
        for _ in $(seq 1 60); do
            code=$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:9000/api/system/lbstatus || true)
            [[ $code == 200 ]] && break
            if grep -q "Initial configuration is accessible" /var/log/graylog-server/server.log 2>/dev/null; then break; fi
            sleep 5
        done
        if [[ $code != 200 ]] && grep -q "Initial configuration is accessible" /var/log/graylog-server/server.log 2>/dev/null; then
            warn "Graylog is waiting for its first-start setup (preflight)."
            grep "Initial configuration is accessible" /var/log/graylog-server/server.log | tail -1 | sed 's/^/        /'
            info "Open http://$SERVER_IP:9000 with the user/password above, create the certificate"
            info "authority, provision the data node, then click Resume startup."
            if (( YES )); then
                info "Unattended mode: when it is done, run:  sudo -E nirikshak-graylog-preset"
            else
                read -r -p "  Press Enter when the preflight is finished... " _ </dev/tty
            fi
        fi
    fi

    code=$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:9000/api/system/lbstatus 2>/dev/null || true)
    if (( DRY )); then
        run "$PREFIX/graylog/graylog-preset.py"
    elif [[ $code == 200 ]]; then
        info "applying the preset (inputs, pipeline, alerts, dashboards, retention, disk guard)"
        "$PREFIX/graylog/graylog-preset.py" || warn "the preset reported a problem - fix it and run: sudo -E nirikshak-graylog-preset"
    else
        warn "Graylog API not ready yet - when it is, run: sudo -E nirikshak-graylog-preset"
    fi
fi

# ================================================================= grafana
if has grafana; then
    say "grafana: Grafana + Prometheus + dashboards"
    if (( DRY )); then
        run "$PREFIX/grafana/grafana-setup.py"
    else
        "$PREFIX/grafana/grafana-setup.py" || warn "grafana-setup reported a problem - fix it and run: sudo -E nirikshak-grafana-setup"
    fi
fi

# ============================================================== collectors
if has collectors; then
    say "collectors: TrueNAS audit, EMS Cloud, ShotGrid"
    apt_install python3-requests python3-websocket
    for n in ems sg; do
        put "$REPO/systemd/nirikshak-$n-collector.service" "/etc/systemd/system/nirikshak-$n-collector.service" 644 || true
        put "$REPO/systemd/nirikshak-$n-collector.timer"   "/etc/systemd/system/nirikshak-$n-collector.timer" 644 || true
        if [[ -f $ETC/$n-collector.ini ]]; then
            run systemctl daemon-reload
            run systemctl enable --now "nirikshak-$n-collector.timer"; ok "nirikshak-$n-collector.timer enabled"
        else
            info "$n collector off until $ETC/$n-collector.ini exists (example: $PREFIX/collectors/$n-collector.ini.example)"
        fi
    done
    if [[ -f $ETC/sg-collector.ini ]] && ! python3 -c 'import shotgun_api3' 2>/dev/null; then
        info "ShotGrid needs its Python API:  sudo pip3 install --break-system-packages shotgun_api3"
    fi
    run python3 "$PREFIX/collectors/truenas-audit.py" --install
fi

# ===================================================================== web
if has web; then
    say "web: log viewer (8080), TV dashboard (8081), user search (8082)"
    apt_install python3-flask gunicorn
    if ! id nirikshak >/dev/null 2>&1; then
        run useradd --system --no-create-home --shell /usr/sbin/nologin nirikshak; ok "system user 'nirikshak'"
    fi
    # gunicorn imports modules, which cannot contain "-"
    for f in logviewer tv-dashboard user-search; do
        put "$REPO/web/$f.py" "$PREFIX/web/${f//-/_}.py" 644 || true
    done
    run systemctl daemon-reload
    for u in nirikshak-logviewer nirikshak-tv-dashboard nirikshak-user-search; do
        put "$REPO/systemd/$u.service" "/etc/systemd/system/$u.service" 644 && run systemctl daemon-reload || true
        run systemctl enable "$u" >/dev/null 2>&1 || true
        run systemctl restart "$u"; ok "$u running"
    done
    warn "the web tools have no login - allow ports 8080-8082 from your IT network only"
fi

# =================================================================== tools
if has tools; then
    say "tools"
    ok "nirikshak-who-was-on    who logged on to a server around a given time (reads the archive)"
    ok "nirikshak-move-to-nas   move the Graylog index to NFS (set NAS_HOST / NAS_NFS_SHARE first)"
    ok "Windows: $PREFIX/clients/windows/Install-WindowsExporter.ps1 (GPO startup script)"
    ok "Linux:   $PREFIX/clients/linux/setup-linux-client.sh --server $SERVER_IP"
fi

(( DRY )) || systemctl daemon-reload 2>/dev/null || true

# ================================================================= summary
say "done"
has graylog && echo "  Graylog   http://$SERVER_IP:9000   (user admin)"
has grafana && echo "  Grafana   http://$SERVER_IP:3000   (user admin, folder ${ORG_NAME:-Nirikshak})"
has web     && echo "  Web tools http://$SERVER_IP:8080  :8081  :8082"
has base    && echo "  Syslog    send to $SERVER_IP UDP/TCP $SYSLOG_PORT  ->  $ARCHIVE_DIR/<host>/<date>.log"
cat <<EOF

  Settings: $CONF_PATH   (re-run this installer after changing them)
  Health:   sudo nirikshak-graylog-diagnose      sudo -E nirikshak-graylog-preset --only check
  Docs:     $PREFIX/docs/
EOF
