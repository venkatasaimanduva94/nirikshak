#!/bin/bash
# move-to-nas.sh - keep all logs on the NAS only (part of Nirikshak)
#
#   1. checks NFS access to the NAS share (NAS_HOST / NAS_NFS_SHARE in nirikshak.conf)
#   2. moves Graylog's search index (/srv/opensearch) onto the NAS over NFS
#   3. adds this server's own logs to the NAS archive (ARCHIVE_DIR/<hostname>)
#   4. moves Zeek's finished daily logs onto the NAS every day (ARCHIVE_DIR/zeek), if Zeek is installed
#
# Every step asks before changing anything and is skipped if already done,
# so it is safe to run again. Nothing is deleted: the old local OpenSearch
# volume is left unmounted for rollback, /etc/fstab is backed up.
#
#   sudo ./move-to-nas.sh
#   NFS_VERS=3 sudo -E ./move-to-nas.sh     # force NFS v3 if v4 ownership fails
set -euo pipefail

# site settings (KEY=VALUE); the environment wins
SITE_CONF="${NIRIKSHAK_CONF:-/etc/nirikshak/nirikshak.conf}"
if [[ -r $SITE_CONF ]]; then
    while IFS="=" read -r k v; do
        [[ $k =~ ^[A-Z_][A-Z0-9_]*$ ]] || continue
        v="${v%\"}"; v="${v#\"}"
        [[ -n ${!k:-} ]] || export "$k=$v"
    done < <(grep -E '^[A-Z_][A-Z0-9_]*=' "$SITE_CONF")
fi
NAS="${NAS:-${NAS_HOST:-}}"
SHARE_NAME="${SHARE_NAME:-${NAS_NFS_SHARE:-}}"
[[ -n $NAS && -n $SHARE_NAME ]] || { echo "set NAS_HOST and NAS_NFS_SHARE in $SITE_CONF"; exit 1; }
ME="${SERVER_IP:-$(hostname -I | awk '{print $1}')}"
HOST="$(hostname -s)"
OS_SUB="graylog-opensearch"
OS_PATH=/srv/opensearch
ARCHIVE="${ARCHIVE_DIR:-/mnt/syslogs}"
BASE_OPTS="rw,hard,proto=tcp,timeo=600,retrans=2,noatime"

say()  { printf '\n== %s ==\n' "$*"; }
ok()   { printf '  OK   %s\n' "$*"; }
info() { printf '  ..   %s\n' "$*"; }
die()  { printf '  FAIL %s\n' "$*" >&2; exit 1; }
ask()  { local a; read -r -p "  $* [y/N] " a; [[ $a == [yY]* ]]; }
on_nas() { findmnt -n -o SOURCE "$1" 2>/dev/null | grep -q "^$NAS:"; }

[[ $EUID -eq 0 ]] || die "run as root: sudo ./move-to-nas.sh"

# ------------------------------------------------------------------ 1. NFS
say "1. NFS access to $NAS"
command -v mount.nfs >/dev/null || { info "installing nfs-common"; apt-get install -y -q nfs-common >/dev/null; }
EXPORT=$(showmount -e "$NAS" 2>/dev/null | awk -v s="$SHARE_NAME" 'NR>1 && $1 ~ ("/" s "$") {print $1; exit}')
[[ -n $EXPORT ]] || die "the NAS does not export '$SHARE_NAME' over NFS. On the QNAP: enable NFS, then
       shared folder $SHARE_NAME > NFS host access: allow $ME, read/write, no squash, sync"
ok "export $NAS:$EXPORT"

VERS=""
TMP=$(mktemp -d)
for v in ${NFS_VERS:-4.1 4.0 3}; do
    if mount -t nfs -o "vers=$v,$BASE_OPTS" "$NAS:$EXPORT" "$TMP" 2>/dev/null; then VERS=$v; break; fi
done
[[ -n $VERS ]] || { rmdir "$TMP"; die "could not mount $NAS:$EXPORT over NFS"; }
ok "mounts with NFS v$VERS"

# OpenSearch files must keep their owner: root must not be squashed and
# numeric ids must come through unchanged.
mkdir -p "$TMP/$OS_SUB"
PROBE="$TMP/$OS_SUB/.ownership-probe"
touch "$PROBE"
if ! chown 1:1 "$PROBE" 2>/dev/null || [[ $(stat -c %u "$PROBE") != 1 ]]; then
    rm -f "$PROBE"; umount "$TMP"; rmdir "$TMP"
    die "the NAS changes file owners (root squash or NFSv4 id mapping).
       QNAP: set Squash to 'no squash' for $ME - or run again with NFS_VERS=3"
fi
rm -f "$PROBE"
umount "$TMP"; rmdir "$TMP"
ok "file ownership is kept"
OPTS="vers=$VERS,$BASE_OPTS"
SRC="$NAS:$EXPORT/$OS_SUB"

# --------------------------------------------------- 2. Graylog search index
say "2. Graylog search index ($OS_PATH) -> $SRC"
if on_nas "$OS_PATH"; then
    ok "already on the NAS"
elif ask "Copy the Graylog index to the NAS and switch to it?"; then
    NEW=/mnt/os-new
    mkdir -p "$NEW"
    mountpoint -q "$NEW" || mount -t nfs -o "$OPTS" "$SRC" "$NEW"
    used=$(du -sb "$OS_PATH" | cut -f1)
    free=$(df -B1 --output=avail "$NEW" | tail -1)
    (( free > used * 2 )) || die "not enough free space on the share for $(numfmt --to=iec "$used")"
    info "copying $(numfmt --to=iec "$used") while Graylog keeps running - this takes a while"
    # exit 24 = "some files vanished": normal while OpenSearch is live (it merges
    # segments as we copy). The final copy below runs with the data node stopped.
    rsync -aHAX --info=progress2 "$OS_PATH/" "$NEW/" || [[ $? -eq 24 ]] || die "copy failed"
    ask "First copy done. Stop graylog-datanode for the final catch-up (minutes; incoming logs are buffered)?" \
        || { umount "$NEW"; die "stopped here - nothing switched; run again when ready"; }
    systemctl stop graylog-datanode
    rsync -aHAX --delete "$OS_PATH/" "$NEW/"
    a=$(find "$OS_PATH" -type f | wc -l); b=$(find "$NEW" -type f | wc -l)
    if [[ $a != "$b" ]]; then
        umount "$NEW"; systemctl start graylog-datanode
        die "file counts differ (local $a, NAS $b) - still running on the local disk"
    fi
    ok "copied $a files"
    umount "$NEW"; rmdir "$NEW" 2>/dev/null || true

    OLD_DEV=$(findmnt -n -o SOURCE "$OS_PATH")
    cp /etc/fstab "/etc/fstab.before-nas-$(date +%Y%m%d-%H%M)"
    umount "$OS_PATH"
    sed -i -E "s|^([^#].*[[:space:]]${OS_PATH}[[:space:]].*)$|# before NAS move: \1|" /etc/fstab
    echo "$SRC  $OS_PATH  nfs  $OPTS,_netdev  0 0" >> /etc/fstab
    mkdir -p /etc/systemd/system/graylog-datanode.service.d
    printf '[Unit]\nRequiresMountsFor=%s\n' "$OS_PATH" > /etc/systemd/system/graylog-datanode.service.d/nas.conf
    systemctl daemon-reload
    mount "$OS_PATH"
    on_nas "$OS_PATH" || die "$OS_PATH did not mount from the NAS - restore /etc/fstab from /etc/fstab.before-nas-*"
    systemctl start graylog-datanode
    ok "Graylog index now on $SRC"
    info "old local volume $OLD_DEV is unmounted and untouched - remove it once all is well"
else
    info "skipped"
fi

# ------------------------------------------------- 3. this server's own logs
say "3. this server's own logs -> $ARCHIVE/$HOST"
CONF=/etc/rsyslog.d/40-local-to-nas.conf
if [[ -f $CONF ]]; then
    ok "already set up ($CONF)"
elif ! mountpoint -q "$ARCHIVE"; then
    info "skipped - $ARCHIVE is not mounted"
elif ask "Also archive this server's own logs (auth, kernel, services) on the NAS?"; then
    cat > "$CONF" <<RSYSLOG_EOF
# move-to-nas.sh: this server's own messages also go to the NAS archive.
# Remote hosts use their own ruleset (30-remote-ruleset.conf); this only
# sees local inputs.
template(name="nirikshakLocalNas" type="string" string="$ARCHIVE/$HOST/%\$YEAR%-%\$MONTH%-%\$DAY%.log")
if \$inputname == "imuxsock" or \$inputname == "imklog" or \$inputname == "imjournal" then {
    action(type="omfile" dynaFile="nirikshakLocalNas" template="RSYSLOG_FileFormat" createDirs="on")
}
RSYSLOG_EOF
    if rsyslogd -N1 >/dev/null 2>&1; then
        systemctl restart rsyslog
        logger -t move-to-nas "local logs now archived on the NAS"
        sleep 2
        ok "written to $ARCHIVE/$HOST/$(date +%F).log"
    else
        rm -f "$CONF"; die "rsyslog rejected the rule - removed it, rsyslog unchanged"
    fi
else
    info "skipped"
fi

# --------------------------------------------------------- 4. Zeek archive
# Zeek's LogDir cannot live on the CIFS share: zeekctl keeps a "current"
# symlink there and CIFS refuses symlinks. LogDir stays local; a daily job
# moves each finished day's folder to the NAS and frees the local copy.
say "4. Zeek log archive -> $ARCHIVE/zeek"
ZCFG=/opt/zeek/etc/zeekctl.cfg
ZCTL=/opt/zeek/bin/zeekctl
ZMOVE=/etc/cron.daily/zeek-to-nas
if [[ ! -f $ZCFG ]]; then
    info "skipped - Zeek not found at /opt/zeek"
else
    cur=$(awk -F= '/^[[:space:]]*LogDir[[:space:]]*=/{gsub(/[[:space:]]/,"",$2); print $2}' "$ZCFG")
    if [[ $cur == "$ARCHIVE/zeek" ]]; then
        # an earlier version of this script pointed LogDir at the NAS - undo it
        info "LogDir points at the NAS (zeekctl cannot work there) - setting it back to /opt/zeek/logs"
        sed -i -E "s|^[[:space:]]*LogDir[[:space:]]*=.*|LogDir = /opt/zeek/logs|" "$ZCFG"
        mkdir -p /opt/zeek/logs
        "$ZCTL" deploy >/dev/null && ok "Zeek redeployed with LogDir /opt/zeek/logs"
        cur=/opt/zeek/logs
    fi
    LOGDIR=${cur:-/opt/zeek/logs}
    if [[ -x $ZMOVE ]]; then
        ok "daily move to the NAS already set up ($ZMOVE)"
    elif ask "Move Zeek's finished daily log folders from $LOGDIR to the NAS every day?"; then
        cat > "$ZMOVE" <<ZEOF
#!/bin/sh
# move-to-nas.sh: move Zeek's finished daily archives ($LOGDIR/YYYY-MM-DD) to the NAS
SRC="$LOGDIR"; DST="$ARCHIVE/zeek"
mountpoint -q "$ARCHIVE" || exit 0
mkdir -p "\$DST"
find "\$SRC" -mindepth 1 -maxdepth 1 -type d -name '20??-??-??' ! -name "\$(date +%F)" |
while read -r d; do
    rsync -a --remove-source-files "\$d" "\$DST/" && find "\$d" -depth -type d -empty -delete
done
ZEOF
        chmod 755 "$ZMOVE"
        "$ZMOVE"
        ok "finished days moved to $ARCHIVE/zeek; today's logs stay local until tomorrow"
    else
        info "skipped"
    fi
fi

# ----------------------------------------------------------------- summary
say "done"
df -h "$OS_PATH" "$ARCHIVE" | sed 's/^/  /'
cat <<'EOF'

  On the NAS now: raw syslog archive, Graylog search index, this server's own logs, Zeek archive.
  Stays on this server on purpose (small, needed when the NAS is unreachable):
    /var/lib/graylog-server/journal   buffer for incoming logs while OpenSearch or the NAS is down
    /var/lib/mongodb                  Graylog settings (users, alerts, dashboards) - under 1 GB
    /var/lib/prometheus               Grafana metrics, not logs - 30 days, about 2 GB
    /var/log, journald                the server's own boot and system logs (rotated)

  Next: sudo -E ./graylog1.py --only opensearch,retention,check
EOF
