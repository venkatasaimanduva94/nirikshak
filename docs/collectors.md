# Collectors

All collectors write to the archive (`ARCHIVE_DIR`) first and only then to
Graylog, so the files are the complete record. Each one stays off until its
settings file exists in `/etc/nirikshak/`.

## TrueNAS SCALE file audit

Records who **read, wrote, deleted, renamed or changed permissions** on files
on TrueNAS SMB shares.

**Why not syslog:** with SMB auditing sent to a remote syslog server, a busy
studio produced hundreds of events per second and flooded the network. Here,
TrueNAS keeps its own audit database, and the log server pulls only new
records every 15 minutes over the API (`audit.query`, WebSocket JSON-RPC with
a REST fallback).

### What a line looks like

```
2026-01-31 10:04:41  RENAME  user=pipeline  ip=10.0.20.48  share=projects  path=show/publish/tmp_d28  to=show/publish/asset_v002.usda  ok
2026-01-31 10:04:41  DELETE  user=jdoe      ip=10.0.20.11  share=projects  path=show/old/plate.0001.exr  ok
2026-01-31 10:18:17  READ    user=jdoe      ip=10.0.20.11  share=projects  path=show/comp/v012.nk  read=2.0KB  ok
```

| Action | From | Shows |
|---|---|---|
| READ / WRITE | CLOSE (counters for the time the file was open) | bytes read / written |
| DELETE | UNLINK | `.recycle/...` = emptied from the recycle bin |
| RENAME | RENAME | old → new; a move to `.recycle` = deleted to the recycle bin |
| PERMISSIONS | SET_ACL | success or FAILED |

Files that were only opened, with nothing read or written (browsing), are
skipped. So are Mac and Windows housekeeping files (`.DS_Store`, `._*`,
`Thumbs.db`, `desktop.ini` …).

**Output**
- `ARCHIVE_DIR/truenas-audit/YYYY-MM-DD.log` (readable) and `.ndjson` (full record)
- Graylog via GELF on 12201: search `log_type:nas_audit`. Fields: `nas_action`,
  `nas_user`, `nas_ip`, `nas_share`, `nas_path`, `nas_to`, and `nas_time` (when
  it happened). Which actions go to Graylog is set by `gelf_actions`.

**Safety:** the script refuses to write if `ARCHIVE_DIR` is not mounted. It
only moves its cursor after the lines are written, so an outage loses
nothing; TrueNAS keeps at least 7 days.

### Setup

On TrueNAS:
1. Create a user with the **Read-only Administrator** role, and an **API key** for it.
2. **Shares → SMB → Edit → Audit Logging** on the shares you need, with a
   **Watch List** (people groups) and an **Ignore List** (render nodes,
   sync/backup accounts).
3. **System → Advanced → Syslog**: untick **Include Audit Logs**.

On the log server:

```bash
sudo nano /etc/nirikshak/truenas-audit.ini     # host and api_key
sudo nirikshak-truenas-audit --probe                 # login + last-hour counts
sudo nirikshak-truenas-audit --dry-run | head        # preview
sudo systemctl enable --now nirikshak-truenas-audit.timer
```

`--sample` prints one raw record of each event type. Use it if your TrueNAS
version names fields differently.

### Performance warning

Auditing costs the **TrueNAS** server, not this collector: every audited SMB
operation passes through the NAS's system logger. At several hundred events
per second, Samba can stall waiting for it, and users see multi-second
freezes. Audit only the shares that matter, and keep render, sync and backup
accounts on the Ignore List. Watch the record counts in
`journalctl -u nirikshak-truenas-audit`.

## FortiClient EMS Cloud

Endpoint events and an hourly inventory snapshot, pulled through the
FortiCloud API gateway every 5 minutes.

```bash
sudo cp /opt/nirikshak/collectors/ems-collector.ini.example /etc/nirikshak/ems-collector.ini
sudo chmod 600 /etc/nirikshak/ems-collector.ini && sudo nano /etc/nirikshak/ems-collector.ini
sudo python3 /opt/nirikshak/collectors/ems-collector.py --probe
sudo systemctl enable --now nirikshak-ems-collector.timer
```

Output: `ARCHIVE_DIR/ems-cloud/events-*.ndjson`, `endpoints-*.ndjson`, plus
Graylog (`ems_type:*`).

## ShotGrid / Flow Production Tracking

Production database changes (`EventLogEntry`), polled by event id so nothing
is missed or duplicated. High-volume view events are excluded at the API. An
optional email alert reports bulk deletions.

```bash
sudo pip3 install --break-system-packages shotgun_api3
sudo cp /opt/nirikshak/collectors/sg-collector.ini.example /etc/nirikshak/sg-collector.ini
sudo chmod 600 /etc/nirikshak/sg-collector.ini && sudo nano /etc/nirikshak/sg-collector.ini
sudo python3 /opt/nirikshak/collectors/sg-collector.py --probe
sudo systemctl enable --now nirikshak-sg-collector.timer
```

The first run only records the newest event id. Use `--backfill-from <id>` to
collect history on purpose.
