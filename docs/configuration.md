# Configuration

All settings live in `/etc/nirikshak/nirikshak.conf` (mode 600, root only).
Every script reads it. A variable set in the environment overrides it for one
run:

```bash
ALERT_TO=me@example.com sudo -E nirikshak-graylog-preset --only alert --test-email
```

Bash and systemd read the file too, so:
- write `KEY=value` with no spaces around `=`
- quote values that contain spaces
- put comments on their own line, never after a value

After a change, run `sudo ./install.sh` again. To change only one part, run
the matching preset stage, for example
`sudo -E nirikshak-graylog-preset --only alert`.

## General

| Key | Default | Meaning |
|---|---|---|
| `ORG_NAME` | `Nirikshak` | Shown in dashboard titles, the Grafana folder and email footers |
| `SERVER_IP` | auto | This server's LAN IP. Used in links and the Windows firewall rule. |
| `TIMEZONE` | server's | Graylog display time, out-of-hours alert, audit file names |
| `AD_DOMAIN` | `example.local` | DNS suffix added to short host names for monitoring |

## Archive

| Key | Default | Meaning |
|---|---|---|
| `ARCHIVE_DIR` | `/mnt/syslogs` | Where daily log files are written. Must be a mount. |
| `ARCHIVE_RETAIN_DAYS` | `0` | `0` = never delete. Above 0, compressed files older than this are deleted daily. |
| `ARCHIVE_NFS` | | `host:/export`. If set, the installer adds the fstab line. |
| `SYSLOG_PORT` | `514` | UDP and TCP port devices send to |
| `GRAYLOG_SYSLOG_PORT` | `5140` | Local port rsyslog forwards to Graylog on |

## Graylog

| Key | Default | Meaning |
|---|---|---|
| `RETENTION_DAYS` | `3650` | Index retention. 3650 means keep until deleted by hand. |
| `OS_MOUNT` | `/srv/opensearch` | Data node storage, watched by the disk guard |
| `GUARD_HIGH` / `GUARD_LOW` | `80` / `75` | The disk guard deletes the oldest index above HIGH % until below LOW %, always keeping 7 |
| `DISK_WARN_PERCENT` | `80` | Root disk warning email (hourly) |

## Email

| Key | Default | Meaning |
|---|---|---|
| `SMTP_HOST` / `SMTP_PORT` | `localhost` / `25` | Mail relay |
| `SMTP_FROM` | `graylog@localhost` | Sender address |
| `SMTP_USER` / `SMTP_PASSWORD` | | Leave empty for an internal relay without login |
| `SMTP_STARTTLS` / `SMTP_SSL` | `false` | For authenticated relays such as Microsoft 365 or Google |
| `ALERT_TO` | | **Required.** Comma-separated alert recipients. |
| `ALERT_FROM` | `SMTP_FROM` | Sender for alert emails |

## Windows / AD alerts

Use host names exactly as they appear in Graylog's `source` field, without the domain.

| Key | Default | Meaning |
|---|---|---|
| `DC_HOSTS` | `dc01,dc02` | Domain controllers |
| `LOGON_SERVERS` | `DC_HOSTS` | Servers where every interactive logon (success or failure) is emailed |
| `ADMIN_SOURCES` | | Subnets (`10.0.60.0/24`), IPs or PC names allowed to RDP to a DC. If empty, the "RDP to DC from Unknown Machine" alert is not created. Subnets must be /8, /16 or /24. |
| `ADMIN_ACCOUNTS` | `Administrator` | Accounts whose password reset by someone else is emailed |
| `SERVICE_ACCOUNTS` | | Exact service account names. If empty, names starting `srv`, `svc`, `service` or `backup` count as service accounts. |
| `OFF_HOURS` | `22-7` | Hours (local time) when interactive server logons are emailed |
| `WATCH_GROUPS` | | Your own admin groups, added to the 15 built-in ones |

## FortiGate

| Key | Default | Meaning |
|---|---|---|
| `WAN_LINKS` | `wan1=WAN1,wan2=WAN2` | `interface=label` for each internet link, e.g. `port16=ISP-A,port15=ISP-B` |
| `FORTIGATE_URL` | `https://firewall.AD_DOMAIN` | Admin URL for the live API panels. The API token is asked for once and stored root-only. |

## Grafana / Prometheus

| Key | Default | Meaning |
|---|---|---|
| `WINDOWS_SERVERS` | `DC_HOSTS` | Servers with windows_exporter. Workstations are found automatically. |
| `SNMP_SWITCHES`, `SNMP_CORE`, `SNMP_FIREWALL`, `SNMP_NAS` | | SNMP devices, comma-separated. If all are empty, the SNMP exporter is skipped. |
| `SWITCH_UPLINKS_REGEX` | `Ethernet1/(49\|50)\|Ethernet4/1` | Interface names shown as uplinks |
| `PROM_RETENTION` | `30d` | Prometheus metric history |
| `GRAFANA_ADMIN_EMAIL` | `admin@localhost` | Grafana admin profile email |

Hosts are written to `/etc/prometheus/targets/*.json` on the first run only.
Edit those files afterwards; Prometheus picks up changes within a minute.

## NAS (optional)

| Key | Meaning |
|---|---|
| `NAS_HOST`, `NAS_NFS_SHARE` | NFS server and share name for `nirikshak-move-to-nas` |

## Secrets

These secrets never go in `nirikshak.conf`. Each is stored once, root-only:

| Secret | Where |
|---|---|
| Graylog admin password | Only its SHA-256 hash, in `server.conf`. Give it with `GL_PASS` or at the prompt. |
| Graylog `password_secret` | Generated once and written to both `server.conf` and `datanode.conf` |
| Grafana admin password | Set once in Grafana from `GRAFANA_PASS` or the prompt. Not stored. |
| Graylog read-only token for Grafana, FortiGate API token | `/etc/nirikshak/grafana/` |
| SNMP communities | `/etc/snmp_exporter/nirikshak.yml` (root + prometheus only) |
| TrueNAS API key | `/etc/nirikshak/truenas-audit.ini` |
| EMS / ShotGrid keys | `/etc/nirikshak/ems-collector.ini`, `/etc/nirikshak/sg-collector.ini` |
