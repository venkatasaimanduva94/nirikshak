# Nirikshak

*Nirikshak (निरीक्षक): "inspector, observer" in Hindi and Sanskrit.*

**A complete, self-hosted log collection, security alerting and monitoring
stack for small and mid-sized Windows + FortiGate networks, installed with one
script.**

It combines Graylog, Grafana and Prometheus with a ready-made preset of
parsing rules, security alerts and dashboards. It keeps every log in a
plain-file archive on your NAS until you delete it.

It was built and run in production at a ~100-seat creative studio: Active
Directory, FortiGate, Cisco/Arista switches, QNAP and TrueNAS storage. The
alerts and dashboards come from real incidents, not a vendor checklist.

```bash
git clone https://github.com/venkatasaimanduva94/nirikshak.git
cd nirikshak
sudo ./install.sh
```

---

## What you get

| Area | What it does |
|---|---|
| **Collection** | rsyslog receives syslog on UDP/TCP 514 from every device. It writes one file per device per day to your NAS (`ARCHIVE_DIR/<host>/<date>.log`) and forwards a copy to Graylog. The files are compressed daily and **never deleted automatically**. |
| **Parsing** | Graylog pipeline rules for Windows events (NXLog JSON), FortiGate key=value logs and Cisco/Arista switch messages. They also fix the FortiGate `level` field clash that otherwise silently stops indexing. |
| **Security alerts** | 16–17 email alerts. See the [alert list](#security-alerts). |
| **Dashboards** | 10 Graylog dashboards and 7 Grafana dashboards: overview, security, firewall/WAN/SD-WAN/VPN, switches, Windows servers, asset inventory, and per-machine Windows health. |
| **Monitoring** | Prometheus with SNMP (switches, FortiGate, NAS), windows_exporter (rolled out by GPO, machines found automatically) and the FortiGate REST API (WAN links, VPN, licences). |
| **File audit** | Pulls TrueNAS SMB audit records over the API every 15 minutes: who read, wrote, deleted, renamed or changed permissions on which file. Nothing is sent over syslog, so the network is never flooded. |
| **Cloud collectors** | FortiClient EMS Cloud (endpoint events and inventory) and ShotGrid / Flow Production Tracking (production database changes). |
| **Web tools** | Event log viewer, a TV wall status page, and a "what did this user do" search across all archives. |
| **Safety nets** | A disk guard so OpenSearch never goes read-only, an archive mount check, a root disk warning email, and a health check that tests every alert query. |

## Architecture

```mermaid
flowchart LR
    subgraph Sources
        FG[FortiGate]
        SW[Switches]
        WIN[Windows DCs / servers / PCs<br/>NXLog]
        LNX[Linux hosts]
        NAS[NAS appliances]
    end
    subgraph LS[Log server - Ubuntu]
        RS[rsyslog :514]
        GL[Graylog 7.1<br/>pipeline + alerts]
        DN[(Data Node<br/>OpenSearch)]
        PR[Prometheus]
        GF[Grafana :3000]
        COL[Collectors<br/>TrueNAS / EMS / ShotGrid]
        WEB[Web tools :8080-8082]
    end
    ARC[(NAS archive<br/>ARCHIVE_DIR)]
    MAIL[Mail relay]

    FG & SW & WIN & LNX & NAS -->|syslog| RS
    RS -->|daily files| ARC
    RS -->|UDP 5140| GL
    GL --> DN
    GL -->|alerts| MAIL
    COL -->|NDJSON / daily logs| ARC
    COL -->|GELF 12201| GL
    PR -->|SNMP / windows_exporter / FortiGate API| Sources
    GF --> PR
    GF -->|search API| GL
    WEB --> ARC
```

More detail: [docs/architecture.md](docs/architecture.md)

## Requirements

- **Ubuntu Server 22.04 or 24.04.** A VM is fine.
- **Hardware:** start with 4 vCPU and 16 GB RAM (the data node's OpenSearch heap needs the memory). Add more as your log volume grows.
- **A share for the archive** (NFS or CIFS) mounted at `ARCHIVE_DIR`, by default `/mnt/syslogs`. The installer can add an NFS mount for you.
- **Network:**
  - Outbound internet for the package repositories (MongoDB, Graylog, Grafana, GitHub releases for the exporters).
  - A mail relay for alerts.
- **Windows:** [NXLog CE](https://nxlog.co/products/nxlog-community-edition) on the machines whose events you want. See [docs/clients.md](docs/clients.md).

## Quick start

1. **Mount your archive share.** For example, add an NFS line to `/etc/fstab` for `/mnt/syslogs`, or set `ARCHIVE_NFS=host:/export` in the config.
2. **Run the installer:**
   ```bash
   sudo ./install.sh
   ```
   It asks for:
   - your organisation name
   - the server IP
   - the AD domain and domain controllers
   - the archive folder
   - the mail relay, sender and alert recipients
   - a Graylog admin password

   Everything else has a sensible default in `/etc/nirikshak/nirikshak.conf`.
3. **Complete the Graylog preflight on first start.** This is a one-page web wizard that creates the data node certificate. The installer shows you the URL and the temporary login, waits for you, then applies the preset.
4. **Point your devices at the server:** syslog to `SERVER_IP:514`, and NXLog on Windows. See [docs/clients.md](docs/clients.md).
5. **Turn on Windows auditing** in the Default Domain Policy, or the AD alerts stay silent. See [docs/windows-audit-policy.md](docs/windows-audit-policy.md).

Install only parts of it:

```bash
sudo ./install.sh --components base,graylog          # syslog + Graylog only
sudo ./install.sh --components grafana               # add Grafana later
sudo ./install.sh --config site.conf --yes           # unattended (set GL_PASS)
sudo ./install.sh --dry-run                          # show every step, change nothing
```

| Component | Installs |
|---|---|
| `base` | rsyslog receiver, NAS archive, daily compression, mount check, disk warning |
| `graylog` | MongoDB 8, Graylog 7.1 server + data node, then the preset (inputs, pipeline, alerts, dashboards, retention, disk guard) |
| `grafana` | Grafana, Prometheus, node/SNMP exporters, FortiGate API exporter, Windows discovery, dashboards |
| `collectors` | TrueNAS audit, FortiClient EMS Cloud and ShotGrid collectors. Each stays off until it is configured. |
| `web` | Log viewer (:8080), TV dashboard (:8081), user search (:8082) |
| `tools` | `nirikshak-who-was-on`, `nirikshak-move-to-nas`, and the Windows/Linux client scripts |

## Security alerts

All alerts email `ALERT_TO`. Each has a grace period per user or host, so one noisy account cannot flood your inbox.

| Alert | Fires on |
|---|---|
| Windows Failed Logons - Brute Force | Repeated 4625 failures on the domain controllers |
| Kerberos Pre-auth Failures | 4771 bursts on the DCs |
| Account Locked Out | 4740 |
| **Privileged Group Membership Changed** | Every add or remove (4728/4729/4732/4733/4756/4757) on Domain Admins and 14 other built-in admin groups, plus your own (`WATCH_GROUPS`) |
| Event Log Cleared | 1102 / 104 |
| New Service Installed on a DC | 7045 |
| User Account Created or Deleted | 4720 / 4726 |
| **Server Logon - Success / FAILED** | Every console, RDP, unlock or cached logon to the servers in `LOGON_SERVERS` |
| Service Account Interactive Logon | A service account used at a console or over RDP |
| Audit Policy Changed | 4719 made by a person, not by Group Policy |
| Out-of-Hours Server Logon | Logons in `OFF_HOURS` (default 22:00–07:00) |
| Group Policy Changed | 5136/5137/5141 on a GPO |
| Admin Account Password Reset | 4724 on `ADMIN_ACCOUNTS` or service accounts |
| RDP to DC from Unknown Machine | RDP to a DC from outside `ADMIN_SOURCES`. Only created when `ADMIN_SOURCES` is set. |
| Firewall Admin Login Failed | FortiGate admin console login failures |
| VPN Login Failures | Repeated SSL VPN failures for one user (password spraying) |

Details, test steps and email format: [docs/alerts.md](docs/alerts.md)

## Day-to-day commands

```bash
sudo nirikshak-graylog-diagnose                          # read-only health report
sudo -E nirikshak-graylog-preset --only check            # test every alert query and parser
sudo -E nirikshak-graylog-preset --only alert --test-email
sudo -E nirikshak-graylog-preset --only pipeline,alert   # after changing settings
sudo -E nirikshak-grafana-setup --only dashboards,check
sudo nirikshak-who-was-on dc01 "2026-01-31 22:10"        # who was logged on, from the archive
sudo nirikshak-truenas-audit --probe                     # TrueNAS audit API login + counts
```

After you edit `/etc/nirikshak/nirikshak.conf`, run `sudo ./install.sh` again. It only changes what differs.

## Ports

| Port | Service | Exposure |
|---|---|---|
| 514 UDP/TCP | rsyslog | from devices |
| 9000 | Graylog web/API | IT network |
| 3000 | Grafana | IT network |
| 8080–8082 | Web tools (no login) | IT network only |
| 5140, 12201, 9090, 9100, 9116, 9124, 27017 | internal | localhost only |

## Documentation

| Topic | |
|---|---|
| [Installation](docs/installation.md) | Prerequisites, archive share, preflight, unattended installs, upgrades |
| [Configuration](docs/configuration.md) | Every setting in `nirikshak.conf` |
| [Alerts](docs/alerts.md) | What each alert means and how to test it |
| [Windows audit policy](docs/windows-audit-policy.md) | The GPO settings the alerts need |
| [Clients](docs/clients.md) | NXLog for Windows, windows_exporter GPO, Linux, FortiGate, switches |
| [Collectors](docs/collectors.md) | TrueNAS SMB audit, FortiClient EMS Cloud, ShotGrid |
| [Web tools](docs/web-tools.md) | Log viewer, TV dashboard, user search |
| [Architecture](docs/architecture.md) | Data flow and design decisions |
| [Troubleshooting](docs/troubleshooting.md) | Problems hit in production and their fixes |

## Uninstall

```bash
sudo ./install.sh --uninstall
```

This removes the `nirikshak-*` services, timers, cron jobs and `/opt/nirikshak`. It
asks before removing the rsyslog rules. It never touches Graylog, Grafana,
their data, your settings in `/etc/nirikshak` or the log archive.

## Contributing and security

Issues and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).
To report a vulnerability privately, see [SECURITY.md](SECURITY.md).

## Licence

[MIT](LICENSE) © 2026 Venkata Sai Prasanna Manduva

Graylog, Grafana, Prometheus, MongoDB, OpenSearch, FortiGate, TrueNAS and
ShotGrid are trademarks of their respective owners. This project is not
affiliated with or endorsed by any of them.
