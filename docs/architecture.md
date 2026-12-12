# Architecture

```mermaid
flowchart TB
    subgraph devices[Devices]
        FG[FortiGate]
        SW[Switches]
        DC[Domain controllers<br/>servers, PCs - NXLog]
        LX[Linux]
        NASD[NAS]
    end
    subgraph cloud[Cloud services]
        EMS[FortiClient EMS Cloud]
        SG[ShotGrid]
    end
    TN[TrueNAS SCALE<br/>SMB audit DB]

    subgraph server[Log server]
        RS[rsyslog<br/>ruleset 'remote']
        GLI[Graylog syslog input :5140]
        GELF[Graylog GELF input :12201]
        PIPE[Pipeline: Windows JSON, FortiGate kv,<br/>switch syslog, logon hour]
        EV[Event definitions → email]
        DN[(Data Node / OpenSearch<br/>OS_MOUNT)]
        GUARD[disk guard timer]
        COL[collectors<br/>timers]
        PROM[Prometheus]
        GRAF[Grafana]
        WEB[web tools]
    end
    ARC[(Archive share<br/>ARCHIVE_DIR)]

    devices -- syslog 514 --> RS
    RS -- one file per host per day --> ARC
    RS -- UDP --> GLI --> PIPE --> DN
    PIPE --> EV
    EMS & SG & TN -- HTTPS pull --> COL
    COL -- NDJSON / daily logs --> ARC
    COL -- GELF --> GELF --> DN
    GUARD -. deletes oldest index above GUARD_HIGH .-> DN
    PROM -- SNMP, windows_exporter, FortiGate API --> devices
    GRAF --> PROM
    GRAF -- search API, read-only token --> DN
    WEB --> ARC
```

## Two copies, two purposes

| | Archive (files) | Graylog (index) |
|---|---|---|
| Purpose | Evidence, long-term history | Search, dashboards, alerts |
| Format | Raw syslog, one file per host per day, gzip after a day | Parsed fields |
| Retention | Until deleted by hand (`ARCHIVE_RETAIN_DAYS=0`) | `RETENTION_DAYS` (default 10 years), with the disk guard as safety net |
| Survives | Graylog problems, re-indexing | Archive share outages (the Graylog journal buffers) |

## Design decisions

- **`%FROMHOST%`, not `%HOSTNAME%`, in the archive path.** Windows events with
  embedded line breaks get split into fragments, and rsyslog would take a word
  from each fragment as the host name. That once created hundreds of junk
  folders.
- **Remote messages use their own rsyslog ruleset.** Otherwise every remote
  message is also written to `/var/log/syslog`, which once grew to 126 GB and
  filled the disk.
- **A disk-assisted rsyslog queue with a size cap.** A NAS outage is buffered,
  but it can never fill the local disk.
- **The FortiGate `level` field is renamed.** FortiGate sends `level="notice"`,
  but Graylog's `level` field is numeric. One such message makes OpenSearch
  reject the **whole bulk batch**, including other sources' messages.
- **Collectors pull rather than push.** Nothing is exposed to the internet,
  failures are retried and visible, and nothing can be spoofed.
- **GELF, uncompressed, no nested JSON.** zlib framing and escaped JSON inside
  fields were both rejected by Graylog.
- **Event ids pinned to their channel or provider.** Windows event IDs are not
  unique (104 and 4625 are reused by other providers), so every query names
  the channel or provider.
- **TrueNAS audit over the API, not syslog.** See [collectors.md](collectors.md).
- **The preset is idempotent.** It adopts and updates its own rules, alerts and
  dashboards by title and leaves everything else alone. Re-running it is the
  normal way to change settings.
