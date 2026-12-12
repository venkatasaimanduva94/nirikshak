# Web tools

Three small read-only Flask apps that read the archive directly, so they keep
working when Graylog is down. They run as the unprivileged `nirikshak` user under
gunicorn.

| Tool | Port | What it shows |
|---|---|---|
| Log viewer | 8080 | ShotGrid events (`/`), EMS events (`/ems`), endpoint inventory (`/endpoints`), collector freshness (`/health`, JSON) |
| TV dashboard | 8081 | A status wall for a screen in the IT room: service states, collector freshness, disk, recent activity |
| User search | 8082 | Everything one user did, searched across the syslog archive and the cloud collectors |

```bash
systemctl status nirikshak-logviewer nirikshak-tv-dashboard nirikshak-user-search
curl -s http://localhost:8080/health | python3 -m json.tool
```

> **They have no login.** The data includes user names, file paths and the
> endpoint inventory. Allow ports 8080–8082 from the IT network only, at the
> firewall or with `ufw`, or bind them to 127.0.0.1 and use an SSH tunnel.

The organisation name in the page headers comes from `ORG_NAME`.
