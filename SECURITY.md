# Security policy

## Reporting a vulnerability

Please **do not open a public issue** for security problems. Use GitHub's
**Security → Report a vulnerability** on this repository (private advisory).
Include the version (`cat /opt/nirikshak/VERSION`), what you found and how
to reproduce it. You'll get a reply within a week.

## Supported versions

Only the latest release gets fixes.

## How the stack handles secrets

- Site settings: `/etc/nirikshak/nirikshak.conf`, mode 600, root only.
- The Graylog admin password is never stored, only its SHA-256 hash in
  `server.conf`. `password_secret` is generated once and never replaced.
- API tokens (Graylog reader, FortiGate, TrueNAS, EMS, ShotGrid) and SNMP
  communities live in root-only files under `/etc/nirikshak/` and
  `/etc/snmp_exporter/`. The FortiGate exporter receives its token through
  systemd `LoadCredential`.
- Grafana uses a **read-only** Graylog user. Use a **read-only** FortiGate API
  profile and a **Read-only Administrator** TrueNAS user.
- The TrueNAS collector always uses HTTPS: TrueNAS revokes API keys sent over
  plain HTTP.

## Hardening checklist

- Allow ports 8080–8082 (web tools, no login), 3000 (Grafana) and 9000
  (Graylog) from the IT network only.
- Use TLS for Graylog and Grafana (reverse proxy or their own TLS settings)
  if they are reached from outside the IT network.
- Keep the archive share writable by the log server only.
- **Never commit** `nirikshak.conf` or any `*.ini` with real keys. They are in
  `.gitignore`. If a key was ever committed, rotate it: deleting the file in a
  later commit does not remove it from history.
