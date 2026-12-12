# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/) and the project uses
[Semantic Versioning](https://semver.org/).

## [1.0.0] - 2026-12-12

First public release.

### Added
- `install.sh`: one-command installer with components (base, graylog,
  grafana, collectors, web, tools), dry run, unattended mode and uninstall.
- Central settings file `/etc/nirikshak/nirikshak.conf`.
- rsyslog receiver with a separate ruleset, archive on a share, and a
  disk-assisted queue with a size cap.
- Graylog preset: inputs, pipeline (Windows NXLog JSON, FortiGate,
  switches, logon hour), 16–17 security alerts, 10 dashboards, retention,
  disk guard, health check.
- Grafana setup: Prometheus, SNMP, windows_exporter discovery, FortiGate API
  exporter, 7 dashboards.
- TrueNAS SCALE SMB audit collector (API, no syslog), FortiClient EMS Cloud
  and ShotGrid collectors.
- Web tools: log viewer, TV dashboard, user activity search.
- Tools: who-was-on, move-to-nas, Windows exporter GPO script, NXLog
  config, Linux client setup.
