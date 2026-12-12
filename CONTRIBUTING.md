# Contributing

Thanks for helping. Bug reports, new parsers, alerts and dashboards are all
welcome.

## Ground rules

- **Re-runnable.** Every script must be safe to run again: check first,
  change only what differs, never overwrite secrets or user data.
- **No site-specific values in code.** Anything that differs between
  installations goes in `config/nirikshak.conf.example` and is read with
  `cfg()` / `cfg_list()`, with a generic default.
- **Python standard library only** for the core scripts (Graylog preset,
  Grafana setup, TrueNAS audit). The collectors may use `requests`.
- **Never delete logs by default.** Retention changes must be opt-in.
- **No secrets in issues or PRs.** Redact host names, IPs, user names and
  file paths from logs before posting them.

## Checks

```bash
make lint        # python compile, bash -n, shellcheck
make test        # installer dry-run + config parsing
make dist        # build dist/nirikshak-<version>.tar.gz and .zip
```

CI runs the same checks on every pull request.

## Adding an alert

Add a row to `EXTRA_ALERTS` (or `NEW_ALERTS`) in `graylog/graylog-preset.py`:
title, description, query, group-by fields, threshold, window, interval,
grace period and priority. Pin Windows event IDs to their channel or provider
(`Channel:Security`, `SourceName:...`), because IDs are reused across
providers. Add the alert to `docs/alerts.md` with a test step.

## Commit messages

Short imperative subject ("Add VPN brute-force alert"), and a body that
explains why.
