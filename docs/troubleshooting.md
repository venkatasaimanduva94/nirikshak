# Troubleshooting

Start with:

```bash
sudo nirikshak-graylog-diagnose                 # read-only: services, inputs, indexing, disk
sudo -E nirikshak-graylog-preset --only check   # every alert query, firewall parsing
sudo -E nirikshak-grafana-setup --only check    # every panel, Prometheus targets down
```

## Collection and archive

| Symptom | Cause | Fix |
|---|---|---|
| Nothing in `ARCHIVE_DIR` | AppArmor only lets rsyslogd write `/var/log` | The installer adds `ARCHIVE_DIR` to `/etc/apparmor.d/local/usr.sbin.rsyslogd`. Re-run it, or add the two lines and run `apparmor_parser -r` |
| Hundreds of nonsense folders | `%HOSTNAME%` used in a hand-made template | Use `%FROMHOST%` (as `30-nirikshak-remote.conf` does). Move the junk aside with `ls -A`. |
| Root disk filling with logs | Archive share not mounted | `mountpoint ARCHIVE_DIR`; the hourly `nirikshak-check-archive-mount` re-mounts it |
| Messages ingested twice | An old forward rule in `/etc/rsyslog.d` | Remove the duplicate `*.* @127.0.0.1:...` rule |
| Device shows as an IP | No PTR record | Add reverse DNS |
| rsyslog won't start after install | Another file already loads `imudp`/`imtcp` | Comment those lines out; the installer warns about this |

## Graylog

| Symptom | Cause | Fix |
|---|---|---|
| "No data nodes have been found" | `password_secret` differs between `server.conf` and `datanode.conf` | Make them identical. If it was changed after the first start, the `graylog` MongoDB database must be dropped. |
| `failed to parse field [level] of type [long]` | FortiGate `level` field | The preset's `parse-fortigate-kv` rule renames it. Re-run `--only pipeline`. |
| All inputs stop indexing at once | One field type conflict rejects the whole batch | Find the field name in `server.log` |
| Index read-only, nothing indexed | Disk passed the OpenSearch flood stage | `nirikshak-graylog-preset --only opensearch,guard` clears the block and installs the guard |
| Times are 5:30 (or similar) off | User time zone is UTC | Set your time zone under the Graylog user profile. The preset sets `root_timezone`. |
| Pipeline throughput 0 | Pipeline not connected to the stream | `--only pipeline` |

## Alerts

| Symptom | Cause | Fix |
|---|---|---|
| No email for a group change | Security Group Management auditing off, or overwritten by GPO | Set it in the GPO, not with `auditpol` ([windows-audit-policy.md](windows-audit-policy.md)) |
| Only one DC alerts | The other DC isn't sending, or the GPO isn't applied there | `source:dc02*` in Graylog; `auditpol /get /category:*` on that DC |
| Alert fired, no email | Mail relay refused | `grep -i "notification\|email" /var/log/graylog-server/server.log`; test with `swaks` |
| Out-of-hours alert never fires | `nirikshak-logon-hour` rule missing | `--only pipeline` |

## Storage on NFS (nirikshak-move-to-nas)

| Symptom | Cause | Fix |
|---|---|---|
| Searches hang | The NAS is unreachable; the `hard` mount waits | They resume on their own when the NAS is back |
| Data node won't start at boot | NFS not mounted yet | The installed drop-in waits for the mount: check `systemctl status srv-opensearch.mount` |
| "changes file owners" | Root squash on the export | Set no squash for the log server's IP, or `NFS_VERS=3` |

## TrueNAS audit

| Symptom | Cause | Fix |
|---|---|---|
| "TrueNAS refused the API key" | Wrong or revoked key. TrueNAS revokes a key that is ever used over plain HTTP. | Create a new key. The collector always uses HTTPS. |
| `--probe` shows all zeros | Audit Logging is off on the shares, or the user is on the Ignore List | Check the share settings |
| READ/WRITE lines show no size | Field names differ on your TrueNAS version | Run `--sample` and open an issue with the output (remove names and paths first) |
| Users see SMB freezes | Too many audited events for the NAS's logger | Audit fewer shares, and use the Watch/Ignore lists |
