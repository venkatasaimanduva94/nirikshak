# Sending logs and metrics

## Windows: event logs (NXLog CE)

1. Deploy NXLog Community Edition by GPO software installation, or by hand.
2. Replace `C:\Program Files\nxlog\conf\nxlog.conf` with
   [`clients/windows/nxlog.conf`](../clients/windows/nxlog.conf) and set
   `LOG_SERVER` to the log server's IP.
3. Restart the `nxlog` service.

Events arrive as JSON. The `parse-windows-nxlog-json` pipeline rule turns
them into fields (`EventID`, `TargetUserName`, `IpAddress`, `LogonType` …).
Search `EventID:*` in Graylog to confirm.

> PowerShell script block logging (4104) is very noisy. If you don't need it,
> turn it off by GPO rather than dropping it at the server.

## Windows: metrics (windows_exporter by GPO)

[`clients/windows/Install-WindowsExporter.ps1`](../clients/windows/Install-WindowsExporter.ps1)
is a computer startup script. It installs windows_exporter and opens TCP 9182
**to the log server only**. The comment at the top of the script gives the
one-time GPO setup.

Grafana's "Windows machines" dashboard picks machines up automatically.
`nirikshak-windows-targets.timer` runs every 15 minutes: it finds Windows hosts that
send logs to Graylog, checks which answer on port 9182, and adds them to
Prometheus.

## Linux

```bash
sudo ./clients/linux/setup-linux-client.sh --server <log-server-ip>            # UDP
sudo ./clients/linux/setup-linux-client.sh --server <log-server-ip> --protocol tcp --dry-run
```

The script adds an rsyslog forwarding rule with a disk-assisted queue, then
sends a test message and tells you where to find it in the archive.

## FortiGate

```
config log syslogd setting
    set status enable
    set server "<log-server-ip>"
    set port 514
    set facility local7
end
```

Check with `diagnose log test`. Give the FortiGate a PTR record (for example
`firewall.<domain>`): the parsing rule and the dashboards match `source:firewall*`.

For the live panels (WAN links, SD-WAN SLA, VPN, licences), create a REST API
admin with a **read-only** profile, set "Trusted hosts" to the log server's IP,
and run `sudo -E nirikshak-grafana-setup --only fortigate`. The script asks for the
token once and stores it root-only.

## Switches (Cisco NX-OS / IOS, Arista)

```
logging server <log-server-ip>            ! NX-OS:  logging server <ip> 6 use-vrf management
logging trap informational
```

For SNMP graphs, list the switches in `SNMP_SWITCHES` / `SNMP_CORE` and allow
the log server in the switch's SNMP ACL.

## NAS appliances

- **QNAP / Synology:** enable remote syslog to the log server on port 514.
- **TrueNAS file access auditing:** don't use syslog for this. Use the TrueNAS
  audit collector: see [collectors.md](collectors.md).

## Host names

Folder names in the archive and the `source` field come from reverse DNS of
the sender's IP. Add PTR records for devices that don't register themselves.
Otherwise they appear as bare IP addresses.
