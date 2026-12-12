# Security alerts

The preset creates the alerts as Graylog event definitions with email
notifications:

```bash
sudo -E nirikshak-graylog-preset --only alert                # create or update
sudo -E nirikshak-graylog-preset --only alert --test-email   # also send a sample of each email
sudo -E nirikshak-graylog-preset --only check                # run every alert query once
```

Three notifications are used:

| Notification | Used by |
|---|---|
| Windows failed logon alerts | Failed logons on the DCs |
| `<ORG_NAME>` Server logon alerts | Server Logon - Success / FAILED |
| `<ORG_NAME>` Security alerts | Every other alert |

Each email lists the matching events: time, host, user, "done by", source IP
and PC, logon type, group, GPO object or audit change, as relevant. A legend
explains the event IDs (4728/4732/4756 = member **added**, 4729/4733/4757 =
member **removed**).

## The alerts

| Alert | Query (simplified) | Grouped by | Notes |
|---|---|---|---|
| Windows Failed Logons - Brute Force | 4625 on `DC_HOSTS`, not computer accounts | user | More than 3 in 5 min |
| Kerberos Pre-auth Failures - DCs | 4771 on `DC_HOSTS` | user | More than 5 in 5 min. Most bad passwords land here, not in 4625. |
| Account Locked Out | 4740 | user | |
| Privileged Group Membership Changed | 4728/4729/4732/4733/4756/4757 on watched groups | group | Checked every minute, no grace: every change emails |
| Event Log Cleared | 1102 (Security), 104 (System) | host | Possible evidence removal |
| New Service Installed on a DC | 7045 on `DC_HOSTS` | host | |
| User Account Created or Deleted | 4720 / 4726 | user | |
| Server Logon - Success | 4624 type 2/7/10/11 on `LOGON_SERVERS` | host + user | Console, unlock, RDP, cached |
| Server Logon - FAILED | 4625 type 2/3/7/10/11 on `LOGON_SERVERS` | host + user | Type 3 included: failed RDP with NLA logs as a network logon |
| Service Account Interactive Logon | 4624 interactive by a service account | user | 30 min grace |
| Audit Policy Changed | 4719 not made by a computer account | host | Someone turning auditing off |
| Out-of-Hours Server Logon | interactive logon to `LOGON_SERVERS` in `OFF_HOURS` | user | Uses the `logon_hour` field added by the `nirikshak-logon-hour` rule |
| Group Policy Changed | 5136/5137/5141 on `groupPolicyContainer` | who | GPO edited, created or deleted |
| Admin Account Password Reset | 4724 on `ADMIN_ACCOUNTS` or service accounts | user | |
| RDP to DC from Unknown Machine | 4624 type 10 on `DC_HOSTS` not from `ADMIN_SOURCES` | user | Only created when `ADMIN_SOURCES` is set. VPN pools alert unless you add them. |
| Firewall Admin Login Failed | FortiGate "Admin login failed" | source IP | |
| VPN Login Failures | FortiGate `ssl-login-fail` more than 5 in 10 min | user | Password spraying |

Accounts ending in `$`, `DWM-*` and `UMFD-*`, and the "Window Manager",
"Font Driver Host" and "NT AUTHORITY" domains, are left out of the logon
alerts. These are Windows itself, not people.

Watched groups: Domain Admins, Enterprise Admins, Schema Admins,
Administrators, Account Operators, Backup Operators, Server Operators,
DnsAdmins, Group Policy Creator Owners, Key Admins, Enterprise Key Admins,
Cert Publishers, Protected Users, Remote Desktop Users, DHCP Administrators,
plus `WATCH_GROUPS`.

## Prerequisite: Windows auditing

Most of these alerts need audit settings that Windows does not enable by
default. See [windows-audit-policy.md](windows-audit-policy.md).

## Testing each alert

| Alert | Test |
|---|---|
| Group change | Add a test user to Domain Admins, then remove it: you should get two emails |
| Server logon | RDP to a server in `LOGON_SERVERS` |
| Audit policy | On a DC: `auditpol /set /subcategory:"Logoff" /success:enable` (Group Policy reverts it within about 5 minutes) |
| GPO changed | Toggle a harmless setting in any GPO and set it back |
| Password reset | Reset a test admin account's password |
| RDP unknown | RDP to a DC from a PC outside `ADMIN_SOURCES` |
| Service account | RDP to a server with a service account |

Emails arrive within about 2 minutes.

## Tuning

- **An alert never fires.** Run the query on Graylog's Search page first. Field
  names (`EventID`) and regexes are case-sensitive. Then run
  `nirikshak-graylog-preset --only check`.
- **Only one DC alerts.** Check that DC is sending (`source:dc02*`) and that
  its audit policy is applied (`auditpol /get /category:*`).
- **Too many emails.** Raise the grace period or threshold in the
  `EXTRA_ALERTS` / `NEW_ALERTS` tables in `graylog-preset.py`, or narrow
  `LOGON_SERVERS`.
