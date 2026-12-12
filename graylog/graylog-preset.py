#!/usr/bin/env python3
"""
graylog-preset.py  -  reset Graylog to a known-good preset (part of Nirikshak).

Keeps every existing search index. Everything else is (re)applied from
this file, so running it again is always safe:

    config      server.conf: secrets, web bind, SMTP, timezone
    opensearch  clear read-only and create-index blocks left by a full disk
    retention   no automatic expiry (10 years) on the default index set
    guard       disk guard: systemd timer that deletes the oldest index
                when /srv/opensearch passes 80%, so indexing never blocks
    inputs      rsyslog -> Graylog syslog input (rsyslog itself is not changed)
    pipeline    Windows NXLog JSON parsing, FortiGate key=value parsing
                (srcip/action/... + fortigate_* fields), field-conflict fix
    alert       16 email alerts (17 with ADMIN_SOURCES): failed logons and
                Kerberos failures on the DCs, lockouts, privileged group
                adds/removes, event log cleared, new service on a DC,
                accounts created/deleted, logons to chosen servers (success
                and failed), service-account logons, audit policy changed,
                out-of-hours logons, GPO changed, admin password reset,
                RDP to a DC from an unknown machine, FortiGate admin and
                VPN login failures
    dashboards  10 dashboards: Security Overview, Logons & Accounts, Admin &
                Audit Changes, Firewall (+ WAN, Remote Access, Threats),
                Windows Fleet Health, Logging Health, Network - Switches
                (updated in place - links stay the same)
    check       end-to-end health report, every alert, firewall parsing

Run on the log server as root:

    sudo -E python3 graylog-preset.py                 # everything
    sudo -E python3 graylog-preset.py --dry-run       # show, change nothing
    sudo -E python3 graylog-preset.py --only check    # health report only
    sudo -E python3 graylog-preset.py --only alert --test-email

Site settings (server IP, mail relay, recipients, domain controllers...)
come from /etc/nirikshak/nirikshak.conf - see config/nirikshak.conf.example.

The Graylog admin password comes from $GL_PASS, or is prompted for.
OpenSearch is reached the same way Graylog reaches it: a short-lived
token signed with password_secret. No OpenSearch password is needed.

Pure Python 3 standard library.
"""

import argparse
import base64
import getpass
import glob
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

# ============================================================ site settings
# Every site-specific value comes from /etc/nirikshak/nirikshak.conf
# (KEY=VALUE lines, written by install.sh). The environment wins over the
# file, so any value can be overridden for one run:  KEY=value sudo -E ...

def _load_site_conf(path=os.environ.get("NIRIKSHAK_CONF", "/etc/nirikshak/nirikshak.conf")):
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, val = line.split("=", 1)
                val = val.strip()
                if len(val) >= 2 and val[0] == val[-1] and val[0] in "\"'":
                    val = val[1:-1]
                os.environ.setdefault(key.strip(), val)
    except OSError:
        pass


_load_site_conf()


def cfg(key, default=""):
    return os.environ.get(key, "") or default


def cfg_list(key, default=""):
    return [x.strip() for x in cfg(key, default).split(",") if x.strip()]


def _detect_ip():
    try:
        out = subprocess.run(["hostname", "-I"], capture_output=True, text=True).stdout.split()
        return next((a for a in out if "." in a), "127.0.0.1")
    except Exception:  # noqa: BLE001
        return "127.0.0.1"


def _detect_tz():
    try:
        return os.path.realpath("/etc/localtime").split("zoneinfo/", 1)[1]
    except (IndexError, OSError):
        return "UTC"


ORG = cfg("ORG_NAME", "Nirikshak")

# =================================================================== settings

SERVER_IP      = cfg("SERVER_IP") or _detect_ip()
GL_URL         = os.environ.get("GL_URL", "http://127.0.0.1:9000/api")
GL_USER        = os.environ.get("GL_USER", "admin")
OS_URL         = os.environ.get("OS_URL", "https://127.0.0.1:9200")

SERVER_CONF    = os.environ.get("SERVER_CONF", "/etc/graylog/server/server.conf")
DATANODE_CONF  = os.environ.get("DATANODE_CONF", "/etc/graylog/datanode/datanode.conf")
OS_MOUNT       = cfg("OS_MOUNT", "/srv/opensearch")
RSYSLOG_DIR    = os.environ.get("RSYSLOG_DIR", "/etc/rsyslog.d")

TIMEZONE       = cfg("TIMEZONE") or _detect_tz()
RETENTION_DAYS = int(cfg("RETENTION_DAYS", "3650"))   # default: keep until deleted by hand (10 years)
GUARD_HIGH     = int(cfg("GUARD_HIGH", "80"))         # % used on OS_MOUNT: start deleting oldest index
GUARD_LOW      = int(cfg("GUARD_LOW", "75"))         # % used: stop deleting
GUARD_MIN_KEEP = 7           # never go below this many message indices

DEFAULT_STREAM = "000000000000000000000001"
EVENTS_STREAM  = "000000000000000000000002"
INDEX_PREFIX   = "graylog"

SYSLOG_INPUT_PORT = int(cfg("GRAYLOG_SYSLOG_PORT", "5140"))

# server.conf values the preset enforces
SERVER_SETTINGS = {
    "http_bind_address":                 "0.0.0.0:9000",
    "http_external_uri":                 f"http://{SERVER_IP}:9000/",
    "root_timezone":                     TIMEZONE,
    "transport_email_enabled":           "true",
    "transport_email_hostname":          cfg("SMTP_HOST", "localhost"),
    "transport_email_port":              cfg("SMTP_PORT", "25"),
    "transport_email_use_auth":          "true" if cfg("SMTP_USER") else "false",
    "transport_email_use_tls":           cfg("SMTP_STARTTLS", "false"),
    "transport_email_use_ssl":           cfg("SMTP_SSL", "false"),
    "transport_email_from_email":        cfg("SMTP_FROM", "graylog@localhost"),
    "transport_email_web_interface_url": f"http://{SERVER_IP}:9000",
    "transport_email_subject_prefix":    "[graylog]",
}
if cfg("SMTP_USER"):
    SERVER_SETTINGS["transport_email_auth_username"] = cfg("SMTP_USER")
    SERVER_SETTINGS["transport_email_auth_password"] = cfg("SMTP_PASSWORD")
REQUIRED_SECRETS = ("password_secret", "root_password_sha2")

# ---------------------------------------------------------------- the alert

ALERT_TITLE  = "Windows Failed Logons - Brute Force"
NOTIF_TITLE  = "Windows failed logon alerts"
ALERT_SENDER = cfg("ALERT_FROM") or cfg("SMTP_FROM", "graylog@localhost")
ALERT_TO     = cfg_list("ALERT_TO")
# Domain controllers, as their names appear in Graylog's "source" (no domain)
DC_HOSTS     = [h.lower() for h in cfg_list("DC_HOSTS", "dc01,dc02")]
DCS          = "source:(" + " OR ".join(f"{h}*" for h in DC_HOSTS) + ")"
SIGNATURE    = f"{ORG} / {os.uname().nodename}"
ALERT_QUERY  = ("EventID:4625 AND Channel:Security "
                f"AND {DCS} "
                "AND NOT TargetUserName:/.*\\$/")
ALERT_GROUP  = ["TargetUserName"]
ALERT_MIN    = 3              # alert when count() > this in the window
ALERT_WINDOW = 300_000        # search the last 5 minutes...
ALERT_EVERY  = 300_000        # ...every 5 minutes
ALERT_GRACE  = 300_000        # one email per username per 5 minutes
ALERT_BACKLOG = 5

ALERT_SUBJECT = "[Security] Failed logons: ${event.group_by_fields.TargetUserName}"
ALERT_BODY = """${event_definition_title}

Username:  ${event.group_by_fields.TargetUserName}
${if event.aggregation_conditions}${foreach event.aggregation_conditions condition}Failures:  ${condition.value}
${end}${end}Window:    ${event.timerange_start} to ${event.timerange_end}

--- attempts ---
${if backlog}${foreach backlog message}
Time         ${message.fields.EventTime}
Host         ${message.source}
Username     ${message.fields.TargetUserName}
Domain       ${message.fields.TargetDomainName}
IP address   ${message.fields.IpAddress}
Workstation  ${message.fields.WorkstationName}
Logon type   ${message.fields.LogonType}
Sub-status   ${message.fields.SubStatus}

${end}${end}
Logon type:  2 console  3 network/RDP-NLA  5 service  10 RDP  11 cached
Sub-status:  0xC0000064 no such account   0xC000006A wrong password
             0xC0000234 locked out        0xC0000072 disabled

${SIGNATURE}
"""

# ------------------------------------------------------------ pipeline rules

RULE_WINDOWS = "parse-windows-nxlog-json"
RULE_META    = "fix-meta-value-fields"
RULE_FGT     = "parse-fortigate-kv"
RULE_NET     = "nirikshak-parse-network-syslog"
RULE_HOUR    = "nirikshak-logon-hour"
PIPELINE     = f"{ORG} Preset"
MANAGED_RULES = (RULE_WINDOWS, RULE_META, RULE_FGT, RULE_NET, RULE_HOUR)

WINDOWS_FIELDS = [
    "EventID", "EventTime", "Channel", "SourceName", "Hostname", "Severity",
    "TargetUserName", "TargetDomainName", "SubjectUserName",
    "LogonType", "Status", "SubStatus", "IpAddress", "WorkstationName",
    "ProcessName", "AuthenticationPackageName",
    # account / group / service / task changes
    "MemberName", "ServiceName", "ImagePath", "AccountName", "TaskName",
    # directory changes (GPO edits) and audit-policy changes
    "ObjectClass", "ObjectDN", "AttributeLDAPDisplayName", "OperationType",
    "SubcategoryGuid", "AuditPolicyChanges", "SubjectDomainName",
]

def windows_rule_source():
    # rsyslog writes a trailing CR as the literal "#015", so the JSON is cut
    # from the first "{" to the last "}" instead of trusting the line ends.
    sets = "\n".join(
        f'    set_field("{f}", to_string(m.{f}, ""));' for f in WINDOWS_FIELDS)
    return f'''rule "{RULE_WINDOWS}"
when
    contains(to_string($message.message), "SourceModuleType")
    AND contains(to_string($message.message), "{{")
then
    let raw     = to_string($message.message);
    let body    = regex_replace("^[^{{]*", raw, "");
    let cleaned = regex_replace("[^}}]*$", body, "");
    let m = to_map(parse_json(cleaned));
{sets}
end'''

META_RULE_SOURCE = f'''rule "{RULE_META}"
when
    has_field("meta_new_value") OR has_field("meta_old_value")
then
    // meta_new_value is mapped as a number but some senders put text in it,
    // which makes OpenSearch reject the whole message. Keep it as text.
    set_field("meta_new_value_text", to_string($message.meta_new_value));
    set_field("meta_old_value_text", to_string($message.meta_old_value));
    remove_field("meta_new_value");
    remove_field("meta_old_value");
end'''

# FortiGate: the original rule (repo graylog/pipeline-rules/
# parse-fortigate-kv.txt) unchanged, plus a few fortigate_* fields for the
# firewall dashboard and alerts. Still named fields only - set_fields(kv)
# once hit OpenSearch's 1000-field ceiling and stopped all indexing.
FORTIGATE_RULE_SOURCE = '''rule "parse-fortigate-kv"
when
    contains(to_string($message.source), "firewall")
then
    let kv = key_value(
        value: to_string($message.message),
        trim_value_chars: "\\""
    );

    // Named fields only. set_fields(kv) created an index field for every
    // key the firewall has ever emitted, which reached OpenSearch's 1000
    // field ceiling and stopped indexing entirely - for all sources, not
    // just this one.
    set_field("srcip",    to_string(kv.srcip, ""));
    set_field("dstip",    to_string(kv.dstip, ""));
    set_field("srcport",  to_string(kv.srcport, ""));
    set_field("dstport",  to_string(kv.dstport, ""));
    set_field("action",   to_string(kv.action, ""));
    set_field("service",  to_string(kv.service, ""));
    set_field("policyid", to_string(kv.policyid, ""));
    set_field("devname",  to_string(kv.devname, ""));

    // The firewall sends level as a word ("notice"). Graylog's own level
    // is numeric, and the collision failed every message in the same bulk
    // write, not just this one.
    set_field("fortigate_level", to_string(kv.level, ""));

    // Added by graylog-preset.py for the firewall dashboard and alerts.
    set_field("fortigate_logid",    to_string(kv.logid, ""));
    set_field("fortigate_type",     to_string(kv.type, ""));
    set_field("fortigate_subtype",  to_string(kv.subtype, ""));
    set_field("fortigate_user",     to_string(kv.user, ""));
    set_field("fortigate_remip",    to_string(kv.remip, ""));
    set_field("fortigate_attack",   to_string(kv.attack, ""));
    set_field("fortigate_sentbyte", to_long(kv.sentbyte, 0));
    set_field("fortigate_rcvdbyte", to_long(kv.rcvdbyte, 0));
end'''

# More named FortiGate fields for the firewall dashboards. Plain tokens come
# from key_value; values that can contain spaces ("United States",
# "Information Technology") are read with a regex instead.
FGT_EXTRA_KV = ["srcintf", "dstintf", "app", "appcat", "hostname", "utmaction",
                "severity", "tunnelip", "tunneltype", "reason", "status",
                "cfgpath", "interface", "virus",
                # device inventory (FortiGate device identification / FortiClient)
                "srcmac", "unauthuser"]
FGT_EXTRA_QUOTED = ["logdesc", "catdesc", "srccountry", "dstcountry", "healthcheck",
                    # device inventory - these can contain spaces ("Windows PC")
                    "srcname", "devtype", "osname", "srchwvendor"]


def _gl(rx):
    """Python regex -> Graylog rule string literal. Wrapped in (?s)^.*?...
    .*$ so it works whether Graylog's regex() uses find() or matches()."""
    rx = "(?s)^.*?" + rx + ".*$"
    return rx.replace("\\", "\\\\").replace('"', '\\"')


def fortigate_rule_source():
    extra = ["", "    // More named fields for the firewall dashboards (graylog-preset.py)."]
    for k in FGT_EXTRA_KV:
        extra.append(f'    set_field("fortigate_{k}", to_string(kv.{k}, ""));')
    for k in FGT_EXTRA_QUOTED:
        extra.append(f'    let q_{k} = regex("{_gl(r"(?:^|\s)" + k + r'="([^"]*)"')}", to_string($message.message));')
        extra.append(f'    set_field("fortigate_{k}", to_string(q_{k}["0"], ""));')
    base = FORTIGATE_RULE_SOURCE.rstrip()
    assert base.endswith("end")
    return base[:-3].rstrip() + "\n" + "\n".join(extra) + "\nend"


# Switches: Cisco NX-OS and Arista EOS both log "%FACILITY-SEVERITY-MNEMONIC:".
# One rule extracts net_* fields for all six switches.
NET_TAG   = r"%([A-Z][A-Z0-9_]*)-([0-7])-([A-Z0-9_]+):"
NET_IF    = r"((?:Ethernet|Eth|Et|Port-Channel|port-channel|Po|Vlan|mgmt|Management)\d[\d/.]*)"
NET_STATE = r"(?:\bis|changed state to)\s+(up|down)\b"
NET_USER  = r"\bby\s+(\S+)\s+on\b"


def network_rule_source():
    return f'''rule "{RULE_NET}"
when
    regex("{_gl(NET_TAG)}", to_string($message.message)).matches == true
    AND NOT contains(to_string($message.message), "SourceModuleType")
    AND NOT contains(lowercase(to_string($message.source)), "firewall")
then
    let msg = to_string($message.message);
    let t = regex("{_gl(NET_TAG)}", msg);
    set_field("net_facility", to_string(t["0"], ""));
    set_field("net_severity", to_long(t["1"], 9));
    set_field("net_mnemonic", to_string(t["2"], ""));
    set_field("net_event", concat(concat(to_string(t["0"], ""), "-"), to_string(t["2"], "")));
    let i = regex("{_gl(NET_IF)}", msg);
    set_field("net_interface", to_string(i["0"], ""));
    let s = regex("{_gl(NET_STATE)}", msg);
    set_field("net_state", to_string(s["0"], ""));
    let u = regex("{_gl(NET_USER)}", msg);
    set_field("net_user", to_string(u["0"], ""));
end'''


# Stage 1 runs after the Windows fields exist: hour of day (TIMEZONE) of each logon,
# used by the out-of-hours alert.
HOUR_RULE_SOURCE = f'''rule "{RULE_HOUR}"
when
    has_field("EventID") AND
    (to_string($message.EventID) == "4624" OR to_string($message.EventID) == "4625")
then
    set_field("logon_hour", to_long(format_date(to_date($message.timestamp), "H", "{TIMEZONE}"), -1));
end'''

PIPELINE_SOURCE = f'''pipeline "{PIPELINE}"
stage 0 match either
  rule "{RULE_WINDOWS}";
  rule "{RULE_META}";
  rule "{RULE_FGT}";
  rule "{RULE_NET}";
stage 1 match either
  rule "{RULE_HOUR}";
end'''

# ------------------------------------------------------------- more alerts
#
# All share one email notification. Every alert is rate-limited per group
# key by its grace period, so one noisy account or host cannot flood email.

GENERIC_NOTIF_TITLE = f"{ORG} Security alerts"
GENERIC_SUBJECT = "[Security] ${event_definition_title}${if event.key}: ${event.key}${end}"
GENERIC_BODY = """${event_definition_title}
${event_definition_description}

Key:       ${event.key}
Window:    ${event.timerange_start} to ${event.timerange_end}

--- events ---
${if backlog}${foreach backlog message}
Time         ${message.timestamp}
Host         ${message.source}
Event ID     ${message.fields.EventID}
Done by      ${message.fields.SubjectUserName}
Account      ${message.fields.TargetUserName}
Member       ${message.fields.MemberName}
IP address   ${message.fields.IpAddress}
Workstation  ${message.fields.WorkstationName}
Service      ${message.fields.ServiceName} ${message.fields.ImagePath}
Status       ${message.fields.Status} ${message.fields.SubStatus}
Firewall     ${message.fields.fortigate_user} ${message.fields.srcip} ${message.fields.fortigate_logdesc}
Logon type   ${message.fields.LogonType}  from PC ${message.fields.WorkstationName}  at hour ${message.fields.logon_hour}
Object       ${message.fields.ObjectClass} ${message.fields.ObjectDN} ${message.fields.AttributeLDAPDisplayName}
Audit change ${message.fields.SubcategoryGuid} ${message.fields.AuditPolicyChanges}

${end}${end}
Event ID:  4728/4732/4756 = member ADDED to group   4729/4733/4757 = member REMOVED from group
           (Account = the group, Member = who was added/removed, Done by = the admin who did it)

${SIGNATURE}
"""

# Event IDs are not unique across Windows: 104 is also used by Kernel-Cache,
# EnhancedStorage, VolumeSnapshot...; 4625 by EventSystem. Every query is
# pinned to the channel or provider that owns the ID.
SEC = "Channel:Security"
LOG_CLEARED = '((EventID:1102 OR EventID:104) AND SourceName:"Microsoft-Windows-Eventlog")'
SCM = 'SourceName:"Service Control Manager"'
# Groups whose membership changes are emailed. Extra groups without editing:
# WATCH_GROUPS="Group A,Group B" sudo -E ./graylog-preset.py --only alert
_WATCH = ["Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators",
          "Account Operators", "Backup Operators", "Server Operators", "DnsAdmins",
          "Group Policy Creator Owners", "Key Admins", "Enterprise Key Admins",
          "Cert Publishers", "Protected Users", "Remote Desktop Users",
          "DHCP Administrators"]
_WATCH += cfg_list("WATCH_GROUPS")      # your own admin groups
PRIV_GROUPS = " OR ".join(f'"{g}"' for g in dict.fromkeys(_WATCH))
MIN = 60_000

EXTRA_ALERTS = [
    # title, description, query, group_by, fire when count() > n,
    # window ms, every ms, grace ms, priority (1 low .. 3 high)
    ("Kerberos Pre-auth Failures - DCs",
     "Bad passwords seen by Kerberos (4771) on the DCs - most failed logons land here, not in 4625",
     f"EventID:4771 AND {SEC} AND {DCS} AND NOT TargetUserName:/.*\\$/",
     ["TargetUserName"], 5, 5 * MIN, 5 * MIN, 15 * MIN, 2),
    ("Account Locked Out",
     "An account was locked out (4740)",
     f"EventID:4740 AND {SEC}", ["TargetUserName"], 0, 5 * MIN, 5 * MIN, 30 * MIN, 2),
    # every add AND remove, every time: checked each minute, no grace period
    ("Privileged Group Membership Changed",
     "A member was ADDED to or REMOVED from Domain Admins or another watched admin group "
     "(added 4728/4732/4756, removed 4729/4733/4757)",
     f"EventID:(4728 OR 4729 OR 4732 OR 4733 OR 4756 OR 4757) AND {SEC} AND TargetUserName:({PRIV_GROUPS})",
     ["TargetUserName"], 0, MIN, MIN, 0, 3),
    ("Event Log Cleared",
     "A Windows event log was cleared (1102 Security, 104 System)",
     LOG_CLEARED, ["source"], 0, 5 * MIN, 5 * MIN, 0, 3),
    ("New Service Installed on a DC",
     "A service was installed on a domain controller (7045)",
     f"EventID:7045 AND {SCM} AND {DCS}", ["source"], 0, 5 * MIN, 5 * MIN, 0, 2),
    ("User Account Created or Deleted",
     "A user account was created (4720) or deleted (4726)",
     f"EventID:(4720 OR 4726) AND {SEC}", ["TargetUserName"], 0, 5 * MIN, 5 * MIN, 0, 1),
    ("Firewall Admin Login Failed",
     "A login to the FortiGate admin console failed",
     'source:firewall* AND fortigate_logdesc:"Admin login failed"',
     ["srcip"], 0, 5 * MIN, 5 * MIN, 15 * MIN, 3),
    ("VPN Login Failures",
     "Repeated failed SSL VPN logins for one user (password spraying)",
     'source:firewall* AND action:"ssl-login-fail"',
     ["fortigate_user"], 5, 10 * MIN, 5 * MIN, 30 * MIN, 2),
]

# ------------------------------------------------- logons to chosen servers
#
# One email per logon to the servers listed here: console, RDP, unlock and
# cached logons that succeed, and every failed attempt (including failed RDP
# with NLA, which Windows logs as a network logon). Edit the list to add
# servers - names as they appear in Graylog's "source", without the domain.
# Set LOGON_SERVERS in nirikshak.conf (default: the domain controllers).

LOGON_SERVERS = [s.lower() for s in cfg_list("LOGON_SERVERS", ",".join(DC_HOSTS))]
LOGON_SRC = "source:(" + " OR ".join(f"{s}*" for s in LOGON_SERVERS) + ")"
# Window Manager / Font Driver Host logons at every boot, and computer
# accounts, are Windows itself - not people.
NOT_SYSTEM = ('NOT TargetUserName:/(.*\\$|DWM-[0-9]+|UMFD-[0-9]+)/ AND NOT TargetDomainName:'
              '("Window Manager" OR "Font Driver Host" OR "NT AUTHORITY")')
LOGON_OK_QUERY = (f"EventID:4624 AND {SEC} AND {LOGON_SRC} AND LogonType:(2 OR 7 OR 10 OR 11) "
                  f"AND {NOT_SYSTEM}")
LOGON_FAIL_QUERY = (f"EventID:4625 AND {SEC} AND {LOGON_SRC} AND LogonType:(2 OR 3 OR 7 OR 10 OR 11) "
                    f"AND {NOT_SYSTEM}")
LOGON_OK_TITLE = "Server Logon - Success"
LOGON_FAIL_TITLE = "Server Logon - FAILED"
LOGON_NOTIF_TITLE = f"{ORG} Server logon alerts"
LOGON_GROUP = ["source", "TargetUserName"]
LOGON_GRACE = 10 * 60_000          # same user on the same server: at most one email per 10 minutes
LOGON_SUBJECT = ("[Logon] ${event_definition_title}: "
                 "${event.group_by_fields.TargetUserName} on ${event.group_by_fields.source}")
LOGON_BODY = """${event_definition_title}

Server:    ${event.group_by_fields.source}
User:      ${event.group_by_fields.TargetUserName}
Window:    ${event.timerange_start} to ${event.timerange_end}

--- logons ---
${if backlog}${foreach backlog message}
Time         ${message.fields.EventTime}
Server       ${message.source}
Result       ${message.fields.EventID}  (4624 = success, 4625 = FAILED)
User         ${message.fields.TargetDomainName}\\${message.fields.TargetUserName}
From IP      ${message.fields.IpAddress}
From PC      ${message.fields.WorkstationName}
Logon type   ${message.fields.LogonType}
Reason       ${message.fields.Status} ${message.fields.SubStatus}

${end}${end}
Logon type:  2 console   7 unlock   10 RDP   11 cached   3 network (failed RDP with NLA shows as 3)
Reason:      0xC000006A wrong password   0xC0000064 no such account
             0xC0000234 locked out       0xC0000072 disabled

If you did not expect this logon, check the user and the source IP now.

${SIGNATURE}
"""

# ------------------------------------------------------- extra audit alerts
#
# Settings, each can be overridden from the environment for one run:
#   SERVICE_ACCOUNTS  exact service account logon names, comma separated
#                     (default: any name starting srv / svc / service / backup)
#   OFF_HOURS         "22-7" = logons from 22:00 to 06:59 (TIMEZONE) count as out of hours
#   ADMIN_SOURCES     IPs / subnets / PC names allowed to RDP to the DCs
#                     e.g. "10.0.60.0/24,10.0.0.5,ADMIN-PC1"; /8 /16 /24 subnets
#                     (empty = the "RDP to DC from Unknown Machine" alert is not created)
#   ADMIN_ACCOUNTS    accounts whose password reset by someone else is emailed

SERVICE_ACCOUNTS = cfg_list("SERVICE_ACCOUNTS")
SVC_MATCH = ("TargetUserName:(" + " OR ".join(f'"{a}"' for a in SERVICE_ACCOUNTS) + ")"
             if SERVICE_ACCOUNTS else
             "TargetUserName:/([sS][rR][vV]|[sS][vV][cC]|[sS]ervice|[bB]ackup).*/")
_oh = cfg("OFF_HOURS", "22-7").split("-")
_start, _end = int(_oh[0]), int(_oh[1])
OFF_HOURS = [h % 24 for h in range(_start, _end + 24 if _end <= _start else _end)]
ADMIN_SOURCES = cfg_list("ADMIN_SOURCES")
ADMIN_ACCOUNTS = cfg_list("ADMIN_ACCOUNTS", "Administrator")
INTERACTIVE = "LogonType:(2 OR 7 OR 10 OR 11)"

NEW_ALERTS = [
    ("Service Account Interactive Logon",
     "A service account was used to log on at a console or over RDP - service accounts "
     "should only run services and tasks",
     f"EventID:4624 AND {SEC} AND {INTERACTIVE} AND {SVC_MATCH} AND NOT TargetUserName:/.*\\$/",
     ["TargetUserName"], 0, MIN, MIN, 30 * MIN, 3),
    ("Audit Policy Changed",
     "Someone changed the Windows audit policy by hand (4719) - can be used to hide activity",
     f"EventID:4719 AND {SEC} AND NOT SubjectUserName:/.*\\$/",
     ["source"], 0, MIN, MIN, 0, 3),
    ("Out-of-Hours Server Logon",
     f"Logon to {', '.join(LOGON_SERVERS)} between {_start:02d}:00 and {_end:02d}:00 ({TIMEZONE})",
     f"EventID:4624 AND {SEC} AND {LOGON_SRC} AND {INTERACTIVE} AND {NOT_SYSTEM} "
     f"AND logon_hour:({' OR '.join(str(h) for h in OFF_HOURS)})",
     ["TargetUserName"], 0, 2 * MIN, MIN, 30 * MIN, 3),
    ("Group Policy Changed",
     "A Group Policy object was edited, created or deleted (5136/5137/5141)",
     f"EventID:(5136 OR 5137 OR 5141) AND {SEC} AND ObjectClass:groupPolicyContainer",
     ["SubjectUserName"], 0, 2 * MIN, MIN, 10 * MIN, 3),
    ("Admin Account Password Reset",
     "Someone reset the password of an admin or service account (4724)",
     f"EventID:4724 AND {SEC} AND (TargetUserName:(" +
     " OR ".join(f'"{a}"' for a in ADMIN_ACCOUNTS) + f") OR {SVC_MATCH})",
     ["TargetUserName"], 0, MIN, MIN, 0, 3),
]
def _cidr_to_wild(a):
    if "/" not in a:
        return a
    ip, bits = a.split("/")
    keep = {8: 1, 16: 2, 24: 3, 32: 4}.get(int(bits))
    if keep is None:
        raise SystemExit(f"ADMIN_SOURCES: only /8 /16 /24 /32 subnets are supported, got {a}")
    return ".".join(ip.split(".")[:keep] + (["*"] if keep < 4 else []))
ADMIN_SOURCES = [_cidr_to_wild(a) for a in ADMIN_SOURCES]
if ADMIN_SOURCES:
    _ok = " OR ".join(f'IpAddress:"{a}"' if "*" not in a and a[0].isdigit() else
                      (f"IpAddress:{a}" if a[0].isdigit() else f'WorkstationName:"{a}"')
                      for a in ADMIN_SOURCES)
    NEW_ALERTS.append(
        ("RDP to DC from Unknown Machine",
         "RDP logon to a domain controller from a machine not on the admin list",
         f"EventID:4624 AND {SEC} AND {DCS} AND LogonType:10 AND {NOT_SYSTEM} AND NOT ({_ok})",
         ["TargetUserName"], 0, 2 * MIN, MIN, 30 * MIN, 3))
EXTRA_ALERTS += NEW_ALERTS
# email footer: organisation / log server name
ALERT_BODY = ALERT_BODY.replace("${SIGNATURE}", SIGNATURE)
GENERIC_BODY = GENERIC_BODY.replace("${SIGNATURE}", SIGNATURE)
LOGON_BODY = LOGON_BODY.replace("${SIGNATURE}", SIGNATURE)

# --------------------------------------------------------------- dashboards
#
# Each widget: title, query, group ("time" or list of fields), visualization,
# and optionally series (default count()), sort and its own time range.

DAY, WEEK = 86_400, 604_800
FAILED_DC = f"EventID:(4625 OR 4771) AND {SEC} AND {DCS}"
FW = "source:firewall*"
# FortiGate WAN interfaces: "port16=ISP-A,port15=ISP-B" (interface=label)
WAN_LINKS = [tuple((x.split("=", 1) + [x])[:2]) for x in cfg_list("WAN_LINKS", "wan1=WAN1,wan2=WAN2")]
WAN_OUT = "fortigate_dstintf:(" + " OR ".join(p for p, _ in WAN_LINKS) + ")"   # traffic leaving via a WAN link
NET = "_exists_:net_facility"                         # parsed switch messages
ADMIN_IDS = (f"(EventID:(4720 OR 4722 OR 4725 OR 4726 OR 4724 OR 4728 OR 4732 OR 4756 OR 4698) AND {SEC})"
             f" OR {LOG_CLEARED} OR (EventID:7045 AND {SCM})")

def W(title, query, group, viz="table", series=("count()",), sort=None, range_s=None):
    return {"title": title, "query": query, "group": group, "viz": viz,
            "series": list(series), "sort": sort, "range": range_s}

DASHBOARDS = [
    {"title": f"{ORG} Security Overview", "range": DAY, "widgets": [
        W("Failed logons on DCs over time", ALERT_QUERY, "time", "bar"),
        W("Failed logons by username", ALERT_QUERY, ["TargetUserName"]),
        W("Failed logons by workstation", ALERT_QUERY, ["WorkstationName"]),
        W("Account lockouts (4740)", f"EventID:4740 AND {SEC}", ["TargetUserName"]),
        W("Messages by source", "*", ["source"]),
        W("Message volume over time", "*", "time", "bar"),
        W("Firewall messages over time", "source:firewall*", "time", "bar"),
        W("Windows events by Event ID", "_exists_:EventID", ["EventID"]),
    ]},
    {"title": f"{ORG} Logons & Accounts", "range": DAY, "widgets": [
        W("NTLM failures (4625) on DCs over time", f"EventID:4625 AND {SEC} AND {DCS}", "time", "bar"),
        W("Kerberos failures (4771) on DCs over time", f"EventID:4771 AND {SEC} AND {DCS}", "time", "bar"),
        W("Failed logons by account (4625 + 4771)",
          f"{FAILED_DC} AND NOT TargetUserName:/.*\\$/", ["TargetUserName"]),
        W("Failed logons by source IP", FAILED_DC, ["IpAddress"]),
        W("4625 failure reasons (SubStatus)", f"EventID:4625 AND {SEC} AND {DCS}", ["SubStatus"]),
        W("4771 failure codes (0x18 = bad password)", f"EventID:4771 AND {SEC} AND {DCS}", ["Status"]),
        W("Lockouts (4740)", f"EventID:4740 AND {SEC}", ["TargetUserName", "TargetDomainName"]),
        W("RDP logons (4624 type 10)", f"EventID:4624 AND LogonType:10 AND {SEC}",
          ["TargetUserName", "source"]),
        W("Computer accounts failing", f"{FAILED_DC} AND TargetUserName:/.*\\$/",
          ["TargetUserName"]),
    ]},
    {"title": f"{ORG} Admin & Audit Changes", "range": WEEK, "widgets": [
        W("Admin and audit changes over time", ADMIN_IDS, "time", "bar"),
        W("Accounts created / enabled / disabled / deleted",
          f"EventID:(4720 OR 4722 OR 4725 OR 4726) AND {SEC}",
          ["EventID", "TargetUserName", "SubjectUserName"]),
        W("Group members added (4728/4732/4756)", f"EventID:(4728 OR 4732 OR 4756) AND {SEC}",
          ["TargetUserName", "MemberName", "SubjectUserName"]),
        W("Password resets by admins (4724)", f"EventID:4724 AND {SEC}",
          ["TargetUserName", "SubjectUserName"]),
        W("Event logs cleared (1102/104)", LOG_CLEARED,
          ["source", "SubjectUserName"]),
        W("New services installed (7045)", f"EventID:7045 AND {SCM}",
          ["source", "ServiceName", "ImagePath"]),
        W("Scheduled tasks created (4698)", f"EventID:4698 AND {SEC}",
          ["source", "TaskName", "SubjectUserName"]),
    ]},
    {"title": f"{ORG} Firewall", "range": DAY, "widgets": [
        W("Denied traffic over time", "source:firewall* AND action:deny", "time", "bar"),
        W("Top denied sources", "source:firewall* AND action:deny", ["srcip"]),
        W("Top denied destination ports", "source:firewall* AND action:deny",
          ["dstport", "service"]),
        W("Top talkers (bytes sent)", "source:firewall* AND fortigate_type:traffic",
          ["srcip"], series=("sum(fortigate_sentbyte)", "sum(fortigate_rcvdbyte)")),
        W("VPN events", "source:firewall* AND fortigate_subtype:vpn",
          ["fortigate_user", "action", "fortigate_remip"]),
        W("IPS / antivirus detections", "source:firewall* AND fortigate_type:utm",
          ["fortigate_subtype", "fortigate_attack", "srcip"]),
        W("Firewall admin logins", "source:firewall* AND fortigate_logdesc:/Admin log.*/",
          ["fortigate_user", "fortigate_logdesc", "srcip"]),
    ]},
    {"title": f"{ORG} Windows Fleet Health", "range": WEEK, "widgets": [
        W("Windows errors over time", "Severity:ERROR", "time", "bar"),
        W("Unexpected shutdowns (41/6008)",
          '(EventID:41 AND SourceName:"Microsoft-Windows-Kernel-Power") OR (EventID:6008 AND SourceName:EventLog)',
          ["source"]),
        W("Planned restarts (1074)", "EventID:1074 AND SourceName:User32", ["source"]),
        W("Disk and file-system errors", 'EventID:(7 OR 153 OR 55) AND SourceName:(disk OR Ntfs OR "Microsoft-Windows-Ntfs")',
          ["source", "SourceName", "EventID"]),
        W("Service crashes (7031/7034)", f"EventID:(7031 OR 7034) AND {SCM}", ["source"]),
        W("Windows Update install failures", 'EventID:20 AND SourceName:"Microsoft-Windows-WindowsUpdateClient"',
          ["source"]),
        W("Hosts with the most errors", "Severity:ERROR", ["source"]),
    ]},
    {"title": f"{ORG} Logging Health", "range": DAY, "widgets": [
        W("Message volume over time", "*", "time", "bar"),
        W("Messages by host (24h)", "*", ["source"]),
        W("Last seen per host (7 days, quietest first)", "*", ["source"],
          series=("latest(timestamp)", "count()"),
          sort=("latest(timestamp)", "Ascending"), range_s=WEEK),
        W("Windows messages that failed to parse", "SourceModuleType AND NOT _exists_:EventID",
          ["source"]),
        W("Failed-logon alert matches over time", ALERT_QUERY, "time", "bar"),
    ]},
    {"title": f"{ORG} Firewall - WAN & SD-WAN", "range": DAY, "widgets": [
        W("WAN traffic over time", f"{FW} AND fortigate_type:traffic AND {WAN_OUT}", "time", "bar"),
        W("Traffic volume by WAN link (" + ", ".join(f"{p} {n}" for p, n in WAN_LINKS) + ")",
          f"{FW} AND fortigate_type:traffic AND {WAN_OUT}", ["fortigate_dstintf"],
          series=("sum(fortigate_rcvdbyte)", "sum(fortigate_sentbyte)")),
        W("SD-WAN events over time", f"{FW} AND fortigate_subtype:sdwan", "time", "bar"),
        W("SD-WAN link and SLA events", f"{FW} AND fortigate_subtype:sdwan",
          ["fortigate_interface", "fortigate_healthcheck", "fortigate_logdesc"]),
        W("Top internal hosts by bytes", f"{FW} AND fortigate_type:traffic AND {WAN_OUT}",
          ["srcip"], series=("sum(fortigate_rcvdbyte)", "sum(fortigate_sentbyte)")),
        W("Top applications by bytes", f"{FW} AND fortigate_type:traffic AND _exists_:fortigate_app",
          ["fortigate_app"], series=("sum(fortigate_rcvdbyte)", "count()")),
        W("Traffic by internal interface / VLAN", f"{FW} AND fortigate_type:traffic",
          ["fortigate_srcintf"], series=("sum(fortigate_sentbyte)", "count()")),
        W("Top destination countries", f"{FW} AND fortigate_type:traffic AND {WAN_OUT}",
          ["fortigate_dstcountry"]),
    ]},
    {"title": f"{ORG} Firewall - Remote Access", "range": WEEK, "widgets": [
        W("VPN events over time", f"{FW} AND fortigate_subtype:vpn", "time", "bar"),
        W("VPN tunnels up / down by user",
          f"{FW} AND fortigate_subtype:vpn AND action:(tunnel-up OR tunnel-down)",
          ["fortigate_user", "action", "fortigate_tunneltype"]),
        W("VPN logins by user and remote IP",
          f"{FW} AND fortigate_subtype:vpn AND action:tunnel-up",
          ["fortigate_user", "fortigate_remip"]),
        W("Failed VPN logins",
          f'{FW} AND fortigate_subtype:vpn AND (action:"ssl-login-fail" OR fortigate_status:(failure OR negotiate_error))',
          ["fortigate_user", "fortigate_remip", "fortigate_reason"]),
        W("VPN client addresses (10.20.20.x pool)",
          f"{FW} AND fortigate_subtype:vpn AND _exists_:fortigate_tunnelip",
          ["fortigate_user", "fortigate_tunnelip"]),
        W("ZTNA access (ports 444 / 8444)",
          f"{FW} AND (fortigate_subtype:ztna OR (fortigate_type:traffic AND dstport:(444 OR 8444)))",
          ["srcip", "fortigate_srccountry", "action"]),
        W("ZTNA access by country", f"{FW} AND fortigate_type:traffic AND dstport:(444 OR 8444)",
          ["fortigate_srccountry"]),
    ]},
    {"title": f"{ORG} Firewall - Threats & Admin", "range": WEEK, "widgets": [
        W("Threat events over time", f"{FW} AND fortigate_type:utm", "time", "bar"),
        W("IPS attacks", f"{FW} AND fortigate_subtype:ips",
          ["fortigate_attack", "fortigate_severity", "action"]),
        W("IPS attack sources", f"{FW} AND fortigate_subtype:ips", ["srcip", "fortigate_srccountry"]),
        W("Antivirus detections", f"{FW} AND fortigate_subtype:virus",
          ["fortigate_virus", "srcip", "action"]),
        W("Web filter blocks by category", f"{FW} AND fortigate_subtype:webfilter AND action:blocked",
          ["fortigate_catdesc"]),
        W("Blocked websites", f"{FW} AND fortigate_subtype:webfilter AND action:blocked",
          ["fortigate_hostname", "srcip"]),
        W("Blocked applications", f'{FW} AND fortigate_subtype:"app-ctrl" AND action:block',
          ["fortigate_app", "srcip"]),
        W("Top blocked external sources",
          f"{FW} AND fortigate_type:traffic AND action:deny AND fortigate_srcintf:(port15 OR port16)",
          ["srcip", "fortigate_srccountry"]),
        W("Firewall admin logins", f"{FW} AND fortigate_logdesc:/Admin log.*/",
          ["fortigate_user", "fortigate_logdesc", "srcip"]),
        W("Firewall config changes", f"{FW} AND _exists_:fortigate_cfgpath",
          ["fortigate_user", "fortigate_cfgpath", "action"]),
    ]},
    {"title": f"{ORG} Network - Switches", "range": DAY, "widgets": [
        W("Link down events over time", "net_state:down AND _exists_:net_interface", "time", "bar"),
        W("Messages by switch and severity (0 = worst)", NET, ["source", "net_severity"]),
        W("Errors and critical events (severity 0-3)", "net_severity:[0 TO 3]",
          ["source", "net_event"]),
        W("Port flaps (link down by port)", "net_state:down AND _exists_:net_interface",
          ["source", "net_interface"]),
        W("Core uplinks (Eth1/49, Eth1/50, Arista Et4/1)",
          'net_interface:("Ethernet1/49" OR "Ethernet1/50" OR "Ethernet4/1")',
          ["source", "net_interface", "net_state"]),
        W("MLAG and VRRP (core)", "net_facility:(MLAG OR VRRP)", ["source", "net_event"]),
        W("Spanning tree", "net_facility:(STP OR SPANTREE)",
          ["source", "net_event", "net_interface"]),
        W("DHCP snooping (rogue DHCP)", "net_facility:/.*DHCP.*/",
          ["source", "net_event", "net_interface"]),
        W("Error-disabled ports", "net_mnemonic:/.*(ERROR_DISABLED|ERRDISABLE).*/",
          ["source", "net_interface"]),
        W("Hardware: power, fan, temperature",
          "net_facility:/.*(PLATFORM|ENVMON|POWER|FAN|TEMP|THERM|PFMA).*/",
          ["source", "net_event"]),
        W("Config changes and logins",
          "net_mnemonic:/.*CONFIG_I.*/ OR net_facility:(AAA OR AUTHPRIV OR SECURITY)",
          ["source", "net_user", "net_event"]),
        W("Last seen per switch (7 days, quietest first)", NET, ["source"],
          series=("latest(timestamp)", "count()"),
          sort=("latest(timestamp)", "Ascending"), range_s=WEEK),
    ]},
]

# ================================================================== output

TTY = sys.stdout.isatty()
def _c(code, s): return f"\033[{code}m{s}\033[0m" if TTY else s
def ok(m):   print(f"{_c('32', '  OK  ')} {m}")
def warn(m): print(f"{_c('33', ' WARN ')} {m}"); WARNINGS.append(m)
def bad(m):  print(f"{_c('31', ' FAIL ')} {m}"); FAILURES.append(m)
def info(m): print(f"{_c('34', '  ..  ')} {m}")
def head(m): print(f"\n{_c('1', '== ' + m + ' ==')}")

WARNINGS, FAILURES = [], []
DRY = False
GL_PASS = ""
RESTORED = {}      # secrets restored by the config stage

class Fatal(Exception):
    pass

# ===================================================================== HTTP

def _request(url, method, body, headers, insecure=False, timeout=60):
    data = None
    if body is not None:
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, method=method)
    for k, v in headers.items():
        req.add_header(k, v)
    ctx = ssl._create_unverified_context() if insecure else None
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            raw = r.read().decode(errors="replace")
            return r.status, raw
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")
    except urllib.error.URLError as e:
        return 0, str(e.reason)


def _json(raw):
    try:
        return json.loads(raw) if raw and raw.strip() else {}
    except json.JSONDecodeError:
        return {"_raw": raw}


def gl(method, path, body=None, allow=(200, 201, 202, 204)):
    """Graylog REST call. Writes are skipped under --dry-run."""
    if DRY and method != "GET":
        info(f"[dry-run] {method} {path}")
        return {}
    auth = base64.b64encode(f"{GL_USER}:{GL_PASS}".encode()).decode()
    code, raw = _request(GL_URL + path, method, body, {
        "Authorization": "Basic " + auth,
        "Content-Type": "application/json",
        "Accept": "application/json",
        "X-Requested-By": "graylog-preset",
    })
    if code not in allow:
        raise Fatal(f"{method} {path} -> HTTP {code}: {raw[:300]}")
    return _json(raw)


def gl_create(path, body):
    """POST a new entity. Graylog 7 wants {"entity": ...} for shareable
    entities ("entity cannot be null"); older builds take the bare object."""
    try:
        r = gl("POST", path, {"entity": body})
    except Fatal as e:
        if 'Unrecognized field "entity"' in str(e) or "UnrecognizedPropertyException" in str(e):
            r = gl("POST", path, body)
        else:
            raise
    if isinstance(r, dict) and not r.get("id") and isinstance(r.get("entity"), dict):
        return r["entity"]
    return r


def gl_list(path, *keys):
    body = gl("GET", path)
    if isinstance(body, list):
        return body
    for k in keys:
        if isinstance(body.get(k), list):
            return body[k]
    return []


def conf_value(path, key):
    try:
        text = open(path).read()
    except OSError:
        return None
    m = re.search(rf"^[ \t]*{re.escape(key)}[ \t]*=[ \t]*(\S[^\n]*?)[ \t]*$", text, re.M)
    return m.group(1) if m else None


def os_token():
    """The token Graylog itself uses for the datanode's OpenSearch."""
    secret = RESTORED.get("password_secret") or conf_value(SERVER_CONF, "password_secret")
    if not secret:
        raise Fatal("password_secret is blank - run the config stage first")
    b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
    now = int(time.time())
    head_ = b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    body_ = b64(json.dumps({"sub": "admin", "iss": "graylog", "os_roles": "admin",
                            "iat": now, "nbf": now, "exp": now + 300}).encode())
    sig = hmac.new(secret.encode(), f"{head_}.{body_}".encode(), hashlib.sha256)
    return f"{head_}.{body_}.{b64(sig.digest())}"


def osq(method, path, body=None, allow=(200,)):
    """OpenSearch call through the datanode token. Writes skipped in dry-run."""
    if DRY and method != "GET":
        info(f"[dry-run] OpenSearch {method} {path}")
        return {}
    code, raw = _request(OS_URL + path, method, body, {
        "Authorization": "Bearer " + os_token(),
        "Content-Type": "application/json",
    }, insecure=True)
    if code not in allow:
        raise Fatal(f"OpenSearch {method} {path} -> HTTP {code}: {raw[:300]}")
    return _json(raw)


def run(cmd, check=False):
    if DRY:
        info(f"[dry-run] {' '.join(cmd)}")
        return 0, ""
    p = subprocess.run(cmd, capture_output=True, text=True)
    if check and p.returncode != 0:
        raise Fatal(f"{' '.join(cmd)} failed: {(p.stderr or p.stdout).strip()[:300]}")
    return p.returncode, (p.stdout + p.stderr).strip()


def wait_for_api(seconds=240):
    info("waiting for the Graylog API ...")
    deadline = time.time() + seconds
    while time.time() < deadline:
        code, _ = _request(GL_URL + "/system/lbstatus", "GET", None, {})
        if code == 200:
            ok("Graylog API is up")
            return True
        time.sleep(5)
    bad("Graylog API did not come back - check: journalctl -u graylog-server -n 50")
    return False


def disk_pct(path=OS_MOUNT):
    du = shutil.disk_usage(path)
    return du.used * 100.0 / du.total, du.total / 1e9

# =========================================================== stage: config

def set_conf_key(lines, key, value):
    """Set key = value: reuse the first (possibly commented) line, drop dupes."""
    pat = re.compile(rf"^\s*#?\s*{re.escape(key)}\s*=")
    live = re.compile(rf"^\s*{re.escape(key)}\s*=")
    idx = [i for i, l in enumerate(lines) if pat.match(l)]
    wanted = f"{key} = {value}"
    if not idx:
        lines.append(wanted)
        return True
    live_idx = [i for i in idx if live.match(lines[i])]
    target = live_idx[0] if live_idx else idx[0]
    changed = lines[target] != wanted
    lines[target] = wanted
    for i in sorted((i for i in live_idx if i != target), reverse=True):
        del lines[i]
        changed = True
    return changed


def stage_config():
    head("config: server.conf")
    text = open(SERVER_CONF).read()
    lines = text.splitlines()
    changed = []

    for key in REQUIRED_SECRETS:
        if conf_value(SERVER_CONF, key):
            ok(f"{key} is set")
            continue
        # A blank secret is what crash-looped Graylog on 28 Oct. It cannot be
        # regenerated (user passwords are hashed with it), only restored.
        donor = None
        for cand in sorted(glob.glob(SERVER_CONF + ".*")):
            if conf_value(cand, key):
                donor = cand
                break
        if not donor:
            raise Fatal(f"{key} is blank and no backup copy has it - "
                        "restore it by hand before continuing")
        RESTORED[key] = conf_value(donor, key)
        set_conf_key(lines, key, RESTORED[key])
        changed.append(key)
        warn(f"{key} was blank - restored from {donor}")

    for key, value in SERVER_SETTINGS.items():
        if set_conf_key(lines, key, value):
            changed.append(key)
            info(f"set {key} = {value}")

    srv = RESTORED.get("password_secret") or conf_value(SERVER_CONF, "password_secret")
    dn = conf_value(DATANODE_CONF, "password_secret")
    if dn and srv and dn != srv:
        bad("server and datanode password_secret differ - Graylog cannot "
            "talk to OpenSearch; they must be identical")

    if not changed:
        ok("server.conf already matches the preset")
        return
    if DRY:
        info(f"[dry-run] would update: {', '.join(changed)} and restart graylog-server")
        return
    backup = f"{SERVER_CONF}.preset-{time.strftime('%Y%m%d-%H%M%S')}"
    shutil.copy2(SERVER_CONF, backup)
    with open(SERVER_CONF, "w") as f:
        f.write("\n".join(lines) + "\n")
    ok(f"server.conf updated ({len(changed)} settings), backup {backup}")
    run(["systemctl", "restart", "graylog-server"], check=True)
    if not wait_for_api():
        raise Fatal("Graylog did not restart cleanly")

# ======================================================= stage: opensearch

def stage_opensearch():
    head("opensearch: health and blocks")
    health = osq("GET", "/_cluster/health")
    status = health.get("status", "?")
    (ok if status == "green" else warn)(f"cluster status {status}, "
                                        f"{health.get('unassigned_shards', '?')} unassigned shards")

    pct, total = disk_pct()
    (ok if pct < GUARD_HIGH else warn)(f"{OS_MOUNT}: {pct:.0f}% of {total:.0f} GB used")
    if pct >= 90:
        warn("disk is above OpenSearch's 90% watermark - blocks would come straight "
             "back; the guard stage frees space")

    pattern = f"{INDEX_PREFIX}_*,gl-*"
    settings = osq("GET", f"/{pattern}/_settings/index.blocks.read_only_allow_delete")
    blocked = sorted(i for i, v in settings.items() if v.get("settings"))
    if blocked and pct < 90:
        osq("PUT", f"/{','.join(blocked)}/_settings",
            {"index.blocks.read_only_allow_delete": None})
        ok(f"cleared read-only block on {len(blocked)} indices")
    elif blocked:
        warn(f"{len(blocked)} indices read-only; left in place until disk < 90%")
    else:
        ok("no read-only index blocks")

    cs = osq("GET", "/_cluster/settings?flat_settings=true")
    for scope in ("persistent", "transient"):
        if cs.get(scope, {}).get("cluster.blocks.create_index") == "true":
            osq("PUT", "/_cluster/settings",
                {scope: {"cluster.blocks.create_index": None}})
            ok(f"cleared cluster create-index block ({scope})")
            break
    else:
        ok("index creation allowed")

# ======================================================== stage: retention

def default_index_set():
    for s in gl_list("/system/indices/index_sets?per_page=200", "index_sets"):
        if s.get("index_prefix") == INDEX_PREFIX:
            return s
    raise Fatal(f"no index set with prefix '{INDEX_PREFIX}'")


UPDATABLE_INDEX_SET_KEYS = (
    "title", "description", "writable", "shards", "replicas",
    "rotation_strategy_class", "rotation_strategy",
    "retention_strategy_class", "retention_strategy",
    "index_analyzer", "index_optimization_max_num_segments",
    "index_optimization_disabled", "field_type_refresh_interval",
    "field_type_profile", "data_tiering", "use_legacy_rotation",
)


def stage_retention(days):
    head(f"retention: {days} days")
    s = default_index_set()
    sid = s["id"]

    # how much a day costs, from the indices that exist
    sizes = []
    data = gl("GET", "/system/indexer/indices?include_closed=false")
    for i in data.get("all", {}).get("indices", []):
        if i.get("index_name", "").startswith(INDEX_PREFIX + "_"):
            sizes.append(i["primary_shards"]["store_size_bytes"] / 1e9)
    if sizes:
        per_day = sum(sizes) / len(sizes)
        _, total = disk_pct()
        need = per_day * days
        info(f"{len(sizes)} indices, about {per_day:.1f} GB per daily index")
        if need > total * GUARD_HIGH / 100:
            warn(f"{days} days needs ~{need:.0f} GB but {OS_MOUNT} is {total:.0f} GB - "
                 f"the disk guard will cap it at about "
                 f"{int(total * GUARD_HIGH / 100 / per_day)} days until the disk grows")

    desired = dict(s)
    if s.get("use_legacy_rotation") is False or s.get("data_tiering"):
        desired["data_tiering"] = {"type": "hot_only",
                                   "index_lifetime_min": f"P{max(1, days - 10)}D",
                                   "index_lifetime_max": f"P{days}D"}
        current = s.get("data_tiering") or {}
        same = (current.get("index_lifetime_max") == f"P{days}D"
                and current.get("index_lifetime_min") == f"P{max(1, days - 10)}D")
    else:
        desired["retention_strategy"] = dict(s.get("retention_strategy") or {})
        desired["retention_strategy"]["max_number_of_indices"] = days
        same = (s.get("retention_strategy") or {}).get("max_number_of_indices") == days
    if same:
        ok("retention already set")
        return

    try:
        gl("PUT", f"/system/indices/index_sets/{sid}", desired)
    except Fatal:
        # older/newer builds reject read-only fields in the body
        slim = {k: desired[k] for k in UPDATABLE_INDEX_SET_KEYS if k in desired}
        slim["id"] = sid
        gl("PUT", f"/system/indices/index_sets/{sid}", slim)
    ok(f"index set '{s.get('title')}' keeps {days} days")

# ============================================================ stage: guard

GUARD_SCRIPT = r'''#!/usr/bin/env python3
# graylog-disk-guard - installed by graylog-preset.py
# Keeps the OpenSearch disk below the watermark that blocks indexing:
# deletes the oldest Graylog message index while usage >= HIGH, then
# clears any read-only / create-index block once there is room again.
import base64, hashlib, hmac, json, re, shutil, ssl, time, urllib.request, urllib.error

HIGH, LOW, MIN_KEEP = @HIGH@, @LOW@, @MIN_KEEP@
MOUNT  = "@MOUNT@"
PREFIX = "@PREFIX@"
CONF   = "@CONF@"
URL    = "https://127.0.0.1:9200"

def log(m): print("graylog-disk-guard: " + m, flush=True)

def token():
    s = re.search(r"^[ \t]*password_secret[ \t]*=[ \t]*(\S+)", open(CONF).read(), re.M).group(1)
    b = lambda x: base64.urlsafe_b64encode(x).rstrip(b"=").decode()
    n = int(time.time())
    h = b(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    p = b(json.dumps({"sub": "admin", "iss": "graylog", "os_roles": "admin",
                      "iat": n, "nbf": n, "exp": n + 300}).encode())
    return h + "." + p + "." + b(hmac.new(s.encode(), (h + "." + p).encode(), hashlib.sha256).digest())

def q(method, path, body=None):
    r = urllib.request.Request(URL + path, method=method,
                               data=json.dumps(body).encode() if body is not None else None)
    r.add_header("Authorization", "Bearer " + token())
    r.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(r, context=ssl._create_unverified_context(), timeout=60) as x:
        raw = x.read().decode()
    return json.loads(raw) if raw.strip() else {}

def pct():
    d = shutil.disk_usage(MOUNT)
    return d.used * 100.0 / d.total

def main():
    used = pct()
    if used >= HIGH:
        rows = q("GET", "/_cat/indices/" + PREFIX + "_*?format=json&h=index,creation.date&s=creation.date")
        write = set(q("GET", "/_alias/" + PREFIX + "_deflector").keys())
        old = [r["index"] for r in rows if r["index"] not in write]
        while used >= LOW and len(old) + len(write) > MIN_KEEP and old:
            victim = old.pop(0)
            q("DELETE", "/" + victim)
            time.sleep(10)
            log("disk %.0f%% - deleted oldest index %s, now %.0f%%" % (used, victim, pct()))
            used = pct()
        if used >= HIGH:
            log("disk still %.0f%% after deletions (MIN_KEEP=%d) - grow the disk" % (used, MIN_KEEP))
    if used < 90:
        s = q("GET", "/" + PREFIX + "_*,gl-*/_settings/index.blocks.read_only_allow_delete")
        blocked = [i for i, v in s.items() if v.get("settings")]
        if blocked:
            q("PUT", "/" + ",".join(blocked) + "/_settings",
              {"index.blocks.read_only_allow_delete": None})
            log("cleared read-only block on " + ", ".join(blocked))
        cs = q("GET", "/_cluster/settings?flat_settings=true")
        for scope in ("persistent", "transient"):
            if cs.get(scope, {}).get("cluster.blocks.create_index") == "true":
                q("PUT", "/_cluster/settings", {scope: {"cluster.blocks.create_index": None}})
                log("cleared cluster create-index block")

try:
    main()
except Exception as e:
    log("error: %s" % e)
    raise SystemExit(1)
'''

GUARD_SERVICE = """[Unit]
Description=Keep the Graylog OpenSearch disk below the blocking watermark
After=graylog-datanode.service

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 /usr/local/sbin/graylog-disk-guard
"""

GUARD_TIMER = """[Unit]
Description=Run graylog-disk-guard every 10 minutes

[Timer]
OnBootSec=5min
OnUnitActiveSec=10min
Persistent=true

[Install]
WantedBy=timers.target
"""


def write_file(path, content, mode=0o644):
    try:
        if open(path).read() == content:
            return False
    except OSError:
        pass
    if DRY:
        info(f"[dry-run] write {path}")
        return True
    with open(path, "w") as f:
        f.write(content)
    os.chmod(path, mode)
    return True


def stage_guard():
    head(f"guard: delete oldest index above {GUARD_HIGH}% disk")
    script = (GUARD_SCRIPT.replace("@HIGH@", str(GUARD_HIGH))
                          .replace("@LOW@", str(GUARD_LOW))
                          .replace("@MIN_KEEP@", str(GUARD_MIN_KEEP))
                          .replace("@MOUNT@", OS_MOUNT)
                          .replace("@PREFIX@", INDEX_PREFIX)
                          .replace("@CONF@", SERVER_CONF))
    changed = write_file("/usr/local/sbin/graylog-disk-guard", script, 0o700)
    changed |= write_file("/etc/systemd/system/graylog-disk-guard.service", GUARD_SERVICE)
    changed |= write_file("/etc/systemd/system/graylog-disk-guard.timer", GUARD_TIMER)
    if changed:
        run(["systemctl", "daemon-reload"], check=True)
    run(["systemctl", "enable", "--now", "graylog-disk-guard.timer"], check=True)
    code, out = run(["systemctl", "start", "graylog-disk-guard.service"])
    if code == 0:
        ok(f"guard installed and ran once (every 10 min; keeps >= {GUARD_MIN_KEEP} indices)")
    else:
        bad(f"guard run failed: {out[:200]} - see journalctl -u graylog-disk-guard")

# =========================================================== stage: inputs

def stage_inputs():
    head(f"inputs: rsyslog -> Graylog syslog on {SYSLOG_INPUT_PORT}")

    # 1. rsyslog is never changed by this script. An earlier version added
    #    global(maxMessageSize="64k"); on the original server that stopped the NAS
    #    archive writes (29 Oct). If that file is still present, remove it.
    path = os.path.join(RSYSLOG_DIR, "00-graylog-maxsize.conf")
    if os.path.exists(path):
        if DRY:
            info(f"[dry-run] remove {path} and restart rsyslog")
        else:
            os.remove(path)
            run(["systemctl", "restart", "rsyslog"], check=True)
        warn(f"removed {path} (it stopped the NAS archive) and restarted rsyslog")
    else:
        ok("rsyslog config left untouched")

    # 2. where does rsyslog hand messages to Graylog?
    fwd = []
    for f in sorted(glob.glob(os.path.join(RSYSLOG_DIR, "*.conf"))):
        for line in open(f):
            if str(SYSLOG_INPUT_PORT) in line and not line.lstrip().startswith("#"):
                fwd.append(f"{os.path.basename(f)}: {line.strip()[:110]}")
    for l in fwd:
        info(f"rsyslog forward  {l}")
    if not fwd:
        warn(f"no rsyslog rule mentions port {SYSLOG_INPUT_PORT} - Graylog may get nothing")

    # 3. Graylog input
    inputs = gl_list("/system/inputs", "inputs")
    have = [i for i in inputs
            if str(i.get("attributes", {}).get("port")) == str(SYSLOG_INPUT_PORT)
            and "syslog" in i.get("type", "").lower()]
    if have:
        for i in have:
            ok(f"input '{i.get('title')}' on {SYSLOG_INPUT_PORT} exists")
    else:
        gl("POST", "/system/inputs", {
            "title": f"Syslog UDP {SYSLOG_INPUT_PORT}",
            "type": "org.graylog2.inputs.syslog.udp.SyslogUDPInput",
            "global": True,
            "configuration": {
                "bind_address": "0.0.0.0", "port": SYSLOG_INPUT_PORT,
                "recv_buffer_size": 262144, "number_worker_threads": 4,
                "force_rdns": False, "allow_override_date": True,
                "store_full_message": True, "expand_structured_data": False,
                "timezone": TIMEZONE, "charset_name": "UTF-8",
            },
        })
        ok(f"created input 'Syslog UDP {SYSLOG_INPUT_PORT}'")

    states = gl("GET", "/system/inputstates").get("states", [])
    for s in states:
        title = s.get("message_input", {}).get("title", "?")
        (ok if s.get("state") == "RUNNING" else bad)(f"input '{title}' {s.get('state')}")

# ========================================================= stage: pipeline

# Rules this script may take over even though it did not create them: both
# were written earlier (repo graylog/pipeline-rules/) and are
# re-deployed here unchanged apart from additions.
ADOPTABLE_RULES = {RULE_WINDOWS, RULE_FGT}
MANAGED_DESC = "managed by graylog-preset.py"


def upsert_rule(title, source, rules):
    existing = next((r for r in rules if r.get("title") == title), None)
    body = {"title": title, "description": MANAGED_DESC, "source": source}
    if existing and existing.get("description") != MANAGED_DESC and title not in ADOPTABLE_RULES:
        bad(f"rule '{title}' exists and was not created by this script - left untouched")
        return False
    if existing:
        if existing.get("source", "").strip() == source.strip():
            ok(f"rule '{title}' up to date")
            return
        body["id"] = existing["id"]
        gl("PUT", f"/system/pipelines/rule/{existing['id']}", body)
        ok(f"rule '{title}' updated")
    else:
        gl("POST", "/system/pipelines/rule", body)
        ok(f"rule '{title}' created")


def strip_rules(source, drop):
    """Remove `rule "x";` lines for names in drop; drop stages left empty."""
    out, stage, stage_rules = [], None, []

    def flush():
        if stage is not None and stage_rules:
            out.append(stage)
            out.extend(stage_rules)

    for line in source.splitlines():
        s = line.strip()
        if s.startswith("stage "):
            flush()
            stage, stage_rules = line, []
        elif stage is not None and s == "end":
            flush()
            stage, stage_rules = None, []
            out.append(line)
        elif stage is not None:
            m = re.match(r'rule\s+"([^"]+)"', s)
            if not (m and m.group(1) in drop):
                stage_rules.append(line)
        else:
            out.append(line)
    return "\n".join(out)


def pipeline_rule_names(source):
    return re.findall(r'^\s*rule\s+"([^"]+)"', source, re.M)


def stage_pipeline():
    head("pipeline: Windows parsing")
    rules = gl_list("/system/pipelines/rule", "rules")
    upsert_rule(RULE_WINDOWS, windows_rule_source(), rules)
    upsert_rule(RULE_META, META_RULE_SOURCE, rules)
    upsert_rule(RULE_FGT, fortigate_rule_source(), rules)
    upsert_rule(RULE_NET, network_rule_source(), rules)
    upsert_rule(RULE_HOUR, HOUR_RULE_SOURCE, rules)
    rule_titles = {r.get("title") for r in gl_list("/system/pipelines/rule", "rules")}
    rule_titles |= set(MANAGED_RULES)

    pipelines = gl_list("/system/pipelines/pipeline", "pipelines")
    mine = next((p for p in pipelines if p.get("title") == PIPELINE), None)
    if mine:
        if mine.get("source", "").strip() != PIPELINE_SOURCE.strip():
            gl("PUT", f"/system/pipelines/pipeline/{mine['id']}",
               {"id": mine["id"], "title": PIPELINE, "description": "managed by graylog-preset.py",
                "source": PIPELINE_SOURCE})
            ok(f"pipeline '{PIPELINE}' updated")
        else:
            ok(f"pipeline '{PIPELINE}' up to date")
        pid = mine["id"]
    else:
        created = gl("POST", "/system/pipelines/pipeline",
                     {"title": PIPELINE, "description": "managed by graylog-preset.py",
                      "source": PIPELINE_SOURCE})
        pid = created.get("id", "dry-run")
        ok(f"pipeline '{PIPELINE}' created")

    # Other pipelines: stop them running our rules twice, and remove
    # references to rules that no longer exist (parse-ems-cloud etc.).
    for p in pipelines:
        if p.get("title") == PIPELINE:
            continue
        names = pipeline_rule_names(p.get("source", ""))
        drop = {n for n in names if n in MANAGED_RULES or n not in rule_titles}
        if not drop:
            continue
        new_src = strip_rules(p["source"], drop)
        if not pipeline_rule_names(new_src):
            warn(f"pipeline '{p['title']}' only had {sorted(drop)} - left as is; "
                 "disconnect or delete it in the UI")
            continue
        gl("PUT", f"/system/pipelines/pipeline/{p['id']}",
           {"id": p["id"], "title": p["title"], "description": p.get("description", ""),
            "source": new_src})
        ok(f"pipeline '{p['title']}': removed {sorted(drop)}")

    conns = gl_list("/system/pipelines/connections", "connections")
    current = next((c for c in conns if c.get("stream_id") == DEFAULT_STREAM), {})
    ids = list(current.get("pipeline_ids", []))
    if pid in ids:
        ok("pipeline connected to Default Stream")
    else:
        gl("POST", "/system/pipelines/connections/to_stream",
           {"stream_id": DEFAULT_STREAM, "pipeline_ids": ids + [pid]})
        ok("pipeline connected to Default Stream")

    cfg = gl("GET", "/system/messageprocessors/config")
    disabled = cfg.get("disabled_processors", [])
    if any("pipeline" in d.lower() for d in disabled):
        bad("the Pipeline Processor is DISABLED in System > Configurations > Message Processors")

# ============================================================ stage: alert

def definition_differs(cur, want):
    """True if the stored definition differs from the preset in anything that matters."""
    def pick(d):
        c = d.get("config") or {}
        ns = d.get("notification_settings") or {}
        try:
            threshold = float(c["conditions"]["expression"]["right"]["value"])
        except (KeyError, TypeError, ValueError):
            threshold = None
        return {
            "query": c.get("query"), "group_by": c.get("group_by"),
            "within": c.get("search_within_ms"), "every": c.get("execute_every_ms"),
            "threshold": threshold,
            "grace": ns.get("grace_period_ms"), "backlog": ns.get("backlog_size"),
            "notifications": sorted(x.get("notification_id") for x in d.get("notifications") or []),
            "summary": d.get("event_summary_template"),
        }
    return pick(cur) != pick(want)


def email_config(subject, body):
    return {
        "type": "email-notification-v1", "sender": ALERT_SENDER,
        "subject": subject, "reply_to": "",
        "body_template": body, "html_body_template": "",
        "user_recipients": [], "email_recipients": ALERT_TO,
        "cc_users": [], "cc_emails": [], "bcc_users": [], "bcc_emails": [],
        "time_zone": TIMEZONE, "single_email": False,
        "lookup_sender_email": False, "lookup_reply_to_email": False,
        "lookup_recipient_emails": False, "lookup_cc_emails": False,
        "lookup_bcc_emails": False,
    }


def upsert_notification(title, description, cfg, notifs):
    n = next((x for x in notifs if x.get("title", "").strip() == title.strip()), None)
    body = {"title": title, "description": description, "config": cfg}
    if n:
        nid = n["id"]
        cur = n.get("config") or {}
        keys = ("sender", "subject", "body_template", "email_recipients", "time_zone")
        if all(cur.get(k) == cfg[k] for k in keys):
            ok(f"email '{title.strip()}' up to date")
        else:
            body["id"] = nid
            body["title"] = n["title"]
            gl("PUT", f"/events/notifications/{nid}", body)
            ok(f"email '{title.strip()}' updated")
    else:
        nid = gl_create("/events/notifications", body).get("id", "dry-run")
        ok(f"email '{title.strip()}' created")
    return nid


def make_definition(title, description, query, group_by, threshold, window, every,
                    grace, priority, nid, summary, backlog=ALERT_BACKLOG):
    return {
        "title": title, "description": description,
        "priority": priority, "alert": True,
        "config": {
            "type": "aggregation-v1", "query": query,
            "query_parameters": [], "streams": [], "stream_categories": [],
            "filters": [], "group_by": list(group_by),
            "series": [{"id": "count-", "type": "count"}],
            "conditions": {"expression": {
                "expr": ">",
                "left": {"expr": "number-ref", "ref": "count-"},
                "right": {"expr": "number", "value": threshold}}},
            "search_within_ms": window, "execute_every_ms": every,
            "use_cron_scheduling": False, "cron_expression": None,
            "cron_timezone": None, "event_limit": 100,
        },
        "field_spec": {}, "key_spec": [],
        "notification_settings": {"grace_period_ms": grace, "backlog_size": backlog},
        "notifications": [{"notification_id": nid}],
        "storage": [{"type": "persist-to-streams-v1", "streams": [EVENTS_STREAM]}],
        "event_summary_template": summary,
    }


def upsert_definition(defn, listing):
    """Create/update one event definition. The scheduler job is rebuilt only
    when the definition changed: Graylog keeps the old job after an edit
    ("Not creating a second job definition"), and unscheduling also deletes
    queued email jobs ("Deleted 1 notification triggers")."""
    defs = listing.get("event_definitions") or listing.get("elements") or []
    d = next((x for x in defs if x.get("title") == defn["title"]), None)
    sched = ((listing.get("context") or {}).get("scheduler") or {}).get(d["id"]) if d else None
    if d and not definition_differs(d, defn):
        if sched is not None and not sched.get("is_scheduled"):
            gl("PUT", f"/events/definitions/{d['id']}/schedule")
            ok(f"alert '{defn['title']}' up to date (was unscheduled - scheduled it)")
        else:
            ok(f"alert '{defn['title']}' up to date")
        return d["id"]
    if d:
        did = d["id"]
        defn = dict(defn, id=did)
        gl("PUT", f"/events/definitions/{did}", defn)
        verb = "updated"
    else:
        did = gl_create("/events/definitions", defn).get("id", "dry-run")
        verb = "created"
    for action in ("unschedule", "schedule") if verb == "updated" else ("schedule",):
        try:
            gl("PUT", f"/events/definitions/{did}/{action}")
        except Fatal as e:
            if verb == "updated":
                warn(f"{defn['title']}: {action}: {str(e)[:150]}")
        time.sleep(1)
    ok(f"alert '{defn['title']}' {verb}")
    return did


def stage_alert(test_email):
    if not ALERT_TO:
        raise Fatal("ALERT_TO is empty - set the alert email recipients in "
                    "/etc/nirikshak/nirikshak.conf (ALERT_TO=you@example.com)")
    head("alerts")
    notifs = gl_list("/events/notifications?per_page=1000", "elements", "notifications")
    nid_logon = upsert_notification(NOTIF_TITLE, "Failed Windows logons on the DCs",
                                    email_config(ALERT_SUBJECT, ALERT_BODY), notifs)
    nid_generic = upsert_notification(GENERIC_NOTIF_TITLE, f"Shared email for the {ORG} security alerts",
                                      email_config(GENERIC_SUBJECT, GENERIC_BODY), notifs)

    listing = gl("GET", "/events/definitions?per_page=1000")
    # In the summary template the aggregation result is exposed as
    # ${source.*}; ${event.group_by_fields.*} renders empty there
    # (it does work in the email templates).
    upsert_definition(make_definition(
        ALERT_TITLE, "Failed logon attempts (EventID 4625) on DC01/DC02",
        ALERT_QUERY, ALERT_GROUP, ALERT_MIN, ALERT_WINDOW, ALERT_EVERY, ALERT_GRACE, 3,
        nid_logon,
        "${source.TargetUserName} - ${source.aggregation_value_count} failed logons on the DCs"),
        listing)

    for (title, desc, query, group, threshold, window, every, grace, prio) in EXTRA_ALERTS:
        summary = title + ": ${source.aggregation_key} (${source.aggregation_value_count})"
        upsert_definition(make_definition(title, desc, query, group, threshold, window,
                                          every, grace, prio, nid_generic, summary), listing)

    # logons to the chosen servers - every one, checked every minute
    nid_logon_srv = upsert_notification(LOGON_NOTIF_TITLE, "Logons to " + ", ".join(LOGON_SERVERS),
                                        email_config(LOGON_SUBJECT, LOGON_BODY), notifs)
    for title, query, prio, desc in (
            (LOGON_OK_TITLE, LOGON_OK_QUERY, 2,
             "Someone logged on (console, RDP, unlock, cached) to " + ", ".join(LOGON_SERVERS)),
            (LOGON_FAIL_TITLE, LOGON_FAIL_QUERY, 3,
             "A logon attempt failed on " + ", ".join(LOGON_SERVERS))):
        upsert_definition(make_definition(
            title, desc, query, LOGON_GROUP, 0, 2 * MIN, MIN, LOGON_GRACE, prio, nid_logon_srv,
            title + ": ${source.TargetUserName} on ${source.source} (${source.aggregation_value_count})",
            backlog=10), listing)
    info(f"logon alerts watch: {', '.join(LOGON_SERVERS)}")
    if not ADMIN_SOURCES:
        info('"RDP to DC from Unknown Machine" not created - set ADMIN_SOURCES (admin IPs / PC names)')

    info(f"{3 + len(EXTRA_ALERTS)} alerts, all emailing {', '.join(ALERT_TO)}")

    if test_email:
        for nid, label in ((nid_logon, "failed-logon"), (nid_generic, "security"),
                           (nid_logon_srv, "server-logon")):
            try:
                gl("POST", f"/events/notifications/{nid}/test")
                ok(f"test {label} email sent - check the inbox")
            except Fatal as e:
                bad(f"test {label} email failed: {str(e)[:250]}")

# ======================================================= stage: dashboards

def _uid():
    return str(uuid.uuid4())


def _series(fn):
    """'count()' -> ('count', None); 'sum(fortigate_sentbyte)' -> ('sum', 'fortigate_sentbyte')."""
    m = re.match(r"(\w+)\((.*)\)$", fn)
    kind, field = m.group(1), (m.group(2) or None)
    return kind, field


def build_dashboard(spec):
    qid = _uid()
    widgets, search_types, mapping, positions, titles = [], [], {}, {}, {}
    row, col = 1, 1
    for w in spec["widgets"]:
        wid, stid = _uid(), _uid()
        is_time = w["group"] == "time"
        if is_time:
            row_pivots = [{"fields": ["timestamp"], "type": "time",
                           "config": {"interval": {"type": "auto", "scaling": 1.0}}}]
            row_groups = [{"type": "time", "fields": ["timestamp"],
                           "interval": {"type": "auto", "scaling": 1.0}}]
        else:
            row_pivots = [{"fields": list(w["group"]), "type": "values", "config": {"limit": 15}}]
            row_groups = [{"type": "values", "fields": list(w["group"]), "limit": 15}]
        if is_time:
            sort = []
        else:
            field, direction = w["sort"] or (w["series"][0], "Descending")
            sort = [{"type": "series", "field": field, "direction": direction}]
        widget_series, st_series = [], []
        for fn in w["series"]:
            kind, field = _series(fn)
            label = {"count": "Count", "latest": "Last seen", "sum": "Total"}.get(kind, kind)
            if field and kind != "latest":
                label = f"{label} {field}"
            widget_series.append({"config": {"name": label}, "function": fn})
            st_series.append({"type": kind, "id": fn, "field": field})
        q = {"type": "elasticsearch", "query_string": w["query"]}
        tr = {"type": "relative", "range": w["range"]} if w["range"] else None
        widgets.append({
            "id": wid, "type": "aggregation", "filter": None, "filters": [],
            "timerange": tr, "query": q, "streams": [],
            "config": {"row_pivots": row_pivots, "column_pivots": [],
                       "series": widget_series, "sort": sort, "visualization": w["viz"],
                       "visualization_config": None, "formatting_settings": None,
                       "rollup": True, "event_annotation": False},
        })
        search_types.append({
            "id": stid, "type": "pivot", "name": "chart",
            "row_groups": row_groups, "column_groups": [],
            "series": st_series, "sort": sort, "rollup": True,
            "filter": None, "filters": [], "query": q, "timerange": tr, "streams": [],
        })
        mapping[wid] = [stid]
        titles[wid] = w["title"]
        # charts over time take a full row; tables sit two to a row
        if is_time:
            if col != 1:
                row, col = row + 4, 1
            positions[wid] = {"col": 1, "row": row, "height": 3, "width": 12}
            row += 3
        else:
            positions[wid] = {"col": col, "row": row, "height": 4, "width": 6}
            if col == 1:
                col = 7
            else:
                row, col = row + 4, 1

    search = {
        "id": secrets.token_hex(12),
        "queries": [{
            "id": qid,
            "query": {"type": "elasticsearch", "query_string": ""},
            "timerange": {"type": "relative", "range": spec["range"]},
            "filter": None, "filters": [],
            "search_types": search_types,
        }],
        "parameters": [],
    }
    view = {
        "type": "DASHBOARD", "title": spec["title"], "summary": "",
        "description": "Managed by graylog-preset.py - re-running the script recreates it",
        "search_id": search["id"], "properties": [], "requires": {},
        "state": {qid: {
            "selected_fields": None, "static_message_list_id": None,
            "titles": {"widget": titles, "tab": {"title": "Overview"}},
            "widgets": widgets, "widget_mapping": mapping, "positions": positions,
            "formatting": None, "display_mode_settings": {"positions": {}},
        }},
    }
    return search, view


def stage_dashboards():
    head(f"dashboards ({len(DASHBOARDS)})")
    existing = []
    for path in ("/dashboards?per_page=500", "/views?per_page=500"):
        try:
            existing = gl_list(path, "views", "elements", "dashboards")
            break
        except Fatal:
            continue
    by_title = {v.get("title"): v for v in existing}
    for spec in DASHBOARDS:
        search, view = build_dashboard(spec)
        cur = by_title.get(spec["title"])
        try:
            gl("POST", "/views/search", search)
            vid, verb = None, "created"
            if cur:
                # update in place so the dashboard keeps its URL
                try:
                    gl("PUT", f"/views/{cur['id']}", dict(view, id=cur["id"]))
                    vid, verb = cur["id"], "updated"
                except Fatal:
                    try:
                        gl("PUT", f"/views/{cur['id']}", {"entity": dict(view, id=cur["id"])})
                        vid, verb = cur["id"], "updated"
                    except Fatal:
                        gl("DELETE", f"/views/{cur['id']}")
                        verb = "recreated (new URL)"
            if not vid:
                created = gl_create("/views", view)
                vid = created.get("id") or (created.get("entity") or {}).get("id") or "dry-run"
            ok(f"{spec['title']:<32} {verb:<8} {len(spec['widgets'])} widgets  "
               f"http://{SERVER_IP}:9000/dashboards/{vid}")
        except Fatal as e:
            bad(f"dashboard '{spec['title']}' not created: {str(e)[:220]}")

# ============================================================ stage: check

def count(query, seconds):
    qs = urllib.parse.urlencode({"query": query, "range": seconds, "limit": 1})
    try:
        return gl("GET", f"/search/universal/relative?{qs}").get("total_results", 0)
    except Fatal:
        return None


def nas_last_line_age(path):
    """Seconds since the timestamp on the file's last line (inf if unreadable)."""
    import datetime
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            f.seek(max(0, f.tell() - 8192))
            lines = f.read().decode(errors="replace").splitlines()
        for line in reversed(lines):
            stamp = line.split(" ", 1)[0]
            try:
                ts = datetime.datetime.fromisoformat(stamp)
            except ValueError:
                continue
            if ts.tzinfo is None:
                ts = ts.astimezone()
            return time.time() - ts.timestamp()
    except OSError:
        pass
    return float("inf")


def stage_check():
    head("check: end to end")
    for unit in ("rsyslog", "graylog-server", "graylog-datanode", "mongod"):
        code, out = run(["systemctl", "is-active", unit]) if not DRY else (0, "active")
        (ok if out.strip() == "active" else bad)(f"{unit}: {out.strip() or 'unknown'}")

    # The NAS share is mounted cache=strict and rsyslog keeps the daily files
    # open, so a file's mtime can lag by many minutes. Read the timestamp on
    # each file's last line instead.
    today = sorted(glob.glob(f"/mnt/syslogs/*/{time.strftime('%Y-%m-%d')}.log"))
    fresh = [f for f in today if nas_last_line_age(f) < 600]
    (ok if fresh else bad)(f"NAS archive: {len(fresh)} of {len(today)} hosts logged "
                           f"in the last 10 minutes")

    sysinfo = gl("GET", "/system")
    ok(f"Graylog {sysinfo.get('version')}  lifecycle {sysinfo.get('lifecycle')}")
    if sysinfo.get("lifecycle") not in ("running", None):
        warn("lifecycle is not 'running' - Graylog is throttling or paused")

    n5 = count("*", 300)
    (ok if n5 else bad)(f"messages indexed in the last 5 minutes: {n5}")
    nw = count("EventID:*", 3600)
    (ok if nw else warn)(f"parsed Windows events in the last hour: {nw}")
    na = count(ALERT_QUERY, 86400)
    info(f"DC failed logons (alert query) in the last 24 hours: {na}")

    try:
        pct, total = disk_pct()
        (ok if pct < GUARD_HIGH else warn)(f"OpenSearch disk {pct:.0f}% of {total:.0f} GB")
    except OSError:
        pass

    code, out = run(["systemctl", "is-active", "graylog-disk-guard.timer"]) if not DRY else (0, "active")
    (ok if out.strip() == "active" else warn)(f"disk guard timer: {out.strip() or 'missing'}")

    # Graylog only reports a bad query when it runs it, so run them all.
    queries = {a[2] for a in EXTRA_ALERTS} | {ALERT_QUERY, LOGON_OK_QUERY, LOGON_FAIL_QUERY} | {
        w["query"] for d in DASHBOARDS for w in d["widgets"]}
    broken = []
    for q in sorted(queries):
        qs = urllib.parse.urlencode({"query": q, "range": 60, "limit": 1})
        try:
            gl("GET", f"/search/universal/relative?{qs}")
        except Fatal as e:
            broken.append((q, str(e)))
    if broken:
        for q, e in broken:
            bad(f"query rejected by Graylog: {q[:90]}  ({e[e.find('HTTP'):][:90]})")
    else:
        ok(f"all {len(queries)} alert and dashboard queries accepted by Graylog")

    nn = count(NET, 3600)
    (ok if nn else warn)(f"switch messages parsed by {RULE_NET} (1 h): {nn}"
                         + ("" if nn else " - paste a switch log line so the parser can be adjusted"))
    nf = count("source:firewall* AND _exists_:action", 300)
    (ok if nf else warn)(f"firewall messages parsed by parse-fortigate-kv (5 min): {nf}")

    body = gl("GET", "/events/definitions?per_page=1000")
    defs = body.get("event_definitions") or body.get("elements") or []
    sched_all = (body.get("context") or {}).get("scheduler") or {}
    info(f"logons to {', '.join(LOGON_SERVERS)} in the last 24 hours: "
         f"{count(LOGON_OK_QUERY, 86400)} successful, {count(LOGON_FAIL_QUERY, 86400)} failed")
    for title in [ALERT_TITLE] + [a[0] for a in EXTRA_ALERTS] + [LOGON_OK_TITLE, LOGON_FAIL_TITLE]:
        d = next((x for x in defs if x.get("title") == title), None)
        if not d:
            bad(f"alert missing: {title} - run --only alert")
            continue
        sched = sched_all.get(d["id"]) or {}
        fired, last = "?", ""
        # matched_at is not reliable in 7.1 list responses; read the events.
        try:
            r = osq("GET", f"/gl-events_*/_search?size=1&sort=timestamp:desc"
                           f"&q=event_definition_id:{d['id']}"
                           f"&filter_path=hits.total,hits.hits._source.timestamp")
            hits = r.get("hits") or {}
            fired = (hits.get("total") or {}).get("value", 0)
            last = ((hits.get("hits") or [{}])[0].get("_source") or {}).get("timestamp", "")
        except Fatal:
            pass
        healthy = d.get("state") == "ENABLED" and sched.get("is_scheduled", True)
        (ok if healthy else bad)(
            f"{title:<38} {d.get('state', '?'):<8} fired {fired:>4}"
            + (f"  last {last[:16]} UTC" if last else ""))

    for key in ("transport_email_enabled", "transport_email_hostname", "http_bind_address"):
        info(f"{key} = {conf_value(SERVER_CONF, key)}")

# ===================================================================== main

STAGES = ["config", "opensearch", "retention", "guard", "inputs",
          "pipeline", "alert", "dashboards", "check"]


def main():
    global DRY, GL_PASS
    ap = argparse.ArgumentParser(description="Reset Graylog to the nirikshak preset.")
    ap.add_argument("--only", help="comma-separated stages: " + ",".join(STAGES))
    ap.add_argument("--skip", help="comma-separated stages to skip")
    ap.add_argument("--dry-run", action="store_true", help="show what would change")
    ap.add_argument("--test-email", action="store_true", help="send a test alert email")
    ap.add_argument("--retention-days", type=int, default=RETENTION_DAYS)
    a = ap.parse_args()
    DRY = a.dry_run

    stages = a.only.split(",") if a.only else list(STAGES)
    if a.skip:
        stages = [s for s in stages if s not in a.skip.split(",")]
    unknown = [s for s in stages if s not in STAGES]
    if unknown:
        ap.error(f"unknown stage(s): {', '.join(unknown)}")

    if os.geteuid() != 0 and not DRY:
        print("run as root:  sudo -E python3 graylog-preset.py", file=sys.stderr)
        return 2

    GL_PASS = os.environ.get("GL_PASS") or getpass.getpass(f"Graylog password for {GL_USER}: ")

    print(f"graylog-preset  stages: {', '.join(stages)}" + ("   [DRY RUN]" if DRY else ""))

    actions = {
        "config":     stage_config,
        "opensearch": stage_opensearch,
        "retention":  lambda: stage_retention(a.retention_days),
        "guard":      stage_guard,
        "inputs":     stage_inputs,
        "pipeline":   stage_pipeline,
        "alert":      lambda: stage_alert(a.test_email),
        "dashboards": stage_dashboards,
        "check":      stage_check,
    }

    for s in stages:
        if s != "config":
            # make sure the API answers (and the password works) before API stages
            code, raw = _request(GL_URL + "/system", "GET", None, {
                "Authorization": "Basic " + base64.b64encode(
                    f"{GL_USER}:{GL_PASS}".encode()).decode(),
                "Accept": "application/json"})
            if code == 401:
                bad("Graylog rejected the admin password")
                break
            if code != 200:
                bad(f"Graylog API not reachable ({code}: {raw[:120]})")
                break
        try:
            actions[s]()
        except Fatal as e:
            bad(f"{s}: {e}")
            if s == "config":
                break
        except OSError as e:
            bad(f"{s}: {e}")

    print()
    if FAILURES:
        print(_c("31", f"{len(FAILURES)} problem(s):"))
        for f in FAILURES:
            print(f"   - {f}")
    if WARNINGS:
        print(_c("33", f"{len(WARNINGS)} warning(s):"))
        for w in WARNINGS:
            print(f"   - {w}")
    if not FAILURES:
        print(_c("32", "preset applied" + (" (dry run - nothing changed)" if DRY else "")))
    return 1 if FAILURES else 0


if __name__ == "__main__":
    sys.exit(main())
