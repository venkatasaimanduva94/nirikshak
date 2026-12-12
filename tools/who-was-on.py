#!/usr/bin/env python3
"""
who-was-on.py - who was logged on to a server around a given time,
from the NAS log archive (ARCHIVE_DIR/<host>/YYYY-MM-DD.log[.gz]).

    sudo python3 who-was-on.py dc01 "2026-01-31 22:10"
    sudo python3 who-was-on.py dc01 "2026-01-31 22:10" --minutes 60

Shows interactive / RDP / cached logons (4624 type 2, 7, 10, 11), admin-rights
logons (4672) and logoffs (4634/4647) within +/- --minutes (default 30) of the
time given, plus any group-membership events (4728/4729/...) if they exist.
Times are as the server wrote them (EventTime, local time).
"""
import argparse
import datetime as dt
import glob
import gzip
import json
import os
import sys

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


ARCHIVE = cfg("ARCHIVE_DIR", "/mnt/syslogs")
GROUP_IDS = {"4728": "ADDED to global group", "4729": "REMOVED from global group",
             "4732": "ADDED to local group", "4733": "REMOVED from local group",
             "4756": "ADDED to universal group", "4757": "REMOVED from universal group"}
LOGON_TYPES = {"2": "console", "7": "unlock", "10": "RDP", "11": "cached"}


def parse_event(line):
    a, b = line.find("{"), line.rfind("}")
    if a < 0 or b <= a:
        return None
    try:
        return json.loads(line[a:b + 1])
    except ValueError:
        return None


def event_time(ev):
    for key in ("EventTime", "EventReceivedTime"):
        v = str(ev.get(key) or "")
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
            try:
                return dt.datetime.strptime(v[:19], fmt)
            except ValueError:
                pass
    return None


def files_for(host, day):
    dirs = [d for d in glob.glob(os.path.join(ARCHIVE, "*")) if os.path.isdir(d)
            and os.path.basename(d).lower().startswith(host.lower())]
    if not dirs:
        sys.exit(f"no folder for '{host}' under {ARCHIVE} - try: ls {ARCHIVE}")
    out = []
    for d in dirs:
        for name in (f"{day:%Y-%m-%d}.log", f"{day:%Y-%m-%d}.log.gz"):
            p = os.path.join(d, name)
            if os.path.exists(p):
                out.append(p)
    return dirs, out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("host", help="server name as in the archive folder, e.g. dc01")
    ap.add_argument("when", help='"YYYY-MM-DD HH:MM" (server local time)')
    ap.add_argument("--minutes", type=int, default=30)
    a = ap.parse_args()
    t0 = dt.datetime.strptime(a.when, "%Y-%m-%d %H:%M")
    lo, hi = t0 - dt.timedelta(minutes=a.minutes), t0 + dt.timedelta(minutes=a.minutes)

    days = sorted({lo.date(), hi.date()})
    paths = []
    for d in days:
        dirs, p = files_for(a.host, d)
        paths += p
    if not paths:
        sys.exit(f"no archive file for {', '.join(map(str, days))} in {', '.join(dirs)}")

    rows = []
    for p in paths:
        opener = gzip.open if p.endswith(".gz") else open
        with opener(p, "rt", errors="replace") as f:
            for line in f:
                if '"EventID"' not in line:
                    continue
                ev = parse_event(line)
                if not ev:
                    continue
                eid = str(ev.get("EventID", ""))
                if eid not in ("4624", "4672", "4634", "4647") and eid not in GROUP_IDS:
                    continue
                t = event_time(ev)
                if not t or not (lo <= t <= hi):
                    continue
                user = f'{ev.get("TargetDomainName", "")}\\{ev.get("TargetUserName", "")}'
                if eid == "4624":
                    lt = str(ev.get("LogonType", ""))
                    if lt not in LOGON_TYPES or user.rstrip("\\").endswith("$"):
                        continue
                    what = f"LOGON {LOGON_TYPES[lt]}"
                    extra = f'from {ev.get("IpAddress", "-")} {ev.get("WorkstationName", "")}'
                elif eid == "4672":
                    user = f'{ev.get("SubjectDomainName", "")}\\{ev.get("SubjectUserName", "")}'
                    if user.endswith("$") or "SYSTEM" in user.upper():
                        continue
                    what, extra = "admin-rights logon", ""
                elif eid in ("4634", "4647"):
                    if user.rstrip("\\").endswith("$"):
                        continue
                    what, extra = "logoff", ""
                else:
                    what = f"GROUP {GROUP_IDS[eid]}"
                    extra = (f'group={ev.get("TargetUserName", "")} member={ev.get("MemberName", "")} '
                             f'by={ev.get("SubjectDomainName", "")}\\{ev.get("SubjectUserName", "")}')
                    user = ""
                rows.append((t, what, user, extra))

    print(f"{a.host}: {lo:%Y-%m-%d %H:%M} to {hi:%Y-%m-%d %H:%M}   (target {t0:%H:%M})")
    if not rows:
        print("  nothing found in that window")
        return
    seen = set()
    for t, what, user, extra in sorted(rows):
        key = (t.replace(second=0), what, user)
        if key in seen:
            continue
        seen.add(key)
        mark = "  <== time of the change" if abs((t - t0).total_seconds()) <= 120 else ""
        print(f"  {t:%Y-%m-%d %H:%M:%S}  {what:<22} {user:<35} {extra}{mark}")


if __name__ == "__main__":
    main()
