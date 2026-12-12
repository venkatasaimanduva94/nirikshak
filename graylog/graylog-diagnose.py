#!/usr/bin/env python3
"""
graylog-diagnose.py

One command that checks every link in the failed-logon alert chain and
prints a verdict saying which one is broken.

    export GL_PASS='...'
    ./graylog-diagnose.py

Checks, in the order the data flows:

    1. connection        can we talk to the API
    2. ingestion         are messages arriving at all
    3. parsing           is parse-windows-nxlog-json producing fields
    4. the query         does the definition's query match anything
    5. the definition    stored config - query, group_by, threshold, state
    6. the scheduler     does a job exist and when does it next run
    7. the notification  recipients and templates
    8. SMTP              transport_email in server.conf
    9. server.log        recent errors that bear on any of the above

Pure stdlib.
"""

import base64
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request

GL_URL = os.environ.get("GL_URL", "http://127.0.0.1:9000/api")
GL_USER = os.environ.get("GL_USER", "admin")
GL_PASS = os.environ.get("GL_PASS", "")

DEF_TITLE = os.environ.get("DEF_TITLE", "Windows Failed Logons - Brute Force")
SERVER_CONF = "/etc/graylog/server/server.conf"
SERVER_LOG = "/var/log/graylog-server/server.log"

TTY = sys.stdout.isatty()
def _c(c, s): return f"\033[{c}m{s}\033[0m" if TTY else s
def ok(m):   print(f"{_c('32','  OK  ')} {m}")
def bad(m):  print(f"{_c('31',' BAD  ')} {m}")
def warn(m): print(f"{_c('33',' WARN ')} {m}")
def info(m): print(f"{_c('34','  ..  ')} {m}")
def head(m): print(f"\n{_c('1', m)}")

PROBLEMS = []
def problem(m):
    PROBLEMS.append(m)
    bad(m)


def api(method, path, body=None):
    req = urllib.request.Request(
        GL_URL + path,
        data=json.dumps(body).encode() if body is not None else None,
        method=method)
    tok = base64.b64encode(f"{GL_USER}:{GL_PASS}".encode()).decode()
    req.add_header("Authorization", "Basic " + tok)
    req.add_header("Content-Type", "application/json")
    req.add_header("X-Requested-By", "cli")
    with urllib.request.urlopen(req, timeout=60) as r:
        raw = r.read().decode()
    return json.loads(raw) if raw.strip() else {}


def try_api(method, path, body=None):
    try:
        return api(method, path, body), None
    except urllib.error.HTTPError as e:
        return None, f"HTTP {e.code}: {e.read().decode()[:200]}"
    except urllib.error.URLError as e:
        return None, f"unreachable: {e.reason}"
    except Exception as e:                                  # noqa: BLE001
        return None, str(e)


def listing(path, keys):
    body, errmsg = try_api("GET", path)
    if body is None:
        return [], errmsg
    for k in keys:
        if isinstance(body.get(k), list):
            return body[k], None
    return (body if isinstance(body, list) else []), None


def search(query, seconds=900, limit=3):
    """Run a query through the views search API. Returns (total, messages)."""
    spec = {
        "queries": [{
            "id": "q1",
            "query": {"type": "elasticsearch", "query_string": query},
            "timerange": {"type": "relative", "range": seconds},
            "search_types": [
                {"id": "st1", "type": "messages", "limit": limit, "offset": 0}
            ],
        }]
    }
    created, errmsg = try_api("POST", "/views/search", spec)
    if created is None:
        return None, errmsg
    sid = created.get("id")
    if not sid:
        return None, "no search id returned"
    res, errmsg = try_api("POST", f"/views/search/{sid}/execute", {})
    if res is None:
        return None, errmsg
    try:
        st = res["results"]["q1"]["search_types"]["st1"]
        return st.get("total_results", 0), st.get("messages", [])
    except (KeyError, TypeError):
        return None, "unexpected response shape"


# ------------------------------------------------------------------ main

def main():
    if not GL_PASS:
        bad("GL_PASS is not set.   export GL_PASS='...'")
        return 1

    # --- 1. connection ---
    head("1. Connection")
    sysinfo, errmsg = try_api("GET", "/system")
    if sysinfo is None:
        bad(f"cannot reach Graylog: {errmsg}")
        return 1
    ok(f"Graylog {sysinfo.get('version')} as {GL_USER}")
    ok(f"lifecycle: {sysinfo.get('lifecycle')}  "
       f"processing: {sysinfo.get('is_processing')}")
    if sysinfo.get("is_processing") is False:
        problem("message processing is PAUSED - nothing is being indexed")

    # --- 2. ingestion ---
    head("2. Ingestion (last 15 min)")
    total, rest = search("*", 900, 1)
    if total is None:
        warn(f"search API unavailable: {rest}")
    elif total == 0:
        problem("no messages indexed in the last 15 minutes")
    else:
        ok(f"{total} messages indexed")

    # --- 3. parsing ---
    head("3. Windows field parsing (last 15 min)")
    for q, label in (("EventID:*", "EventID field present"),
                     ("Channel:Security", "Channel field present"),
                     ("TargetUserName:*", "TargetUserName field present")):
        total, rest = search(q, 900, 1)
        if total is None:
            warn(f"{label}: query failed ({rest})")
        elif total == 0:
            problem(f"{label}: 0 results - pipeline is not parsing")
        else:
            ok(f"{label}: {total}")

    rules, errmsg = listing("/system/pipelines/rule", ("rules",))
    for r in rules:
        if "nxlog" in r.get("title", "").lower():
            src = r.get("source", "")
            if "ends_with" in src:
                problem(f"rule '{r['title']}' still has ends_with() - "
                        "it will never match (messages end with }#015)")
            else:
                ok(f"rule '{r['title']}' has no ends_with() guard")

    # --- 4. the definition's own query ---
    head("4. The definition")
    defs, errmsg = listing("/events/definitions?per_page=1000",
                           ("elements", "event_definitions"))
    if errmsg:
        bad(f"cannot list definitions: {errmsg}")
        return 1
    d = next((x for x in defs if x.get("title") == DEF_TITLE), None)
    if not d:
        problem(f"no event definition titled '{DEF_TITLE}'")
        info("definitions present: " + ", ".join(x.get("title", "?")
                                                 for x in defs))
        return 1

    did = d["id"]
    cfg = d.get("config", {})
    ns = d.get("notification_settings", {})
    query = cfg.get("query", "")
    ok(f"id {did}")
    info(f"state        {d.get('state')}")
    info(f"query        {query}")
    info(f"group_by     {cfg.get('group_by')}")
    info(f"within/every {cfg.get('search_within_ms')} / "
         f"{cfg.get('execute_every_ms')} ms")
    info(f"backlog      {ns.get('backlog_size')}   "
         f"grace {ns.get('grace_period_ms')} ms")
    info(f"matched_at   {d.get('matched_at') or 'never'}")

    if d.get("state") != "ENABLED":
        problem(f"definition state is {d.get('state')}, not ENABLED")
    if not cfg.get("group_by"):
        warn("no group_by - the email cannot name the account")
    if (ns.get("backlog_size") or 0) == 0:
        warn("backlog_size is 0 - the email will contain no messages")
    try:
        thr = cfg["conditions"]["expression"]["right"]["value"]
        ref = cfg["conditions"]["expression"]["left"]["ref"]
        sids = [s.get("id") for s in cfg.get("series", [])]
        info(f"condition    count() > {thr}   (ref '{ref}', series {sids})")
        if ref not in sids:
            problem(f"condition references series '{ref}' but the series "
                    f"are {sids} - the condition can never evaluate")
    except (KeyError, TypeError):
        warn("could not read the condition expression")

    head("5. Does that query match anything?")
    for window, label in ((900, "last 15 min"), (86400, "last 24 h")):
        total, rest = search(query, window, 3)
        if total is None:
            warn(f"{label}: query failed ({rest})")
        elif total == 0:
            bad(f"{label}: 0 results")
        else:
            ok(f"{label}: {total} results")
            for m in (rest or [])[:2]:
                f = m.get("message", {})
                info(f"   {f.get('timestamp')}  {f.get('source')}  "
                     f"{f.get('TargetUserName')}  "
                     f"LT={f.get('LogonType')}  {f.get('SubStatus')}")
    total15, _ = search(query, 900, 1)
    if total15 == 0:
        info("nothing matched recently - generate failures, then re-run")

    # --- 6. scheduler ---
    head("6. Scheduler")
    sched = d.get("scheduler") or {}
    if not sched:
        problem("no scheduler block - the job is missing, so the query "
                "never runs")
        info("fix: systemctl restart graylog-server")
    else:
        is_sched = sched.get("is_scheduled")
        nxt = sched.get("next_time")
        (ok if is_sched else problem)(f"is_scheduled={is_sched}  next={nxt}")
        if sched.get("status"):
            info(f"status: {sched.get('status')}")
        if sched.get("triggered_at"):
            info(f"triggered_at: {sched.get('triggered_at')}")

    # --- 7. notification ---
    head("7. Notification")
    nids = [n.get("notification_id") for n in d.get("notifications", [])]
    if not nids:
        problem("the definition has NO notification attached")
    notifs, _ = listing("/events/notifications?per_page=1000",
                        ("elements", "notifications"))
    for nid in nids:
        n = next((x for x in notifs if x.get("id") == nid), None)
        if not n:
            problem(f"notification {nid} referenced but not found")
            continue
        nc = n.get("config", {})
        ok(f"'{n.get('title')}'  type={nc.get('type')}")
        info(f"sender      {nc.get('sender')}")
        info(f"recipients  {nc.get('email_recipients')}")
        if not nc.get("email_recipients") and not nc.get("user_recipients"):
            problem("notification has no recipients")
        body = nc.get("body_template", "") or ""
        if "% for" in body or "% endfor" in body:
            problem("body template uses '% for ...' (Mako syntax) - "
                    "email-notification-v1 needs ${foreach ...}")
        if "${foreach backlog" in body and (ns.get("backlog_size") or 0) == 0:
            warn("template loops over backlog but backlog_size is 0")

    # --- 8. SMTP ---
    head("8. SMTP (server.conf)")
    wanted = ["transport_email_enabled", "transport_email_hostname",
              "transport_email_port", "transport_email_use_auth",
              "transport_email_use_tls", "transport_email_use_ssl",
              "transport_email_from_email"]
    try:
        conf = open(SERVER_CONF).read()
    except OSError as e:
        warn(f"cannot read {SERVER_CONF}: {e}")
        conf = ""
    for key in wanted:
        m = re.search(rf"^\s*{key}\s*=\s*(.+)$", conf, re.M)
        if m:
            ok(f"{key} = {m.group(1).strip()}")
        else:
            problem(f"{key} is missing or commented out")

    m = re.search(r"^\s*http_external_uri\s*=\s*(.+)$", conf, re.M)
    if m:
        uri = m.group(1).strip()
        ok(f"http_external_uri = {uri}")
        if "172." in uri or "127.0.0.1" in uri:
            warn("http_external_uri points at a local/bridge address - "
                 "replay links in emails will not work from other machines")
    else:
        warn("http_external_uri not set - replay links will be wrong")

    # --- 9. server.log ---
    head("9. Recent server.log (notification / scheduler / errors)")
    try:
        out = subprocess.run(
            ["tail", "-400", SERVER_LOG],
            capture_output=True, text=True, timeout=30).stdout
        hits = [l for l in out.splitlines()
                if re.search(r"mail|smtp|notification|EventProcessor|"
                             r"JobSchedul|ERROR|WARN", l, re.I)]
        for l in hits[-15:]:
            print("   " + l[:200])
        if not hits:
            info("nothing relevant in the last 400 lines")
        if any("Not creating a second job definition" in l for l in hits):
            problem("'Not creating a second job definition' - the scheduler "
                    "is running an OLD copy of the config")
            info("fix: unschedule + reschedule, or restart graylog-server")
    except Exception as e:                                  # noqa: BLE001
        warn(f"could not read {SERVER_LOG}: {e}")

    # --- verdict ---
    head("Verdict")
    if not PROBLEMS:
        ok("every link checks out")
        info("if the alert still has not fired, generate failed logons and "
             "wait one full execute_every window")
    else:
        for i, p in enumerate(PROBLEMS, 1):
            print(f"   {i}. {p}")
    print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
