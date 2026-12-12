#!/usr/bin/env python3
"""
User activity search

One search box. Type a name, get everything that person did across every
source, newest first.

Searches the NAS archives directly rather than Graylog, so it works
regardless of index state, field mappings or retention. The files are the
source of truth.

Covers:
    ARCHIVE_DIR/<host>/<date>.log          syslog from every device
    ARCHIVE_DIR/shotgrid/events-*.ndjson   ShotGrid events
    ARCHIVE_DIR/ems-cloud/*.ndjson         EMS events and inventory

Uses grep to find candidate lines before parsing them in Python. Scanning
several GB line by line in Python would take minutes; grep does it in
under a second.

Deployment:
    /opt/nirikshak/web/user-search.py
    gunicorn on port 8082
"""

import json
import os
import re
import subprocess
from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path

from flask import Flask, render_template_string, request

# site settings: /etc/nirikshak/nirikshak.conf (KEY=VALUE), environment wins
def _load_site_conf(path=os.environ.get("NIRIKSHAK_CONF", "/etc/nirikshak/nirikshak.conf")):
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))
    except OSError:
        pass


_load_site_conf()
ARCHIVE_ROOT = os.environ.get("ARCHIVE_DIR") or "/mnt/syslogs"
ORG = os.environ.get("ORG_NAME") or "Nirikshak"

SYSLOG_ROOT = ARCHIVE_ROOT
SHOTGRID_DIR = os.path.join(ARCHIVE_ROOT, "shotgrid")
EMS_DIR = os.path.join(ARCHIVE_ROOT, "ems-cloud")

# Directories under SYSLOG_ROOT that are not per-host syslog.
NOT_HOSTS = {"shotgrid", "shotgrid-archive", "ems-cloud"}

MAX_RESULTS = 500
GREP_TIMEOUT = 45

app = Flask(__name__)


# ---------------------------------------------------------------- files

def files_for(days):
    """Every archive file covering the last N days."""
    today = datetime.now().date()
    dates = [(today - timedelta(days=d)).isoformat() for d in range(days)]

    out = []
    root = Path(SYSLOG_ROOT)
    if root.is_dir():
        for entry in root.iterdir():
            if not entry.is_dir() or entry.name.startswith("."):
                continue
            if entry.name in NOT_HOSTS:
                continue
            for d in dates:
                p = entry / f"{d}.log"
                if p.exists():
                    out.append(("syslog", entry.name, p))

    for d in dates:
        p = Path(SHOTGRID_DIR) / f"events-{d}.ndjson"
        if p.exists():
            out.append(("shotgrid", "shotgrid", p))
        for prefix in ("events", "endpoints"):
            p = Path(EMS_DIR) / f"{prefix}-{d}.ndjson"
            if p.exists():
                out.append(("ems", "ems-cloud", p))

    return out


def grep(term, paths):
    """
    Return matching lines. -F treats the term literally so a name with a
    dot or backslash in it cannot be read as a regex.
    """
    if not paths:
        return {}
    try:
        r = subprocess.run(
            ["grep", "-i", "-F", "-H", "--", term] + [str(p) for p in paths],
            capture_output=True, text=True, errors="replace",
            timeout=GREP_TIMEOUT,
        )
    except subprocess.TimeoutExpired:
        return {}

    by_file = {}
    for line in r.stdout.splitlines():
        # grep -H prefixes "path:" - split on the first colon only.
        path, _, content = line.partition(":")
        by_file.setdefault(path, []).append(content)
    return by_file


# ---------------------------------------------------------------- parsing

TS_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})")

# QNAP: "Users: CORP\jdoe, Source IP: 192.0.2.50, ...
#        Accessed resources: <path>, Action: Read"
NAS_RE = re.compile(
    r"Users:\s*(?:[^\\,]*\\)?([^,]+).*?"
    r"(?:Source IP:\s*([^,]+))?.*?"
    r"Accessed resources:\s*(.+?),\s*Action:\s*(\w+)",
    re.IGNORECASE,
)


def parse_syslog(host, line):
    m = TS_RE.match(line)
    when = f"{m.group(1)} {m.group(2)}" if m else ""

    nas = NAS_RE.search(line)
    if nas:
        return {
            "when": when,
            "source": host,
            "kind": "file",
            "action": nas.group(4).lower(),
            "user": nas.group(1).strip(),
            "detail": nas.group(3).strip(),
        }

    # Windows NXLog JSON embedded in the syslog line
    brace = line.find("{")
    if brace != -1 and "SourceModuleType" in line:
        try:
            ev = json.loads(line[brace:].rstrip("\x00 \r\n"))
            return {
                "when": when or str(ev.get("EventTime", "")),
                "source": host,
                "kind": "windows",
                "action": f"event {ev.get('EventID', '')}",
                "user": ev.get("TargetUserName")
                        or ev.get("SubjectUserName", ""),
                "detail": str(ev.get("message", ""))
                          .split("\r\n")[0][:300],
            }
        except json.JSONDecodeError:
            pass

    return {
        "when": when,
        "source": host,
        "kind": "syslog",
        "action": "",
        "user": "",
        "detail": line[len(when):].strip()[:300] if when else line[:300],
    }


def parse_shotgrid(line):
    try:
        ev = json.loads(line)
    except json.JSONDecodeError:
        return None
    return {
        "when": str(ev.get("created_at", ""))[:19].replace("T", " "),
        "source": "shotgrid",
        "kind": "shotgrid",
        "action": str(ev.get("event_type", "")).replace("Shotgun_", ""),
        "user": ev.get("user_name", ""),
        "detail": (ev.get("description")
                   or ev.get("entity_name", ""))[:300],
    }


def parse_ems(line):
    try:
        ev = json.loads(line)
    except json.JSONDecodeError:
        return None
    return {
        "when": str(ev.get("date", ""))[:19],
        "source": "ems-cloud",
        "kind": "ems",
        "action": ev.get("host", "") or "",
        "user": "",
        "detail": str(ev.get("message", ""))[:300],
    }


def search(term, days):
    targets = files_for(days)
    if not targets:
        return [], Counter()

    by_path = {str(p): (kind, host) for kind, host, p in targets}
    hits = grep(term, [p for _, _, p in targets])

    results = []
    for path, lines in hits.items():
        kind, host = by_path.get(path, ("syslog", "unknown"))
        for line in lines:
            if kind == "shotgrid":
                rec = parse_shotgrid(line)
            elif kind == "ems":
                rec = parse_ems(line)
            else:
                rec = parse_syslog(host, line)
            if rec:
                results.append(rec)

    results.sort(key=lambda r: r["when"], reverse=True)
    counts = Counter(r["source"] for r in results)
    return results[:MAX_RESULTS], counts


# ---------------------------------------------------------------- routes

@app.route("/")
def index():
    term = request.args.get("q", "").strip()
    days = int(request.args.get("days", 3))
    # Named src_filter, not source: render_template_string reserves
    # "source" for the template text itself.
    src_filter = request.args.get("source", "")

    # Counter, not a plain dict: the template calls .most_common() on it
    # even when no search ran.
    results, counts = [], Counter()
    truncated = False

    # Two characters would match half the archive and take a long time to
    # render for no useful result.
    if len(term) >= 3:
        results, counts = search(term, days)
        truncated = len(results) >= MAX_RESULTS
        if src_filter:
            results = [r for r in results
                       if r["source"] == src_filter]

    return render_template_string(
        TEMPLATE,
        term=term, days=days, src_filter=src_filter,
        results=results, counts=counts.most_common(),
        total=sum(counts.values()),
        truncated=truncated,
        short=0 < len(term) < 3,
    )


# ---------------------------------------------------------------- template

TEMPLATE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{% if term %}{{ term }} &middot; {% endif %}User activity</title>
<style>
  :root {
    --bg:      #12161c;
    --panel:   #1a2029;
    --raised:  #212934;
    --line:    #2b3543;
    --text:    #d8dee7;
    --dim:     #7d8b9c;
    --faint:   #56616f;
    --accent:  #5aa2dd;

    --file:    #6fb98a;
    --windows: #c9a94a;
    --sg:      #a98adb;
    --ems:     #5aa2dd;
  }

  * { box-sizing: border-box; margin: 0; padding: 0; }

  body {
    background: var(--bg);
    color: var(--text);
    font: 400 14px/1.5 ui-sans-serif, system-ui, -apple-system,
          "Segoe UI", Roboto, sans-serif;
    -webkit-font-smoothing: antialiased;
    min-height: 100vh;
  }

  a { color: var(--accent); text-decoration: none; }
  a:hover { text-decoration: underline; }
  :focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }

  /* ---- search ---- */

  .search-area {
    padding: {% if results or term %}2rem 1.5rem 1.25rem{% else %}18vh 1.5rem 0{% endif %};
    max-width: 1100px;
    margin: 0 auto;
    transition: padding .2s;
  }

  h1 {
    font-size: {% if results or term %}1.05rem{% else %}1.8rem{% endif %};
    font-weight: 600;
    letter-spacing: -.01em;
    margin-bottom: {% if results or term %}.9rem{% else %}.5rem{% endif %};
  }
  h1 span { color: var(--faint); font-weight: 400; }

  .lead {
    color: var(--dim);
    margin-bottom: 1.5rem;
    max-width: 52ch;
  }

  form { display: flex; gap: .6rem; }

  input[name=q] {
    flex: 1;
    padding: .8rem 1rem;
    font: inherit;
    font-size: 1.05rem;
    color: var(--text);
    background: var(--panel);
    border: 1px solid var(--line);
    border-radius: 5px;
  }
  input[name=q]::placeholder { color: var(--faint); }
  input[name=q]:focus { border-color: var(--accent); outline: none; }

  select, button {
    padding: .8rem .9rem;
    font: inherit;
    color: var(--text);
    background: var(--panel);
    border: 1px solid var(--line);
    border-radius: 5px;
    cursor: pointer;
  }
  button {
    background: var(--accent);
    border-color: var(--accent);
    color: #0d1015;
    font-weight: 600;
    padding-inline: 1.5rem;
  }

  /* ---- summary ---- */

  .summary {
    max-width: 1100px;
    margin: 0 auto;
    padding: 0 1.5rem 1rem;
    display: flex;
    flex-wrap: wrap;
    align-items: baseline;
    gap: .5rem 1.4rem;
    color: var(--dim);
    font-size: .9rem;
  }
  .summary b { color: var(--text); }

  .chips { display: flex; gap: .45rem; flex-wrap: wrap; }
  .chips a {
    padding: .22rem .6rem;
    border-radius: 3px;
    background: var(--raised);
    color: var(--dim);
    font-size: .82rem;
  }
  .chips a:hover { color: var(--text); text-decoration: none; }
  .chips a.on {
    background: var(--accent);
    color: #0d1015;
    font-weight: 600;
  }
  .chips .n { opacity: .65; margin-left: .3rem; }

  /* ---- results ---- */

  .results {
    max-width: 1100px;
    margin: 0 auto;
    padding: 0 1.5rem 4rem;
  }

  .ev {
    display: grid;
    grid-template-columns: 8.5rem 8rem 1fr;
    gap: 1rem;
    padding: .6rem .8rem;
    border-left: 3px solid var(--line);
    border-bottom: 1px solid rgba(43,53,67,.5);
    background: var(--panel);
  }
  .ev:hover { background: var(--raised); }
  .ev.file    { border-left-color: var(--file); }
  .ev.windows { border-left-color: var(--windows); }
  .ev.shotgrid{ border-left-color: var(--sg); }
  .ev.ems     { border-left-color: var(--ems); }

  .when {
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: .8rem;
    color: var(--faint);
    white-space: nowrap;
  }
  .where {
    font-size: .82rem;
    color: var(--dim);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .what { min-width: 0; }
  .act {
    font-size: .82rem;
    font-weight: 600;
    margin-right: .5rem;
  }
  .ev.file .act    { color: var(--file); }
  .ev.windows .act { color: var(--windows); }
  .ev.shotgrid .act{ color: var(--sg); }
  .ev.ems .act     { color: var(--ems); }
  .detail {
    color: var(--dim);
    font-size: .85rem;
    word-break: break-word;
  }

  /* ---- empty states ---- */

  .note {
    max-width: 1100px;
    margin: 0 auto;
    padding: 2.5rem 1.5rem;
    color: var(--dim);
    max-width: 56ch;
  }
  .note p { margin-bottom: .7rem; }
  .note code {
    font-family: ui-monospace, monospace;
    font-size: .85em;
    background: var(--raised);
    padding: .1rem .35rem;
    border-radius: 3px;
  }

  .warn {
    max-width: 1100px;
    margin: 0 auto 1rem;
    padding: .6rem 1.5rem;
    color: #e8b84b;
    font-size: .88rem;
  }

  @media (max-width: 720px) {
    .ev { grid-template-columns: 1fr; gap: .2rem; }
    .when, .where { font-size: .78rem; }
  }
</style>
</head>
<body>

<div class="search-area">
  <h1>User activity <span>&middot; __ORG__</span></h1>
  {% if not term %}
  <p class="lead">
    Search every device at once &mdash; file access on the NAS, Windows
    logons, ShotGrid changes, VPN sessions. Enter a login name or a
    person's name.
  </p>
  {% endif %}

  <form method="get">
    <input name="q" value="{{ term }}" autofocus
           placeholder="jdoe, or Jane Doe">
    <select name="days">
      {% for d in [1, 3, 7, 14] %}
        <option value="{{ d }}" {{ 'selected' if days == d }}>
          {{ d }} day{{ 's' if d > 1 }}
        </option>
      {% endfor %}
    </select>
    <button>Search</button>
  </form>
</div>

{% if short %}
  <div class="note"><p>Enter at least three characters.</p></div>

{% elif term and not results and not counts %}
  <div class="note">
    <p>Nothing found for <code>{{ term }}</code> in the last
       {{ days }} days.</p>
    <p>Login names and display names differ between systems &mdash; Windows
       and the NAS use the login (<code>jdoe</code>), ShotGrid uses the
       full name. Try a surname, or widen the range.</p>
  </div>

{% elif term %}
  <div class="summary">
    <span><b>{{ total }}</b> event{{ 's' if total != 1 }}
      for <b>{{ term }}</b></span>
    <div class="chips">
      <a href="?q={{ term }}&days={{ days }}"
         class="{{ 'on' if not src_filter }}">all</a>
      {% for name, n in counts %}
        <a href="?q={{ term }}&days={{ days }}&source={{ name }}"
           class="{{ 'on' if src_filter == name }}">{{ name }}<span
           class="n">{{ n }}</span></a>
      {% endfor %}
    </div>
  </div>

  {% if truncated %}
    <div class="warn">
      Showing the most recent {{ results|length }} of many &mdash; narrow
      the date range to see the rest.
    </div>
  {% endif %}

  <div class="results">
    {% for r in results %}
      <div class="ev {{ r.kind }}">
        <div class="when">{{ r.when }}</div>
        <div class="where">{{ r.source }}</div>
        <div class="what">
          {% if r.action %}<span class="act">{{ r.action }}</span>{% endif %}
          <span class="detail">{{ r.detail }}</span>
        </div>
      </div>
    {% endfor %}
  </div>
{% endif %}

</body>
</html>
"""
TEMPLATE = TEMPLATE.replace("__ORG__", ORG)



if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8082, debug=False)
