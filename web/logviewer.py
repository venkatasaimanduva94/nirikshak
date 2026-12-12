#!/usr/bin/env python3
"""
Event Log Viewer - ShotGrid and FortiClient EMS

Reads the NDJSON archives written by sg-collector and ems-collector and
serves a searchable web view. No index layer, no field mappings, no schema
to conflict with - the files are the source of truth.

    ARCHIVE_DIR/shotgrid/events-YYYY-MM-DD.ndjson
    ARCHIVE_DIR/ems-cloud/events-YYYY-MM-DD.ndjson
    ARCHIVE_DIR/ems-cloud/endpoints-YYYY-MM-DD.ndjson

Deployment:
    /opt/nirikshak/web/logviewer.py
    systemd unit running gunicorn on port 8080

Read-only. It never writes to the archives.
"""

import json
import os
import re
from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path

from flask import Flask, jsonify, render_template_string, request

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

SHOTGRID_DIR = os.path.join(ARCHIVE_ROOT, "shotgrid")
EMS_DIR = os.path.join(ARCHIVE_ROOT, "ems-cloud")

PAGE_SIZE = 200

app = Flask(__name__)

# Parsed files are cached against their mtime and size. Today's file grows
# through the day, so both are checked - mtime alone can miss a write that
# lands within the same second.
_cache = {}


# ---------------------------------------------------------------- loading

def read_ndjson(path):
    key = str(path)
    try:
        stat = path.stat()
    except FileNotFoundError:
        _cache.pop(key, None)
        return []

    sig = (stat.st_mtime, stat.st_size)
    hit = _cache.get(key)
    if hit and hit[0] == sig:
        return hit[1]

    records = []
    with open(path, "r", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                # A partially written final line is normal while a
                # collector run is in flight. Skip it rather than failing
                # the whole request.
                continue

    _cache[key] = (sig, records)
    return records


def load_range(directory, prefix, days):
    """Load records from the last N daily files, newest first."""
    base = Path(directory)
    if not base.is_dir():
        return []

    today = datetime.now().date()
    out = []
    for offset in range(days):
        day = today - timedelta(days=offset)
        path = base / f"{prefix}-{day.isoformat()}.ndjson"
        out.extend(read_ndjson(path))
    return out


# ---------------------------------------------------------------- filtering

def matches(rec, needle):
    """Case-insensitive substring match across all values in a record."""
    if not needle:
        return True
    needle = needle.lower()
    for v in rec.values():
        if v is not None and needle in str(v).lower():
            return True
    return False


def apply_filters(records, args, fields):
    """Filter by free text plus any exact-match field given in the query."""
    q = args.get("q", "").strip()
    out = []
    for rec in records:
        if not matches(rec, q):
            continue
        keep = True
        for field in fields:
            wanted = args.get(field, "").strip()
            if wanted and str(rec.get(field, "")) != wanted:
                keep = False
                break
        if keep:
            out.append(rec)
    return out


def facet(records, field, limit=25):
    """Value counts for a field, for the filter sidebar."""
    counts = Counter(
        str(r[field]) for r in records
        if r.get(field) not in (None, "")
    )
    return counts.most_common(limit)


def sort_key(rec):
    return str(rec.get("created_at") or rec.get("date") or "")


# ---------------------------------------------------------------- routes

@app.route("/")
def shotgrid():
    days = int(request.args.get("days", 3))
    records = load_range(SHOTGRID_DIR, "events", days)

    filtered = apply_filters(
        records, request.args,
        ["event_type", "user_name", "project_name", "entity_type"],
    )
    filtered.sort(key=sort_key, reverse=True)

    page = max(1, int(request.args.get("page", 1)))
    start = (page - 1) * PAGE_SIZE
    rows = filtered[start:start + PAGE_SIZE]

    return render_template_string(
        TEMPLATE,
        view="shotgrid",
        rows=rows,
        total=len(filtered),
        loaded=len(records),
        page=page,
        pages=max(1, (len(filtered) + PAGE_SIZE - 1) // PAGE_SIZE),
        days=days,
        args=request.args,
        facets=[
            ("event_type", "Event", facet(filtered, "event_type")),
            ("user_name", "User", facet(filtered, "user_name", 20)),
            ("project_name", "Project", facet(filtered, "project_name", 20)),
        ],
        columns=SG_COLUMNS,
    )


@app.route("/ems")
def ems_events():
    days = int(request.args.get("days", 3))
    records = load_range(EMS_DIR, "events", days)

    filtered = apply_filters(records, request.args, ["source", "level"])
    filtered.sort(key=sort_key, reverse=True)

    page = max(1, int(request.args.get("page", 1)))
    start = (page - 1) * PAGE_SIZE
    rows = filtered[start:start + PAGE_SIZE]

    return render_template_string(
        TEMPLATE,
        view="ems",
        rows=rows,
        total=len(filtered),
        loaded=len(records),
        page=page,
        pages=max(1, (len(filtered) + PAGE_SIZE - 1) // PAGE_SIZE),
        days=days,
        args=request.args,
        facets=[
            ("level", "Level", facet(filtered, "level")),
            ("source", "Source", facet(filtered, "source")),
        ],
        columns=EMS_EVENT_COLUMNS,
    )


@app.route("/endpoints")
def endpoints():
    """
    Endpoint inventory is a repeated full snapshot, so show only the most
    recent record per device rather than every snapshot ever taken.
    """
    records = load_range(EMS_DIR, "endpoints", 2)

    latest = {}
    for rec in records:
        key = rec.get("device_id") or rec.get("host")
        if key is not None:
            latest[key] = rec
    records = list(latest.values())

    filtered = apply_filters(
        records, request.args, ["os_version", "fct_version", "vendor"]
    )
    filtered.sort(key=lambda r: str(r.get("host", "")).lower())

    return render_template_string(
        TEMPLATE,
        view="endpoints",
        rows=filtered,
        total=len(filtered),
        loaded=len(records),
        page=1,
        pages=1,
        days=2,
        args=request.args,
        facets=[
            ("fct_version", "Client version", facet(filtered, "fct_version")),
            ("vendor", "Vendor", facet(filtered, "vendor")),
        ],
        columns=ENDPOINT_COLUMNS,
    )


@app.route("/health")
def health():
    """Freshness check - a stalled collector is the failure that hides."""
    out = {}
    now = datetime.now()
    for name, directory, prefix in (
        ("shotgrid", SHOTGRID_DIR, "events"),
        ("ems_events", EMS_DIR, "events"),
        ("ems_endpoints", EMS_DIR, "endpoints"),
    ):
        path = Path(directory) / f"{prefix}-{now.date().isoformat()}.ndjson"
        if path.exists():
            age = (now - datetime.fromtimestamp(path.stat().st_mtime))
            out[name] = {
                "file": str(path),
                "minutes_since_write": round(age.total_seconds() / 60, 1),
                "records_today": len(read_ndjson(path)),
            }
        else:
            out[name] = {"file": str(path), "status": "no file for today"}
    return jsonify(out)


# ---------------------------------------------------------------- columns

SG_COLUMNS = [
    ("created_at", "Time", "time"),
    ("event_type", "Event", "event"),
    ("user_name", "User", ""),
    ("project_name", "Project", ""),
    ("entity_name", "Entity", ""),
    ("description", "Detail", "detail"),
]

EMS_EVENT_COLUMNS = [
    ("date", "Time", "time"),
    ("level", "Level", "event"),
    ("source", "Source", ""),
    ("message", "Detail", "detail"),
]

ENDPOINT_COLUMNS = [
    ("host", "Host", ""),
    ("ip_addr", "Address", "time"),
    ("os_version", "Operating system", "detail"),
    ("fct_version", "Client", "time"),
    ("vendor", "Vendor", ""),
    ("cpu", "Processor", "detail"),
]


@app.template_filter("shorttime")
def shorttime(value):
    """Strip the date when it is today, keep it otherwise."""
    s = str(value or "")
    m = re.match(r"(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})", s)
    if not m:
        return s
    date_part, time_part = m.groups()
    if date_part == datetime.now().date().isoformat():
        return time_part
    return f"{date_part[5:]} {time_part[:5]}"


@app.template_filter("eventclass")
def eventclass(value):
    """Colour-code by what the event did, not by entity type."""
    s = str(value or "").lower()
    if any(k in s for k in ("_new", "created", "add")):
        return "is-create"
    if any(k in s for k in ("_retirement", "delete", "remove", "revive")):
        return "is-delete"
    if any(k in s for k in ("error", "critical", "fail")):
        return "is-error"
    if "_change" in s or "update" in s:
        return "is-change"
    return ""


# ---------------------------------------------------------------- template

TEMPLATE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Event log &middot; {{ view }}</title>
<style>
  :root {
    --bg:        #12161c;
    --surface:   #1a2029;
    --raised:    #212934;
    --line:      #2b3543;
    --text:      #d8dee7;
    --dim:       #7d8b9c;
    --faint:     #56616f;
    --accent:    #5aa2dd;
    --create:    #6fb98a;
    --change:    #c9a94a;
    --delete:    #cf6f66;
    --error:     #e0574c;
    --row-h:     30px;
  }

  * { box-sizing: border-box; }

  html, body {
    margin: 0; height: 100%;
    background: var(--bg);
    color: var(--text);
    font: 400 13.5px/1.45 ui-sans-serif, system-ui, -apple-system,
          "Segoe UI", Roboto, sans-serif;
    -webkit-font-smoothing: antialiased;
  }

  a { color: var(--accent); text-decoration: none; }
  a:hover { text-decoration: underline; }

  :focus-visible {
    outline: 2px solid var(--accent);
    outline-offset: 1px;
  }

  /* ---- shell ---- */

  .shell {
    display: grid;
    grid-template-columns: 232px 1fr;
    grid-template-rows: auto 1fr;
    height: 100%;
  }

  header {
    grid-column: 1 / -1;
    display: flex;
    align-items: center;
    gap: 28px;
    padding: 0 18px;
    height: 46px;
    background: var(--surface);
    border-bottom: 1px solid var(--line);
  }

  .brand {
    font-weight: 600;
    letter-spacing: -0.01em;
    margin-right: 4px;
  }
  .brand span { color: var(--faint); font-weight: 400; }

  nav { display: flex; gap: 20px; }
  nav a {
    color: var(--dim);
    padding: 14px 0;
    border-bottom: 2px solid transparent;
  }
  nav a:hover { color: var(--text); text-decoration: none; }
  nav a.on {
    color: var(--text);
    border-bottom-color: var(--accent);
  }

  .count {
    margin-left: auto;
    color: var(--dim);
    font-variant-numeric: tabular-nums;
  }
  .count b { color: var(--text); font-weight: 600; }

  /* ---- sidebar ---- */

  aside {
    background: var(--surface);
    border-right: 1px solid var(--line);
    overflow-y: auto;
    padding: 14px 0 40px;
  }

  .search { padding: 0 14px 14px; }
  .search input {
    width: 100%;
    padding: 7px 9px;
    background: var(--bg);
    border: 1px solid var(--line);
    border-radius: 3px;
    color: var(--text);
    font: inherit;
  }
  .search input::placeholder { color: var(--faint); }

  .range {
    display: flex;
    gap: 4px;
    padding: 0 14px 16px;
  }
  .range a {
    flex: 1;
    text-align: center;
    padding: 5px 0;
    color: var(--dim);
    background: var(--bg);
    border: 1px solid var(--line);
    border-radius: 3px;
    font-size: 12px;
  }
  .range a:hover { color: var(--text); text-decoration: none; }
  .range a.on {
    color: var(--bg);
    background: var(--accent);
    border-color: var(--accent);
    font-weight: 600;
  }

  .facet { margin-bottom: 18px; }
  .facet h2 {
    margin: 0 0 6px;
    padding: 0 14px;
    font-size: 12px;
    font-weight: 600;
    color: var(--dim);
  }
  .facet a {
    display: flex;
    justify-content: space-between;
    gap: 8px;
    padding: 3px 14px;
    color: var(--text);
    font-size: 12.5px;
  }
  .facet a:hover { background: var(--raised); text-decoration: none; }
  .facet a.on { background: var(--raised); }
  .facet a.on .k { color: var(--accent); font-weight: 600; }
  .facet .k {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .facet .n {
    color: var(--faint);
    font-variant-numeric: tabular-nums;
    flex: none;
  }

  .clear {
    display: block;
    margin: 0 14px 14px;
    padding: 5px 0;
    text-align: center;
    font-size: 12px;
    color: var(--dim);
    border: 1px solid var(--line);
    border-radius: 3px;
  }
  .clear:hover { color: var(--text); text-decoration: none; }

  /* ---- table ---- */

  main { overflow: auto; }

  table {
    width: 100%;
    border-collapse: collapse;
    font-size: 12.5px;
  }

  thead th {
    position: sticky;
    top: 0;
    z-index: 1;
    text-align: left;
    font-weight: 600;
    color: var(--dim);
    background: var(--bg);
    padding: 8px 12px;
    border-bottom: 1px solid var(--line);
    white-space: nowrap;
  }

  tbody tr { border-bottom: 1px solid rgba(43,53,67,.5); }
  tbody tr:hover { background: var(--surface); }

  td {
    padding: 0 12px;
    height: var(--row-h);
    vertical-align: middle;
    max-width: 380px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  /* Timestamps and identifiers align better in a monospace face, and the
     eye scans a column of them faster. Used only where that is true. */
  td.time {
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 12px;
    color: var(--dim);
    white-space: nowrap;
  }

  td.detail { color: var(--dim); max-width: 620px; }

  td.event { font-weight: 500; }
  .is-create { color: var(--create); }
  .is-change { color: var(--change); }
  .is-delete { color: var(--delete); }
  .is-error  { color: var(--error); }

  .empty {
    padding: 60px 24px;
    color: var(--dim);
    max-width: 46ch;
  }
  .empty p { margin: 0 0 10px; }

  .pager {
    display: flex;
    align-items: center;
    gap: 16px;
    padding: 14px 16px 40px;
    color: var(--dim);
    font-size: 12.5px;
  }

  @media (max-width: 860px) {
    .shell { grid-template-columns: 1fr; }
    aside { display: none; }
  }
</style>
</head>
<body>
<div class="shell">

  <header>
    <div class="brand">Event log <span>&middot; __ORG__</span></div>
    <nav>
      <a href="/" class="{{ 'on' if view=='shotgrid' }}">ShotGrid</a>
      <a href="/ems" class="{{ 'on' if view=='ems' }}">EMS events</a>
      <a href="/endpoints" class="{{ 'on' if view=='endpoints' }}">Endpoints</a>
    </nav>
    <div class="count"><b>{{ '{:,}'.format(total) }}</b>
      {{ 'record' if total == 1 else 'records' }}
      {%- if total != loaded %} of {{ '{:,}'.format(loaded) }}{% endif %}
    </div>
  </header>

  <aside>
    <form class="search" method="get">
      {% for k, v in args.items() %}{% if k not in ('q','page') %}
        <input type="hidden" name="{{ k }}" value="{{ v }}">
      {% endif %}{% endfor %}
      <input name="q" value="{{ args.get('q','') }}"
             placeholder="Search all fields" autofocus>
    </form>

    {% if view != 'endpoints' %}
    <div class="range">
      {% for d in [1, 3, 7] %}
        <a href="?{{ qs(args, days=d, page=None) }}"
           class="{{ 'on' if days == d }}">{{ d }}d</a>
      {% endfor %}
    </div>
    {% endif %}

    {% if args.get('q') or filtered_keys(args) %}
      <a class="clear" href="{{ request.path }}">Clear filters</a>
    {% endif %}

    {% for field, label, values in facets %}
      {% if values %}
      <div class="facet">
        <h2>{{ label }}</h2>
        {% for value, n in values %}
          <a href="?{{ qs(args, page=None, **{field: None if args.get(field)==value else value}) }}"
             class="{{ 'on' if args.get(field) == value }}">
            <span class="k">{{ value }}</span>
            <span class="n">{{ '{:,}'.format(n) }}</span>
          </a>
        {% endfor %}
      </div>
      {% endif %}
    {% endfor %}
  </aside>

  <main>
    {% if rows %}
    <table>
      <thead>
        <tr>{% for key, label, cls in columns %}<th>{{ label }}</th>{% endfor %}</tr>
      </thead>
      <tbody>
        {% for row in rows %}
        <tr>
          {% for key, label, cls in columns %}
            {% set raw = row.get(key, '') %}
            <td class="{{ cls }}{% if cls == 'event' %} {{ raw|eventclass }}{% endif %}"
                title="{{ raw }}">
              {%- if cls == 'time' and key in ('created_at', 'date') -%}
                {{ raw|shorttime }}
              {%- else -%}
                {{ raw }}
              {%- endif -%}
            </td>
          {% endfor %}
        </tr>
        {% endfor %}
      </tbody>
    </table>

    {% if pages > 1 %}
    <div class="pager">
      {% if page > 1 %}
        <a href="?{{ qs(args, page=page-1) }}">Previous</a>
      {% endif %}
      <span>Page {{ page }} of {{ pages }}</span>
      {% if page < pages %}
        <a href="?{{ qs(args, page=page+1) }}">Next</a>
      {% endif %}
    </div>
    {% endif %}

    {% else %}
    <div class="empty">
      {% if args.get('q') or filtered_keys(args) %}
        <p>No records match these filters.</p>
        <p><a href="{{ request.path }}">Clear them</a> to see everything
           from the last {{ days }} days.</p>
      {% else %}
        <p>No records in the last {{ days }} days.</p>
        <p>Check the collector is running:
           <code>systemctl status sg-collector.timer</code>,
           or open <a href="/health">/health</a> for file freshness.</p>
      {% endif %}
    </div>
    {% endif %}
  </main>

</div>
</body>
</html>
"""
TEMPLATE = TEMPLATE.replace("__ORG__", ORG)



# ------------------------------------------------- template helpers

def qs(args, **overrides):
    """Rebuild the query string with overrides; None removes a key."""
    from urllib.parse import urlencode
    out = {k: v for k, v in args.items()}
    for k, v in overrides.items():
        if v is None:
            out.pop(k, None)
        else:
            out[k] = v
    return urlencode(out)


def filtered_keys(args):
    return [k for k in args if k not in ("q", "page", "days")]


app.jinja_env.globals["qs"] = qs
app.jinja_env.globals["filtered_keys"] = filtered_keys


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080, debug=False)
