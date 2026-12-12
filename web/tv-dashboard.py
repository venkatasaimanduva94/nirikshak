#!/usr/bin/env python3
"""
Wall dashboard - monitoring TV

Designed for a display mounted across the room, not a desk. Everything is
sized to be read at 3-5 metres, there is no interaction, and the page
refreshes itself.

What it answers, in order of how fast you should be able to tell:

    1. Is anything broken right now?      (status strip, top)
    2. Is the fleet healthy?              (endpoint tiles)
    3. Is production actually working?    (ShotGrid activity)
    4. What just happened?                (event ticker)

Reads the same NDJSON archives as the log viewer. Independent of Graylog,
so it keeps working when Graylog does not.

Deployment:
    /opt/nirikshak/web/tv-dashboard.py
    gunicorn on port 8081
    Browser in kiosk mode pointed at http://<log-server>:8081
"""

import json
import os
import shutil
import subprocess
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

from flask import Flask, jsonify, render_template_string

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
SYSLOG_ROOT = ARCHIVE_ROOT

# Services whose failure would stop data arriving. Order is display order.
WATCHED_SERVICES = [
    ("rsyslog", "rsyslog"),
    ("mongod", "mongo"),
    ("graylog-datanode", "datanode"),
    ("graylog-server", "graylog"),
    ("grafana-server", "grafana"),
    ("nirikshak-sg-collector.timer", "shotgrid"),
    ("nirikshak-ems-collector.timer", "ems"),
    ("nirikshak-truenas-audit.timer", "truenas"),
]

# Freshness thresholds in minutes. Below warn = ok, above crit = bad.
FRESHNESS = {
    # ShotGrid only advances when a non-excluded event occurs, so a quiet
    # hour is normal. These are deliberately generous.
    "shotgrid": (90, 240),
    "ems_events": (120, 360),
    "ems_endpoints": (90, 180),
}

DISK_WARN_PCT = 75
DISK_CRIT_PCT = 88

# Event types worth surfacing on a wall. Everything else is noise at this
# distance - routine changes scroll past without telling anyone anything.
NOTABLE = (
    "_Retirement",      # deletions
    "_New",             # creations
    "PermissionRuleSet",
    "HumanUser",
    "ApiUser",
)

app = Flask(__name__)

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
                continue

    _cache[key] = (sig, records)
    return records


def today_file(directory, prefix, day=None):
    day = day or datetime.now().date()
    return Path(directory) / f"{prefix}-{day.isoformat()}.ndjson"


def minutes_since(path):
    try:
        age = datetime.now() - datetime.fromtimestamp(path.stat().st_mtime)
        return age.total_seconds() / 60
    except FileNotFoundError:
        return None


def grade(minutes, warn, crit):
    if minutes is None:
        return "bad"
    if minutes > crit:
        return "bad"
    if minutes > warn:
        return "warn"
    return "ok"


# ---------------------------------------------------------------- panels

def service_status():
    """Query systemd once for all watched units."""
    out = []
    for unit, label in WATCHED_SERVICES:
        try:
            r = subprocess.run(
                ["systemctl", "is-active", unit],
                capture_output=True, text=True, timeout=5,
            )
            active = r.stdout.strip()
        except Exception:  # noqa: BLE001
            active = "unknown"
        out.append({
            "label": label,
            "state": active,
            "grade": "ok" if active in ("active", "activating") else "bad",
        })
    return out


def collector_freshness():
    sources = [
        ("shotgrid", today_file(SHOTGRID_DIR, "events")),
        ("ems_events", today_file(EMS_DIR, "events")),
        ("ems_endpoints", today_file(EMS_DIR, "endpoints")),
    ]
    out = []
    for name, path in sources:
        mins = minutes_since(path)
        warn, crit = FRESHNESS[name]
        out.append({
            "label": name.replace("_", " "),
            "minutes": None if mins is None else round(mins),
            "grade": grade(mins, warn, crit),
        })
    return out


def endpoint_fleet():
    """Latest snapshot per device from today, falling back to yesterday."""
    records = read_ndjson(today_file(EMS_DIR, "endpoints"))
    if not records:
        yday = datetime.now().date() - timedelta(days=1)
        records = read_ndjson(today_file(EMS_DIR, "endpoints", yday))

    latest = {}
    for rec in records:
        key = rec.get("device_id") or rec.get("host")
        if key is not None:
            latest[key] = rec
    devices = list(latest.values())

    if not devices:
        return {"total": 0, "online": 0, "offline": 0,
                "unmanaged": 0, "versions": [], "stale": 0}

    online = sum(1 for d in devices if d.get("is_ems_online") is True)
    unmanaged = sum(1 for d in devices if d.get("is_managed") is False)

    versions = Counter(
        str(d.get("fct_version", "unknown")) for d in devices
    ).most_common()
    # Anything not on the most common version is behind. Crude but it is
    # the number you actually act on.
    newest = versions[0][0] if versions else None
    stale = sum(n for v, n in versions if v != newest)

    return {
        "total": len(devices),
        "online": online,
        "offline": len(devices) - online,
        "unmanaged": unmanaged,
        "versions": versions[:4],
        "stale": stale,
    }


def shotgrid_pulse():
    """Hourly counts for today, plus notable recent events."""
    records = read_ndjson(today_file(SHOTGRID_DIR, "events"))

    now = datetime.now()
    buckets = [0] * 24
    users = Counter()
    projects = Counter()
    recent = []

    for rec in records:
        ts = str(rec.get("created_at", ""))
        if len(ts) < 13:
            continue
        try:
            hour = int(ts[11:13])
        except ValueError:
            continue
        buckets[hour] += 1

        if rec.get("user_name"):
            users[rec["user_name"]] += 1
        if rec.get("project_name"):
            projects[rec["project_name"]] += 1

        if any(k in str(rec.get("event_type", "")) for k in NOTABLE):
            recent.append(rec)

    recent.sort(key=lambda r: str(r.get("created_at", "")), reverse=True)

    # Only show hours up to now - trailing zeros for the rest of the day
    # read as "activity stopped", which is misleading.
    visible = buckets[:now.hour + 1]

    return {
        "total": len(records),
        "last_hour": buckets[now.hour],
        "buckets": visible,
        "peak": max(visible) if visible else 0,
        "top_users": users.most_common(4),
        "top_projects": projects.most_common(4),
        "recent": [
            {
                "time": str(r.get("created_at", ""))[11:16],
                "type": str(r.get("event_type", "")).replace("Shotgun_", ""),
                "user": r.get("user_name", ""),
                "entity": r.get("entity_name", ""),
                "project": r.get("project_name", ""),
                "kind": event_kind(r.get("event_type", "")),
            }
            for r in recent[:14]
        ],
    }


def event_kind(event_type):
    s = str(event_type).lower()
    if "_retirement" in s or "delete" in s:
        return "delete"
    if "_new" in s or "create" in s:
        return "create"
    return "change"


def storage():
    out = []

    total, used, free = shutil.disk_usage("/")
    pct = round(used / total * 100)
    out.append({
        "label": "log server root",
        "pct": pct,
        "free": human(free),
        "grade": "bad" if pct >= DISK_CRIT_PCT
                 else "warn" if pct >= DISK_WARN_PCT else "ok",
    })

    try:
        total, used, free = shutil.disk_usage(SYSLOG_ROOT)
        pct = round(used / total * 100)
        out.append({
            "label": "NAS archive",
            "pct": pct,
            "free": human(free),
            "grade": "bad" if pct >= DISK_CRIT_PCT
                     else "warn" if pct >= DISK_WARN_PCT else "ok",
        })
    except OSError:
        out.append({"label": "NAS archive", "pct": 0,
                    "free": "unreachable", "grade": "bad"})

    return out


def human(n):
    for unit in ("B", "K", "M", "G", "T"):
        if n < 1024:
            return f"{n:.0f}{unit}"
        n /= 1024
    return f"{n:.0f}P"


def syslog_sources():
    """Hosts that wrote a file today, and any that went quiet."""
    root = Path(SYSLOG_ROOT)
    today = datetime.now().date().isoformat()
    yday = (datetime.now().date() - timedelta(days=1)).isoformat()

    live, quiet = [], []
    if not root.is_dir():
        return {"live": 0, "quiet": []}

    for entry in sorted(root.iterdir()):
        if not entry.is_dir() or entry.name.startswith("."):
            continue
        if entry.name in ("shotgrid", "ems-cloud", "shotgrid-archive"):
            continue
        if (entry / f"{today}.log").exists():
            live.append(entry.name)
        elif (entry / f"{yday}.log").exists():
            # Reported yesterday but not today - the interesting case.
            quiet.append(entry.name)

    return {"live": len(live), "quiet": quiet[:6]}


# ---------------------------------------------------------------- routes

@app.route("/data")
def data():
    fleet = endpoint_fleet()
    fresh = collector_freshness()
    svc = service_status()
    disks = storage()
    sources = syslog_sources()

    problems = (
        [s for s in svc if s["grade"] == "bad"]
        + [f for f in fresh if f["grade"] == "bad"]
        + [d for d in disks if d["grade"] == "bad"]
    )
    warnings = (
        [f for f in fresh if f["grade"] == "warn"]
        + [d for d in disks if d["grade"] == "warn"]
    )

    if problems:
        overall, headline = "bad", f"{len(problems)} issue" + \
                                   ("s" if len(problems) > 1 else "")
    elif warnings or sources["quiet"]:
        n = len(warnings) + len(sources["quiet"])
        overall, headline = "warn", f"{n} warning" + ("s" if n > 1 else "")
    else:
        overall, headline = "ok", "All systems nominal"

    return jsonify({
        "overall": overall,
        "headline": headline,
        "updated": datetime.now().strftime("%H:%M:%S"),
        "date": datetime.now().strftime("%a %d %b"),
        "services": svc,
        "freshness": fresh,
        "fleet": fleet,
        "shotgrid": shotgrid_pulse(),
        "storage": disks,
        "sources": sources,
    })


@app.route("/")
def index():
    return render_template_string(TEMPLATE)


# ---------------------------------------------------------------- template

TEMPLATE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>__ORG__ Infrastructure</title>
<style>
  /* Sized for a display read from across the room. Base is 20px rather
     than the usual 16, and everything scales from it. */
  :root {
    --bg:      #0d1015;
    --panel:   #161b23;
    --raised:  #1e242e;
    --line:    #2a3340;
    --text:    #e4e9f0;
    --dim:     #8998ab;
    --faint:   #5a6878;

    --ok:      #4ec98a;
    --warn:    #e8b84b;
    --bad:     #e8584c;
    --info:    #5aa2dd;

    --ok-bg:   rgba(78,201,138,.12);
    --warn-bg: rgba(232,184,75,.12);
    --bad-bg:  rgba(232,88,76,.14);
  }

  * { box-sizing: border-box; margin: 0; padding: 0; }

  html { font-size: 20px; }

  body {
    background: var(--bg);
    color: var(--text);
    font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI",
                 Roboto, sans-serif;
    height: 100vh;
    overflow: hidden;
    display: flex;
    flex-direction: column;
    -webkit-font-smoothing: antialiased;
  }

  /* ---- status bar ---- */

  .bar {
    display: flex;
    align-items: center;
    gap: 1.6rem;
    padding: .9rem 1.6rem;
    border-bottom: 3px solid var(--line);
    transition: background .6s, border-color .6s;
  }
  .bar.ok   { background: var(--ok-bg);   border-bottom-color: var(--ok); }
  .bar.warn { background: var(--warn-bg); border-bottom-color: var(--warn); }
  .bar.bad  { background: var(--bad-bg);  border-bottom-color: var(--bad); }

  .lamp {
    width: 1.1rem; height: 1.1rem;
    border-radius: 50%;
    flex: none;
  }
  .bar.ok   .lamp { background: var(--ok); }
  .bar.warn .lamp { background: var(--warn); }
  .bar.bad  .lamp { background: var(--bad); animation: pulse 1.4s infinite; }

  @keyframes pulse { 50% { opacity: .25; } }

  .headline {
    font-size: 1.5rem;
    font-weight: 600;
    letter-spacing: -.01em;
  }

  .svc {
    display: flex;
    gap: .55rem;
    margin-left: auto;
  }
  .svc div {
    padding: .3rem .7rem;
    border-radius: 3px;
    font-size: .78rem;
    font-weight: 600;
    letter-spacing: .02em;
    background: var(--raised);
    color: var(--dim);
    border-bottom: 3px solid var(--ok);
  }
  .svc div.bad {
    color: var(--text);
    background: var(--bad-bg);
    border-bottom-color: var(--bad);
  }

  .clock {
    font-variant-numeric: tabular-nums;
    text-align: right;
    line-height: 1.15;
  }
  .clock .t { font-size: 1.35rem; font-weight: 600; }
  .clock .d { font-size: .8rem; color: var(--dim); }

  /* ---- grid ---- */

  .grid {
    flex: 1;
    display: grid;
    grid-template-columns: 1.15fr 1fr 1.5fr;
    grid-template-rows: auto 1fr;
    gap: 1rem;
    padding: 1rem 1.6rem 1.4rem;
    min-height: 0;
  }

  .panel {
    background: var(--panel);
    border: 1px solid var(--line);
    border-radius: 6px;
    padding: 1rem 1.2rem;
    display: flex;
    flex-direction: column;
    min-height: 0;
  }

  .panel h2 {
    font-size: .8rem;
    font-weight: 600;
    letter-spacing: .09em;
    text-transform: uppercase;
    color: var(--faint);
    margin-bottom: .85rem;
    flex: none;
  }

  .span2 { grid-column: span 2; }
  .tall  { grid-row: span 2; }

  /* ---- big numbers ---- */

  .figures {
    display: flex;
    gap: 1.8rem;
  }
  .fig .n {
    font-size: 3.1rem;
    font-weight: 700;
    line-height: 1;
    font-variant-numeric: tabular-nums;
    letter-spacing: -.03em;
  }
  .fig .l {
    font-size: .8rem;
    color: var(--dim);
    margin-top: .3rem;
  }
  .fig .n.ok   { color: var(--ok); }
  .fig .n.warn { color: var(--warn); }
  .fig .n.bad  { color: var(--bad); }
  .fig .n.zero { color: var(--faint); }

  /* ---- rows ---- */

  .rows { display: flex; flex-direction: column; gap: .5rem; }

  .row {
    display: flex;
    align-items: baseline;
    gap: .7rem;
    font-size: .95rem;
  }
  .row .k { color: var(--dim); }
  .row .v {
    margin-left: auto;
    font-weight: 600;
    font-variant-numeric: tabular-nums;
  }
  .row .v.ok   { color: var(--ok); }
  .row .v.warn { color: var(--warn); }
  .row .v.bad  { color: var(--bad); }

  /* ---- meters ---- */

  .meter { margin-bottom: 1rem; }
  .meter:last-child { margin-bottom: 0; }
  .meter .top {
    display: flex;
    justify-content: space-between;
    align-items: baseline;
    margin-bottom: .4rem;
  }
  .meter .name { font-size: .95rem; color: var(--dim); }
  .meter .pct {
    font-size: 1.45rem;
    font-weight: 700;
    font-variant-numeric: tabular-nums;
  }
  .meter .pct.ok   { color: var(--ok); }
  .meter .pct.warn { color: var(--warn); }
  .meter .pct.bad  { color: var(--bad); }
  .track {
    height: .55rem;
    background: var(--raised);
    border-radius: 3px;
    overflow: hidden;
  }
  .fill { height: 100%; transition: width .8s; }
  .fill.ok   { background: var(--ok); }
  .fill.warn { background: var(--warn); }
  .fill.bad  { background: var(--bad); }
  .meter .free { font-size: .78rem; color: var(--faint); margin-top: .3rem; }

  /* ---- activity chart ---- */

  /* The chart grows to fill whatever height the panel has left, so the
     panel never shows dead space on a 16:9 display. */
  .sg-body {
    flex: 1;
    display: flex;
    gap: 1.8rem;
    align-items: stretch;
    min-height: 0;
    margin-bottom: .9rem;
  }
  .sg-body .figures { flex-direction: column; gap: 1.1rem; flex: none; }
  .chart-wrap {
    flex: 1;
    display: flex;
    flex-direction: column;
    min-height: 0;
  }

  .chart {
    flex: 1;
    display: flex;
    align-items: flex-end;
    gap: 3px;
    min-height: 3rem;
    margin-bottom: .5rem;
  }
  .chart div {
    flex: 1;
    background: var(--info);
    border-radius: 2px 2px 0 0;
    min-height: 2px;
    opacity: .75;
    transition: height .8s;
  }
  .chart div:last-child { opacity: 1; background: var(--ok); }
  .axis {
    display: flex;
    justify-content: space-between;
    font-size: .72rem;
    color: var(--faint);
    font-variant-numeric: tabular-nums;
  }

  /* ---- ticker ---- */

  .ticker {
    flex: 1;
    overflow: hidden;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    gap: .25rem;
    min-height: 0;
  }
  .ev {
    display: grid;
    grid-template-columns: 3.4rem 1fr;
    gap: .8rem;
    padding: .42rem .6rem;
    border-left: 3px solid var(--line);
    background: var(--raised);
    border-radius: 0 3px 3px 0;
    font-size: .88rem;
  }
  .ev.create { border-left-color: var(--ok); }
  .ev.change { border-left-color: var(--warn); }
  .ev.delete { border-left-color: var(--bad); }

  .ev .time {
    color: var(--faint);
    font-variant-numeric: tabular-nums;
    font-size: .82rem;
  }
  .ev .what { overflow: hidden; }
  .ev .type { font-weight: 600; }
  .ev.create .type { color: var(--ok); }
  .ev.change .type { color: var(--warn); }
  .ev.delete .type { color: var(--bad); }
  .ev .meta {
    color: var(--dim);
    font-size: .8rem;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .feeds { flex: none; }

  .quiet {
    margin-top: .7rem;
    padding-top: .7rem;
    border-top: 1px solid var(--line);
    font-size: .85rem;
    color: var(--warn);
  }
  .quiet span { color: var(--dim); }

  .none { color: var(--faint); font-size: .9rem; }
</style>
</head>
<body>

<div class="bar" id="bar">
  <div class="lamp"></div>
  <div class="headline" id="headline">Loading</div>
  <div class="svc" id="svc"></div>
  <div class="clock">
    <div class="t" id="time">--:--:--</div>
    <div class="d" id="date"></div>
  </div>
</div>

<div class="grid">

  <div class="panel">
    <h2>Endpoint fleet</h2>
    <div class="figures" style="margin-bottom:1.1rem">
      <div class="fig">
        <div class="n ok" id="f-online">–</div>
        <div class="l">online</div>
      </div>
      <div class="fig">
        <div class="n" id="f-offline">–</div>
        <div class="l">offline</div>
      </div>
      <div class="fig">
        <div class="n" id="f-stale">–</div>
        <div class="l">behind</div>
      </div>
    </div>
    <div class="rows" id="versions"></div>
  </div>

  <div class="panel">
    <h2>Storage</h2>
    <div id="storage"></div>
  </div>

  <div class="panel tall">
    <h2>Production activity</h2>
    <div class="ticker" id="ticker"></div>
  </div>

  <div class="panel span2">
    <h2>ShotGrid events today</h2>
    <div class="sg-body">
      <div class="figures">
        <div class="fig">
          <div class="n" id="sg-total">–</div>
          <div class="l">today</div>
        </div>
        <div class="fig">
          <div class="n" id="sg-hour">–</div>
          <div class="l">this hour</div>
        </div>
      </div>
      <div class="chart-wrap">
        <div class="chart" id="chart"></div>
        <div class="axis"><span>00:00</span><span id="axis-now"></span></div>
      </div>
    </div>
    <div class="feeds">
      <div class="rows" id="freshness"></div>
      <div id="quiet"></div>
    </div>
  </div>

</div>

<script>
const $ = id => document.getElementById(id);

function figClass(n, invert) {
  if (n === 0) return invert ? 'ok' : 'zero';
  return invert ? (n > 5 ? 'bad' : 'warn') : 'ok';
}

async function refresh() {
  let d;
  try {
    d = await (await fetch('/data', {cache: 'no-store'})).json();
  } catch (e) {
    // Network blip or the service restarting. Say so rather than
    // leaving stale numbers on screen looking current.
    $('bar').className = 'bar bad';
    $('headline').textContent = 'Dashboard cannot reach server';
    return;
  }

  $('bar').className = 'bar ' + d.overall;
  $('headline').textContent = d.headline;
  $('time').textContent = d.updated;
  $('date').textContent = d.date;

  $('svc').innerHTML = d.services.map(s =>
    `<div class="${s.grade === 'bad' ? 'bad' : ''}">${s.label}</div>`
  ).join('');

  const f = d.fleet;
  $('f-online').textContent  = f.online;
  $('f-offline').textContent = f.offline;
  $('f-offline').className   = 'n ' + figClass(f.offline, true);
  $('f-stale').textContent   = f.stale;
  $('f-stale').className     = 'n ' + figClass(f.stale, true);

  $('versions').innerHTML = f.versions.map(([v, n], i) =>
    `<div class="row"><span class="k">${v}</span>
     <span class="v ${i === 0 ? 'ok' : 'warn'}">${n}</span></div>`
  ).join('') || '<div class="none">No inventory data</div>';

  $('storage').innerHTML = d.storage.map(s => `
    <div class="meter">
      <div class="top">
        <span class="name">${s.label}</span>
        <span class="pct ${s.grade}">${s.pct}%</span>
      </div>
      <div class="track">
        <div class="fill ${s.grade}" style="width:${s.pct}%"></div>
      </div>
      <div class="free">${s.free} free</div>
    </div>`).join('');

  const sg = d.shotgrid;
  $('sg-total').textContent = sg.total.toLocaleString();
  $('sg-hour').textContent  = sg.last_hour;
  $('sg-hour').className    = 'n ' + (sg.last_hour ? 'ok' : 'zero');

  const peak = Math.max(sg.peak, 1);
  $('chart').innerHTML = sg.buckets.map(v =>
    `<div style="height:${Math.max(2, v / peak * 100)}%"></div>`
  ).join('');
  $('axis-now').textContent =
    String(sg.buckets.length - 1).padStart(2, '0') + ':00';

  $('freshness').innerHTML = d.freshness.map(x =>
    `<div class="row"><span class="k">${x.label}</span>
     <span class="v ${x.grade}">${
       x.minutes === null ? 'no file' : x.minutes + ' min ago'
     }</span></div>`
  ).join('');

  $('quiet').innerHTML = d.sources.quiet.length
    ? `<div class="quiet">Silent today:
       <span>${d.sources.quiet.join(', ')}</span></div>`
    : '';

  $('ticker').innerHTML = sg.recent.map(e => `
    <div class="ev ${e.kind}">
      <div class="time">${e.time}</div>
      <div class="what">
        <div class="type">${e.type}</div>
        <div class="meta">${e.user}${
          e.entity ? ' &middot; ' + e.entity : ''}${
          e.project ? ' &middot; ' + e.project : ''}</div>
      </div>
    </div>`).join('') ||
    '<div class="none">No notable events today</div>';
}

refresh();
setInterval(refresh, 30000);

// A browser left open for weeks drifts. Reload hourly to pick up any
// template change and clear accumulated memory.
setTimeout(() => location.reload(), 3600000);
</script>
</body>
</html>
"""
TEMPLATE = TEMPLATE.replace("__ORG__", ORG)



if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8081, debug=False)
