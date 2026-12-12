#!/usr/bin/env python3
"""
truenas-audit.py - keep a permanent record of who read, wrote, deleted,
renamed or changed permissions on files on a TrueNAS SCALE server, without
flooding the network with syslog.

How it works
  * TrueNAS keeps its own SMB audit database (Shares -> SMB -> Edit ->
    Audit Logging, with a Watch / Ignore list). Nothing is sent by syslog.
  * Every 15 minutes this script (systemd timer on the log server) asks the
    TrueNAS API (audit.query) for the new records only, in pages, and
    writes them to the logs share on the NAS:
        <ARCHIVE_DIR>/truenas-audit/YYYY-MM-DD.log      one readable line each
        <ARCHIVE_DIR>/truenas-audit/YYYY-MM-DD.ndjson   full record (JSON)
  * DELETE, RENAME and PERMISSIONS lines are also sent to Graylog
    (GELF UDP 127.0.0.1:12201) so they are searchable and can alert.
  * Nothing is ever deleted. The cursor only moves forward after the lines
    are safely written, so if the NAS share is down nothing is lost: the
    next run picks up from the same place (TrueNAS keeps >= 7 days).

What is recorded (one line per file access, not per disk I/O)
  READ / WRITE   from the CLOSE record of each opened file, with the bytes
                 read / written while it was open
  DELETE         UNLINK   (".recycle/..." = emptied from the recycle bin)
  RENAME         RENAME   old -> new (moving a file is a rename too)
  PERMISSIONS    SET_ACL  permission (ACL) changed

Usage (as root on the log server)
  sudo ./truenas-audit.py --install     install, config, systemd timer
  sudo nano /etc/nirikshak/truenas-audit.ini   put host + API key
  sudo nirikshak-truenas-audit --probe        test login and show counts
  sudo nirikshak-truenas-audit --sample       one raw record per event type
  sudo nirikshak-truenas-audit --dry-run      show lines, write nothing
  sudo systemctl enable --now nirikshak-truenas-audit.timer

Find things later
  grep 'DELETE' /mnt/syslogs/truenas-audit/2026-01-31.log
  zgrep 'user=jdoe' /mnt/syslogs/truenas-audit/*.log*
  Graylog:  log_type:nas_audit AND nas_action:DELETE
"""
import argparse
import configparser
import fcntl
import fnmatch
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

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

CONF_DIR = "/etc/nirikshak"
CONF = f"{CONF_DIR}/truenas-audit.ini"
STATE_DIR = "/var/lib/nirikshak/truenas-audit"
LOCK = "/run/lock/nirikshak-truenas-audit.lock"
INSTALL_PATH = "/usr/local/sbin/nirikshak-truenas-audit"
UNIT = "nirikshak-truenas-audit"
LOCAL_TZ = ZoneInfo(cfg("TIMEZONE") or _detect_tz())
ARCHIVE_DIR = cfg("ARCHIVE_DIR", "/mnt/syslogs")
PAGE = 2000
DEFAULT_SKIP = (".DS_Store,._*,.AppleDouble,.AppleDB,.AppleDesktop,.localized,Icon\\r,"
                "Thumbs.db,ehthumbs.db,desktop.ini,.TemporaryItems,.Spotlight-V100,.fseventsd")
PAGE_PAUSE = 1.0   # seconds between pages, keeps the TrueNAS API load low

CONFIG_TEMPLATE = """\
# nirikshak-truenas-audit settings. Root-only file (contains the API key).
[truenas]
# TrueNAS address. HTTPS is always used: TrueNAS revokes an API key that
# is ever sent over plain HTTP.
host = truenas.example.local
# API key of a read-only admin user on TrueNAS (see --help).
api_key =
# TrueNAS ships a self-signed certificate. Set "yes" (or ca_file) once it
# has a certificate from the AD CA.
verify_tls = no
ca_file =
# short name used for the folder and the Graylog "source"
name = truenas

[output]
dir = {ARCHIVE_DIR}/truenas-audit
# refuse to write unless this is a mounted share (never fill local disk)
require_mount = {ARCHIVE_DIR}
gelf_host = 127.0.0.1
gelf_port = 12201
# actions also sent to Graylog (READ / WRITE stay on the NAS only)
gelf_actions = DELETE,RENAME,PERMISSIONS

[collect]
# TrueNAS SMB event types to pull
events = CLOSE,UNLINK,RENAME,SET_ACL
# CLOSE with nothing read or written = just browsed / opened: skip it
keep_open_only = no
# first run: how far back to start (TrueNAS keeps at least 7 days)
first_run_days = 7
# Mac / Windows housekeeping files that Finder and Explorer touch on every
# folder view - not real work. Matched on the file name (wildcards allowed).
skip_files = .DS_Store,._*,.AppleDouble,.AppleDB,.AppleDesktop,.localized,Icon\\r,Thumbs.db,ehthumbs.db,desktop.ini,.TemporaryItems,.Spotlight-V100,.fseventsd
"""


def log(msg):
    print(msg, flush=True)


def die(msg, code=1):
    print(f"ERROR: {msg}", file=sys.stderr, flush=True)
    sys.exit(code)


# ------------------------------------------------------------------ config
def load_config():
    if not os.path.exists(CONF):
        die(f"{CONF} not found - run with --install first")
    st = os.stat(CONF)
    if st.st_mode & 0o077:
        os.chmod(CONF, 0o600)
    cp = configparser.ConfigParser()
    cp.read(CONF)
    c = {
        "host": cp.get("truenas", "host", fallback="").strip(),
        "api_key": cp.get("truenas", "api_key", fallback="").strip(),
        "verify_tls": cp.getboolean("truenas", "verify_tls", fallback=False),
        "ca_file": cp.get("truenas", "ca_file", fallback="").strip(),
        "name": cp.get("truenas", "name", fallback="truenas").strip() or "truenas",
        "dir": cp.get("output", "dir", fallback=f"{ARCHIVE_DIR}/truenas-audit").strip(),
        "require_mount": cp.get("output", "require_mount", fallback=ARCHIVE_DIR).strip(),
        "gelf_host": cp.get("output", "gelf_host", fallback="127.0.0.1").strip(),
        "gelf_port": cp.getint("output", "gelf_port", fallback=12201),
        "gelf_actions": {a.strip().upper() for a in
                         cp.get("output", "gelf_actions", fallback="DELETE,RENAME,PERMISSIONS").split(",")
                         if a.strip()},
        "events": [e.strip().upper() for e in
                   cp.get("collect", "events", fallback="CLOSE,UNLINK,RENAME,SET_ACL").split(",")
                   if e.strip()],
        "keep_open_only": cp.getboolean("collect", "keep_open_only", fallback=False),
        "first_run_days": cp.getint("collect", "first_run_days", fallback=7),
        "skip_files": [x.strip().replace("\\r", "\r") for x in cp.get(
            "collect", "skip_files", fallback=DEFAULT_SKIP).split(",") if x.strip()],
    }
    if not c["host"]:
        die(f"set host in {CONF}")
    if not c["api_key"]:
        die(f"set api_key in {CONF}")
    return c


def ssl_ctx(c):
    if c["ca_file"]:
        return ssl.create_default_context(cafile=c["ca_file"])
    if c["verify_tls"]:
        return ssl.create_default_context()
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


# --------------------------------------------------------------- API client
class TrueNAS:
    """JSON-RPC over WebSocket (TrueNAS 24.10+), falling back to the REST
    API (/api/v2.0, deprecated but present on older releases)."""

    def __init__(self, c):
        self.c = c
        self.ws = None
        self.mode = None
        self._id = 0

    def connect(self):
        err = None
        try:
            import websocket  # python3-websocket
            sslopt = {"cert_reqs": ssl.CERT_NONE, "check_hostname": False}
            if self.c["ca_file"]:
                sslopt = {"ca_certs": self.c["ca_file"]}
            elif self.c["verify_tls"]:
                sslopt = {}
            self.ws = websocket.create_connection(
                f"wss://{self.c['host']}/api/current", sslopt=sslopt, timeout=180)
            if self._rpc("auth.login_with_api_key", [self.c["api_key"]]) is not True:
                die("TrueNAS refused the API key (check it, and that its user is enabled)")
            self.mode = "websocket"
            return
        except ImportError:
            err = "python3-websocket not installed"
        except SystemExit:
            raise
        except Exception as e:  # noqa: BLE001 - try REST next
            err = f"{type(e).__name__}: {e}"
            self.ws = None
        # REST fallback
        try:
            self._rest("GET", "/system/info")
            self.mode = "rest"
            log(f"(websocket API not used: {err}; using REST)")
        except urllib.error.HTTPError as e:
            if e.code in (401, 403):
                die("TrueNAS refused the API key (HTTP %d)" % e.code)
            die(f"cannot reach TrueNAS API: websocket: {err}; REST: HTTP {e.code}")
        except Exception as e:  # noqa: BLE001
            die(f"cannot reach TrueNAS at {self.c['host']}: websocket: {err}; REST: {e}")

    def _rpc(self, method, params):
        self._id += 1
        mid = self._id
        self.ws.send(json.dumps({"jsonrpc": "2.0", "id": mid, "method": method, "params": params}))
        while True:
            msg = json.loads(self.ws.recv())
            if msg.get("id") != mid:
                continue  # notification / event
            if "error" in msg and msg["error"]:
                e = msg["error"]
                detail = (e.get("data") or {}).get("reason") or e.get("message")
                raise RuntimeError(f"{method}: {detail}")
            return msg.get("result")

    def _rest(self, verb, path, body=None):
        url = f"https://{self.c['host']}/api/v2.0{path}"
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=verb, headers={
            "Authorization": f"Bearer {self.c['api_key']}",
            "Content-Type": "application/json", "Accept": "application/json"})
        with urllib.request.urlopen(req, context=ssl_ctx(self.c), timeout=180) as r:
            return json.loads(r.read() or b"null")

    def audit_query(self, filters, options):
        data = {"services": ["SMB"], "query-filters": filters, "query-options": options}
        if self.mode == "websocket":
            return self._rpc("audit.query", [data])
        try:
            return self._rest("POST", "/audit/query", data)
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"audit.query: HTTP {e.code} {e.read()[:300]!r}") from None

    def close(self):
        try:
            if self.ws:
                self.ws.close()
        except Exception:  # noqa: BLE001
            pass


def fetch_pages(api, since, events, page=PAGE):
    """Yield pages of SMB audit records with message_timestamp >= since,
    oldest first. Uses the fast SQL path; falls back if it is refused."""
    filters = [["message_timestamp", ">=", since], ["event", "in", events]]
    fast = True
    offset = 0
    while True:
        opts = {"order_by": ["message_timestamp"], "limit": page, "offset": offset}
        if fast:
            opts["force_sql_filters"] = True
        try:
            rows = api.audit_query(filters, opts)
        except RuntimeError:
            if fast:  # older release refused the fast path: plain query
                fast = False
                continue
            raise
        rows = rows or []
        yield rows
        if len(rows) < page:
            return
        offset += len(rows)
        time.sleep(PAGE_PAUSE)


# ------------------------------------------------------------ record → line
def _walk(o, key=""):
    if isinstance(o, dict):
        for k, v in o.items():
            yield from _walk(v, f"{key}.{k}" if key else k)
    elif isinstance(o, list):
        for i, v in enumerate(o):
            yield from _walk(v, f"{key}[{i}]")
    else:
        yield key, o


def _paths(ed):
    """[(key, path)] of every file path found in event_data."""
    out = []
    for k, v in _walk(ed):
        if k.endswith("path") and isinstance(v, str) and v:
            out.append((k, v))
    return out


def _as_num(v):
    if isinstance(v, bool):
        return None
    if isinstance(v, (int, float)):
        return v
    if isinstance(v, str) and v.strip().isdigit():
        return int(v.strip())
    return None


def _num(ed, *words):
    best = None
    for k, v in _walk(ed):
        kl = k.lower()
        n = _as_num(v)
        if n is not None and all(w in kl for w in words):
            best = (best or 0) + n
    return best


def interpret(r):
    """Return (action, details dict) for one audit record, or (None, None)
    to skip it."""
    ev = (r.get("event") or "").upper()
    ed = r.get("event_data") or {}
    sd = r.get("service_data") or {}
    paths = _paths(ed)
    path = paths[0][1] if paths else ""
    d = {"share": sd.get("service") or "", "path": path}

    if ev == "UNLINK":
        a = "DELETE"
        if path.startswith(".recycle/"):
            d["note"] = "emptied from recycle bin"
    elif ev == "RENAME":
        a = "RENAME"
        src = next((p for k, p in paths if "src" in k.lower()), None)
        dst = next((p for k, p in paths if "dst" in k.lower()), None)
        if src is None and len(paths) >= 2:
            src, dst = paths[0][1], paths[1][1]
        d["path"] = src or path
        d["to"] = dst or ""
        if (dst or "").startswith(".recycle/"):
            d["note"] = "deleted to recycle bin"
    elif ev == "SET_ACL":
        a = "PERMISSIONS"
    elif ev in ("CLOSE",):
        rb = _num(ed, "read", "byte")
        wb = _num(ed, "write", "byte")
        rc = _num(ed, "read", "cnt") if rb is None else None
        wc = _num(ed, "write", "cnt") if wb is None else None
        r_any = (rb or 0) > 0 or (rc or 0) > 0
        w_any = (wb or 0) > 0 or (wc or 0) > 0
        if w_any:
            a = "WRITE"
        elif r_any:
            a = "READ"
        else:
            a = "OPEN"
        if rb is not None:
            d["read_bytes"] = rb
        elif rc is not None:
            d["reads"] = rc
        if wb is not None:
            d["written_bytes"] = wb
        elif wc is not None:
            d["writes"] = wc
    elif ev in ("READ", "OFFLOAD_READ"):
        a = "READ"
    elif ev in ("WRITE", "OFFLOAD_WRITE"):
        a = "WRITE"
    else:
        a = ev or "UNKNOWN"
    return a, d


def human(n):
    n = float(n)
    for u in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or u == "TB":
            return f"{n:.0f}{u}" if u == "B" else f"{n:.1f}{u}"
        n /= 1024


def _q(s):
    s = str(s)
    return f'"{s}"' if (" " in s or s == "") else s


def is_junk(d, patterns):
    """True if every path in the record is a Mac/Windows housekeeping file
    (or lives inside one of their folders)."""
    paths = [p for p in (d.get("path"), d.get("to")) if p]
    if not paths or not patterns:
        return False
    for p in paths:
        parts = p.replace("\\", "/").split("/")
        if not any(fnmatch.fnmatchcase(part, pat) for part in parts for pat in patterns):
            return False
    return True


def to_line(r, action, d):
    ts = datetime.fromtimestamp(int(r.get("message_timestamp") or 0), LOCAL_TZ)
    share = d.get("share") or "?"
    path = d.get("path") or "?"
    parts = [ts.strftime("%Y-%m-%d %H:%M:%S"), f"{action:<11}",
             f"user={_q(r.get('username') or '?')}", f"ip={r.get('address') or '?'}",
             f"share={_q(share)}", f"path={_q(path)}"]
    if d.get("to"):
        parts.append(f"to={_q(d['to'])}")
    if d.get("read_bytes"):
        parts.append(f"read={human(d['read_bytes'])}")
    if d.get("written_bytes"):
        parts.append(f"written={human(d['written_bytes'])}")
    if d.get("reads"):
        parts.append(f"reads={d['reads']}")
    if d.get("writes"):
        parts.append(f"writes={d['writes']}")
    parts.append("ok" if r.get("success", True) else "FAILED")
    if d.get("note"):
        parts.append(f"({d['note']})")
    return "  ".join(parts)


# ----------------------------------------------------------------- outputs
class NasWriter:
    def __init__(self, c, dry):
        self.dir = c["dir"]
        self.dry = dry
        self.files = {}
        if dry:
            return
        rm = c["require_mount"]
        if rm and not os.path.ismount(rm):
            die(f"{rm} is not mounted - not writing (nothing lost, will retry next run)", 3)
        os.makedirs(self.dir, mode=0o750, exist_ok=True)

    def _fh(self, day, ext):
        k = (day, ext)
        if k not in self.files:
            self.files[k] = open(os.path.join(self.dir, f"{day}.{ext}"), "a", encoding="utf-8")
        return self.files[k]

    def write(self, r, action, d, line):
        if self.dry:
            print(line)
            return
        day = datetime.fromtimestamp(int(r.get("message_timestamp") or 0), LOCAL_TZ).strftime("%Y-%m-%d")
        self._fh(day, "log").write(line + "\n")
        full = dict(r)
        full["action"] = action
        full["parsed"] = d
        self._fh(day, "ndjson").write(json.dumps(full, separators=(",", ":"), default=str) + "\n")

    def flush(self):
        for f in self.files.values():
            f.flush()
            os.fsync(f.fileno())

    def close(self):
        self.flush()
        for f in self.files.values():
            f.close()
        self.files = {}


class Gelf:
    def __init__(self, c, dry):
        self.on = not dry and bool(c["gelf_host"])
        self.addr = (c["gelf_host"], c["gelf_port"])
        self.actions = c["gelf_actions"]
        self.name = c["name"]
        self.sent = 0
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM) if self.on else None

    def send(self, r, action, d, line):
        if not self.on or action not in self.actions:
            return
        m = {"version": "1.1", "host": self.name, "short_message": line[:900],
             "timestamp": float(r.get("message_timestamp") or time.time()), "level": 5,
             "_log_type": "nas_audit", "_nas_action": action,
             "_nas_user": r.get("username") or "", "_nas_ip": r.get("address") or "",
             "_nas_share": d.get("share") or "", "_nas_path": (d.get("path") or "")[:2000],
             "_nas_to": (d.get("to") or "")[:2000], "_nas_success": bool(r.get("success", True)),
             "_nas_event": r.get("event") or "", "_nas_audit_id": r.get("audit_id") or "",
             # the time it happened on the NAS (local time zone), as readable text, so it is
             # visible even where Graylog shows its own receive time
             "_nas_time": datetime.fromtimestamp(int(r.get("message_timestamp") or time.time()),
                                                 LOCAL_TZ).strftime("%Y-%m-%d %H:%M:%S")}
        if d.get("note"):
            m["_nas_note"] = d["note"]
        try:
            self.sock.sendto(json.dumps(m).encode()[:8000], self.addr)
            self.sent += 1
            if self.sent % 100 == 0:
                time.sleep(0.02)  # be gentle with the UDP input on bursts
        except OSError:
            pass


# ------------------------------------------------------------------- state
def state_path(c):
    return os.path.join(STATE_DIR, f"{c['name']}.json")


def load_state(c):
    try:
        with open(state_path(c)) as f:
            s = json.load(f)
            return int(s["last_ts"]), set(s.get("ids", []))
    except (OSError, ValueError, KeyError):
        return None, set()


def save_state(c, last_ts, ids):
    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    tmp = state_path(c) + ".tmp"
    with open(tmp, "w") as f:
        json.dump({"last_ts": last_ts, "ids": sorted(ids),
                   "saved": datetime.now(LOCAL_TZ).isoformat(timespec="seconds")}, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, state_path(c))


# -------------------------------------------------------------------- run
def collect(c, dry=False, since_override=None):
    last_ts, seen_ids = load_state(c)
    if since_override is not None:
        last_ts, seen_ids = since_override, set()
    if last_ts is None:
        last_ts = int(time.time()) - c["first_run_days"] * 86400
        log(f"first run: starting from {datetime.fromtimestamp(last_ts, LOCAL_TZ):%Y-%m-%d %H:%M} {LOCAL_TZ.key}")

    out = NasWriter(c, dry)
    gelf = Gelf(c, dry)
    api = TrueNAS(c)
    api.connect()
    counts = {}
    total = 0
    cur_ts, cur_ids = last_ts, set(seen_ids)
    try:
        for rows in fetch_pages(api, last_ts, c["events"]):
            for r in rows:
                ts = int(r.get("message_timestamp") or 0)
                aid = r.get("audit_id") or ""
                if ts < last_ts or (ts == last_ts and aid in seen_ids):
                    continue  # already written last run
                total += 1
                action, d = interpret(r)
                if ts > cur_ts:
                    cur_ts, cur_ids = ts, set()
                if ts == cur_ts:
                    cur_ids.add(aid)
                if action is None or (action == "OPEN" and not c["keep_open_only"]):
                    continue
                if is_junk(d, c["skip_files"]):
                    counts["skipped Mac/Windows system files"] = counts.get(
                        "skipped Mac/Windows system files", 0) + 1
                    continue
                line = to_line(r, action, d)
                out.write(r, action, d, line)
                gelf.send(r, action, d, line)
                counts[action] = counts.get(action, 0) + 1
            # page written: make it durable, then move the cursor
            if not dry:
                out.flush()
                save_state(c, cur_ts, cur_ids)
    finally:
        out.close()
        api.close()
    summary = ", ".join(f"{k} {v}" for k, v in sorted(counts.items())) or "nothing new"
    log(f"{c['name']}: {total} new audit records via {api.mode} -> {summary}"
        + ("" if dry else f"; {gelf.sent} sent to Graylog; files in {c['dir']}"))


def probe(c):
    api = TrueNAS(c)
    api.connect()
    log(f"login OK ({api.mode}) to {c['host']}")
    since = int(time.time()) - 3600
    for ev in ["CONNECT", "CLOSE", "READ", "WRITE", "UNLINK", "RENAME", "SET_ACL"]:
        try:
            n = api.audit_query([["message_timestamp", ">=", since], ["event", "=", ev]],
                                {"count": True, "force_sql_filters": True})
        except RuntimeError:
            n = len(api.audit_query([["message_timestamp", ">=", since], ["event", "=", ev]], {}) or [])
        log(f"  last hour  {ev:<8} {n}")
    api.close()
    log("If everything is 0: enable Audit Logging on the shares (Shares -> SMB -> Edit).")


def sample(c):
    api = TrueNAS(c)
    api.connect()
    since = int(time.time()) - 86400
    seen = {}
    for rows in fetch_pages(api, since, ["CONNECT", "CREATE", "CLOSE", "READ", "WRITE", "UNLINK",
                                         "RENAME", "SET_ACL", "SET_ATTR"], page=2000):
        for r in rows:
            seen.setdefault(r.get("event"), r)
        break  # first page is enough
    api.close()
    for ev, r in seen.items():
        print(f"===== {ev}  ->  {interpret(r)[0]}")
        print(json.dumps(r, indent=2, default=str))
    if not seen:
        log("no SMB audit records in the last 24 hours")


# ---------------------------------------------------------------- install
SERVICE = f"""[Unit]
Description=Copy TrueNAS file audit records to the NAS log archive
After=network-online.target
Wants=network-online.target
RequiresMountsFor={ARCHIVE_DIR}

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 {INSTALL_PATH}
Nice=10
IOSchedulingClass=idle
TimeoutStartSec=1h
"""

TIMER = """[Unit]
Description=Every 15 minutes: TrueNAS file audit to NAS

[Timer]
OnBootSec=4min
OnUnitActiveSec=15min
RandomizedDelaySec=60

[Install]
WantedBy=timers.target
"""


def install():
    if os.geteuid() != 0:
        die("run as root")
    me = os.path.realpath(__file__)
    if me != INSTALL_PATH:
        shutil.copy2(me, INSTALL_PATH)
    os.chmod(INSTALL_PATH, 0o750)
    log(f"installed {INSTALL_PATH}")
    os.makedirs(CONF_DIR, mode=0o700, exist_ok=True)
    if not os.path.exists(CONF):
        old = os.umask(0o077)
        with open(CONF, "w") as f:
            f.write(CONFIG_TEMPLATE.replace("{ARCHIVE_DIR}", ARCHIVE_DIR))
        os.umask(old)
        log(f"wrote {CONF} (root-only) - put the TrueNAS host and API key in it")
    else:
        log(f"kept existing {CONF}")
    os.chmod(CONF, 0o600)
    try:
        import websocket  # noqa: F401
        log("python3-websocket present")
    except ImportError:
        r = subprocess.run(["apt-get", "install", "-y", "-q", "python3-websocket"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        log("installed python3-websocket" if r.returncode == 0
            else "python3-websocket not installed - will use the REST API")
    with open(f"/etc/systemd/system/{UNIT}.service", "w") as f:
        f.write(SERVICE)
    with open(f"/etc/systemd/system/{UNIT}.timer", "w") as f:
        f.write(TIMER)
    subprocess.run(["systemctl", "daemon-reload"], check=False)
    log(f"wrote {UNIT}.service and {UNIT}.timer (every 15 min)")
    cp = configparser.ConfigParser()
    cp.read(CONF)
    if cp.get("truenas", "api_key", fallback="").strip():
        subprocess.run(["systemctl", "enable", "--now", f"{UNIT}.timer"], check=False)
        log("timer enabled")
    else:
        log("\nNext:\n"
            f"  1. sudo nano {CONF}        (host + api_key)\n"
            f"  2. sudo {INSTALL_PATH} --probe\n"
            f"  3. sudo systemctl enable --now {UNIT}.timer")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--install", action="store_true", help="install script, config and timer")
    ap.add_argument("--probe", action="store_true", help="test API login, show last-hour counts")
    ap.add_argument("--sample", action="store_true", help="print one raw record per event type")
    ap.add_argument("--dry-run", action="store_true", help="print lines, write nothing, keep cursor")
    ap.add_argument("--since", help='re-read from "YYYY-MM-DD HH:MM" local time (dry-run only)')
    a = ap.parse_args()

    if a.install:
        return install()
    c = load_config()
    if a.probe:
        return probe(c)
    if a.sample:
        return sample(c)
    since = None
    if a.since:
        if not a.dry_run:
            die("--since only with --dry-run (the normal run never re-writes old records)")
        since = int(datetime.strptime(a.since, "%Y-%m-%d %H:%M").replace(tzinfo=LOCAL_TZ).timestamp())
    os.makedirs(os.path.dirname(LOCK), exist_ok=True)
    with open(LOCK, "w") as lk:
        try:
            fcntl.flock(lk, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            log("another run is in progress - exiting")
            return
        collect(c, dry=a.dry_run, since_override=since)


if __name__ == "__main__":
    main()
