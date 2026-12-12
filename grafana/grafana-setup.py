#!/usr/bin/env python3
"""
grafana-setup.py  -  Grafana on the log server: one place for logs, alerts,
network and server health (part of Nirikshak).

Installs and wires up, all on the log server:

    grafana      Grafana OSS + Infinity plugin, port 3000 (or next free)
    prometheus   Prometheus (Ubuntu package), 127.0.0.1:9090, 30-day retention
                 node_exporter for the log server itself
    snmp         snmp_exporter 0.31.0 for switches, core, FortiGate, NAS
    graylog      read-only Graylog user + API token for Grafana
    dashboards   dashboards in folder ORG_NAME (default "Nirikshak"):
                   Overview, Security, Firewall, Network - Switches,
                   Servers, Assets, Windows machines
    check        runs every panel's query through Grafana and lists
                 which Prometheus targets are down and why

Log data is NOT copied: Grafana asks Graylog's search API
(/api/search/aggregate) for counts and tables. Each Graylog query is run
once during setup to read the real CSV column names, so the panels match
what this Graylog returns.

Site settings come from /etc/nirikshak/nirikshak.conf.

Run on the log server as root:

    sudo -E python3 grafana-setup.py                # everything
    sudo -E python3 grafana-setup.py --only check   # health report only
    sudo -E python3 grafana-setup.py --only dashboards,check
    sudo -E python3 grafana-setup.py --snmp-reset   # re-enter SNMP credentials

Asks for: the Graylog admin password ($GL_PASS), a Grafana admin password
on first run ($GRAFANA_PASS), and the SNMP credentials on first run.

Monitored hosts live in /etc/prometheus/targets/*.json - edit those to
add servers or switches; Prometheus picks changes up within a minute and
this script never overwrites them.

Pure Python 3 standard library. Safe to re-run.
"""

import argparse
import base64
import csv
import getpass
import hashlib
import io
import json
import os
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request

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

SERVER_IP   = cfg("SERVER_IP") or _detect_ip()
DOMAIN      = cfg("AD_DOMAIN", "example.local")   # DNS suffix of monitored hosts
TIMEZONE    = cfg("TIMEZONE") or _detect_tz()
ROOT        = os.environ.get("NIRIKSHAK_ROOT", "")          # test prefix for file writes

GL_URL      = os.environ.get("GL_URL", "http://127.0.0.1:9000")
GL_ADMIN    = os.environ.get("GL_USER", "admin")
GL_READER   = "grafana"                               # read-only Graylog user
DEFAULT_STREAM = "000000000000000000000001"
EVENTS_STREAM  = "000000000000000000000002"

GRAFANA_PORTS = [3000, 3001, 3002, 3300]
PROM_LISTEN   = "127.0.0.1:9090"
PROM_RETENTION = cfg("PROM_RETENTION", "30d")
SNMP_LISTEN   = "127.0.0.1:9116"
SNMP_VERSION  = "0.31.0"
WIN_EXPORTER_VERSION = "0.32.0"
INFINITY_PLUGIN = "yesoreyeram-infinity-datasource"

DS_PROM    = {"type": "prometheus", "uid": "nirikshak-prometheus"}
DS_GRAYLOG = {"type": INFINITY_PLUGIN, "uid": "nirikshak-graylog"}
DS_FGT     = {"type": INFINITY_PLUGIN, "uid": "nirikshak-fortigate"}

# FortiGate device inventory (the GUI's Assets view), read with a read-only
# REST API token. Set FGT_URL / FGT_TOKEN to skip the questions.
FGT_DEFAULT_URL = cfg("FORTIGATE_URL", f"https://firewall.{DOMAIN}")
FGT_DEVICE_PATH = "/api/v2/monitor/user/device/query"
FGT = None                                   # {"url", "token", "columns"} once configured

STATE_DIR = "/etc/nirikshak/grafana"

# Starting targets. Written to /etc/prometheus/targets/<group>.json only if
# the file does not exist yet - edit those files afterwards, not this list.
TARGETS = {
    "node":          ["localhost:9100"],
    # servers (default: the domain controllers); discovery adds more
    "windows":       [f"{h}.{DOMAIN}:9182" if "." not in h and ":" not in h else h
                      for h in cfg_list("WINDOWS_SERVERS", cfg("DC_HOSTS", "dc01,dc02"))],
    "windows_ws":    [],                                              # workstations; discovery fills it
    "fortigate_api": [],                                              # filled by the fortigate stage
    "snmp_switch":   cfg_list("SNMP_SWITCHES"),                       # access switches
    "snmp_core":     cfg_list("SNMP_CORE"),                           # core switches (Arista)
    "snmp_firewall": cfg_list("SNMP_FIREWALL"),                       # FortiGate
    "snmp_nas":      cfg_list("SNMP_NAS"),                            # NAS / Linux (UCD-SNMP)
}
SNMP_JOBS = {
    # job: (modules from snmp.yml / nirikshak.yml, credentials name)
    "snmp_switch":   ("if_mib,system", "nirikshak"),
    "snmp_core":     ("if_mib,system,arista_sw", "nirikshak"),
    "snmp_firewall": ("if_mib,system,nirikshak_fortigate", "nirikshak_firewall"),
    "snmp_nas":      ("if_mib,system,ucd_system_stats,ucd_memory,ucd_la_table", "nirikshak_nas"),
}

# FortiGate system scalars (FORTINET-FORTIGATE-MIB fgSystemInfo)
FORTIGATE_MODULE = """  nirikshak_fortigate:
    walk:
    - 1.3.6.1.4.1.12356.101.4.1
    metrics:
    - name: fgSysCpuUsage
      oid: 1.3.6.1.4.1.12356.101.4.1.3
      type: gauge
      help: FortiGate CPU usage percent
    - name: fgSysMemUsage
      oid: 1.3.6.1.4.1.12356.101.4.1.4
      type: gauge
      help: FortiGate memory usage percent
    - name: fgSysDiskUsage
      oid: 1.3.6.1.4.1.12356.101.4.1.6
      type: gauge
      help: FortiGate disk usage in MB
    - name: fgSysSesCount
      oid: 1.3.6.1.4.1.12356.101.4.1.8
      type: gauge
      help: FortiGate active session count
"""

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


class Fatal(Exception):
    pass

# ================================================================= helpers

def P(path):
    """Real path for a file this script writes (NIRIKSHAK_ROOT prefix for tests)."""
    return ROOT + path


def run(cmd, check=False, quiet=False, env=None):
    if DRY:
        info(f"[dry-run] {' '.join(cmd)}")
        return 0, ""
    p = subprocess.run(cmd, capture_output=True, text=True, env=env)
    out = (p.stdout + p.stderr).strip()
    if check and p.returncode != 0:
        raise Fatal(f"{' '.join(cmd)} failed: {out[-400:]}")
    return p.returncode, out


def read(path, default=""):
    try:
        with open(P(path)) as f:
            return f.read()
    except OSError:
        return default


def write(path, content, mode=0o644, owner=None, overwrite=True):
    """Write a file if its content changed. Returns True if it was written."""
    path_ = P(path)
    if os.path.exists(path_):
        if not overwrite:
            return False
        if read(path) == content:
            return False
    if DRY:
        info(f"[dry-run] write {path}")
        return True
    os.makedirs(os.path.dirname(path_), exist_ok=True)
    with open(path_, "w") as f:
        f.write(content)
    os.chmod(path_, mode)
    if owner and not ROOT:
        shutil.chown(path_, *owner)
    return True


def http(url, method="GET", body=None, headers=None, auth=None, timeout=60, insecure=False):
    data = None
    if body is not None:
        data = body if isinstance(body, bytes) else (
            body.encode() if isinstance(body, str) else json.dumps(body).encode())
    req = urllib.request.Request(url, data=data, method=method)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    if auth:
        req.add_header("Authorization", "Basic " + base64.b64encode(
            f"{auth[0]}:{auth[1]}".encode()).decode())
    ctx = None
    if insecure:                                   # FortiGate admin certificate is self-signed
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            return r.status, r.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")
    except (urllib.error.URLError, socket.timeout, ConnectionError) as e:
        return 0, str(getattr(e, "reason", e))


def jload(raw):
    try:
        return json.loads(raw) if raw.strip() else {}
    except json.JSONDecodeError:
        return {"_raw": raw}


def gl(method, path, body=None, auth=None, accept="application/json", allow=(200, 201, 204)):
    """Graylog API as admin (or the given auth)."""
    if DRY and method != "GET":
        info(f"[dry-run] Graylog {method} {path}")
        return {}
    code, raw = http(GL_URL + "/api" + path, method, body, {
        "Content-Type": "application/json", "Accept": accept,
        "X-Requested-By": "grafana-setup"}, auth or (GL_ADMIN, GL_PASS))
    if code not in allow:
        raise Fatal(f"Graylog {method} {path} -> HTTP {code}: {raw[:300]}")
    return raw if accept != "application/json" else jload(raw)


def port_in_use(port):
    with socket.socket() as s:
        s.settimeout(0.5)
        return s.connect_ex(("127.0.0.1", port)) == 0


def owner_of(port):
    code, out = run(["ss", "-ltnpH", f"sport = :{port}"], quiet=True)
    m = re.search(r'users:\(\("([^"]+)"', out or "")
    return m.group(1) if m else "?"

# ============================================================ stage: install

def apt_installed(pkg):
    code, out = run(["dpkg-query", "-W", "-f=${Status}", pkg], quiet=True)
    return "install ok installed" in (out or "")


def stage_install():
    head("install: Grafana, Prometheus, node_exporter, snmp_exporter")
    env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")

    # Grafana apt repository
    if not os.path.exists(P("/etc/apt/sources.list.d/grafana.list")):
        code, key = http("https://apt.grafana.com/gpg.key")
        if code != 200:
            raise Fatal(f"cannot reach apt.grafana.com ({code}) - this server needs internet access")
        if not DRY:
            os.makedirs(P("/etc/apt/keyrings"), exist_ok=True)
            p = subprocess.run(["gpg", "--dearmor", "-o", P("/etc/apt/keyrings/grafana.gpg"), "--yes"],
                               input=key.encode(), capture_output=True)
            if p.returncode != 0:
                raise Fatal("gpg --dearmor failed: " + p.stderr.decode()[:200])
        write("/etc/apt/sources.list.d/grafana.list",
              "deb [signed-by=/etc/apt/keyrings/grafana.gpg] https://apt.grafana.com stable main\n")
        ok("Grafana apt repository added")

    wanted = [p for p in ("grafana", "prometheus", "prometheus-node-exporter")
              if not apt_installed(p)]
    if wanted:
        info(f"installing {', '.join(wanted)} (a few minutes)")
        run(["apt-get", "update", "-q"], check=True, env=env)
        run(["apt-get", "install", "-y", "-q", *wanted], check=True, env=env)
        ok(f"installed {', '.join(wanted)}")
    else:
        ok("grafana, prometheus, prometheus-node-exporter already installed")

    # Infinity plugin (reads Graylog's API)
    if os.path.isdir(P(f"/var/lib/grafana/plugins/{INFINITY_PLUGIN}")):
        ok("Infinity plugin already installed")
    else:
        cli = ["grafana", "cli"] if shutil.which("grafana") else ["grafana-cli"]
        run([*cli, "--homepath", "/usr/share/grafana", "--pluginsDir", "/var/lib/grafana/plugins",
             "plugins", "install", INFINITY_PLUGIN], check=True)
        run(["chown", "-R", "grafana:grafana", "/var/lib/grafana/plugins"])
        ok("Infinity plugin installed")

    # snmp_exporter from the official release, checksum-verified
    have = ""
    if os.path.exists(P("/usr/local/bin/snmp_exporter")):
        code, have = run([P("/usr/local/bin/snmp_exporter"), "--version"], quiet=True)
    if SNMP_VERSION in (have or ""):
        ok(f"snmp_exporter {SNMP_VERSION} already installed")
    elif not DRY:
        base = f"https://github.com/prometheus/snmp_exporter/releases/download/v{SNMP_VERSION}"
        name = f"snmp_exporter-{SNMP_VERSION}.linux-amd64.tar.gz"
        code, sums = http(f"{base}/sha256sums.txt")
        req = urllib.request.Request(f"{base}/{name}")
        with urllib.request.urlopen(req, timeout=300) as r:
            blob = r.read()
        want = next((l.split()[0] for l in sums.splitlines() if l.endswith(name)), None)
        if code != 200 or hashlib.sha256(blob).hexdigest() != want:
            raise Fatal("snmp_exporter download failed or checksum mismatch")
        with tarfile.open(fileobj=io.BytesIO(blob)) as t:
            folder = f"snmp_exporter-{SNMP_VERSION}.linux-amd64"
            binary = t.extractfile(f"{folder}/snmp_exporter").read()
            default_yml = t.extractfile(f"{folder}/snmp.yml").read().decode()
        os.makedirs(P("/usr/local/bin"), exist_ok=True)
        with open(P("/usr/local/bin/snmp_exporter"), "wb") as f:
            f.write(binary)
        os.chmod(P("/usr/local/bin/snmp_exporter"), 0o755)
        write("/etc/snmp_exporter/snmp.yml", default_yml)
        ok(f"snmp_exporter {SNMP_VERSION} installed (checksum verified)")
    else:
        info(f"[dry-run] download snmp_exporter {SNMP_VERSION}")

# ============================================================ stage: snmp

def ask(prompt, default=None, secret=False):
    shown = f"{prompt}" + (f" [{default}]" if default and not secret else "") + ": "
    while True:
        v = getpass.getpass(shown) if secret else input(shown)
        v = v.strip() or (default or "")
        if v:
            return v


def ask_snmp_auth(label, env_prefix):
    # Non-interactive: SNMP_COMMUNITY (all devices) or SNMP_COMMUNITY_FIREWALL /
    # SNMP_COMMUNITY_NAS for devices that differ.
    var = f"SNMP_COMMUNITY{env_prefix}"
    if not os.environ.get(var):
        var = "SNMP_COMMUNITY"
    community = os.environ.get(var)
    if community:
        info(f"using the community string from ${var} for {label}")
        return {"version": 2, "community": community}
    print(f"\n  SNMP credentials for {label}")
    while True:
        ver = ask("    SNMP version: type 2c or 3", "2c").lower()
        if ver in ("2", "2c", "v2", "v2c", "3", "v3"):
            break
        print("    please type 2c or 3 (the community string is asked next)")
    if ver.startswith(("2", "v2")):
        return {"version": 2, "community": ask("    community string (hidden)", secret=True)}
    return {
        "version": 3,
        "username": ask("    v3 username"),
        "security_level": "authPriv",
        "auth_protocol": ask("    auth protocol (SHA, SHA256, MD5)", "SHA").upper(),
        "password": ask("    auth password", secret=True),
        "priv_protocol": ask("    privacy protocol (AES, AES256, DES)", "AES").upper(),
        "priv_password": ask("    privacy password", secret=True),
    }


def auth_yaml(name, a):
    lines = [f"  {name}:"]
    for k, v in a.items():
        lines.append(f"    {k}: {json.dumps(v)}")      # JSON strings are valid YAML
    return "\n".join(lines)


def stage_snmp(reset):
    head("snmp: switches, core, FortiGate, NAS")
    path = "/etc/snmp_exporter/nirikshak.yml"
    existing = read(path)
    if not existing and not any(TARGETS[k] for k in ("snmp_switch", "snmp_core", "snmp_firewall", "snmp_nas")):
        info("no SNMP devices in nirikshak.conf (SNMP_SWITCHES / SNMP_CORE / SNMP_FIREWALL / SNMP_NAS) - skipped")
        return
    if existing and not reset:
        ok("SNMP credentials already configured (--snmp-reset to change)")
    else:
        if DRY:
            info("[dry-run] would ask for SNMP credentials")
            return
        info("Switches and the core use the same credentials; firewall and NAS can differ.")
        sw = ask_snmp_auth("the switches (Nexus + Arista core)", "")
        if os.environ.get("SNMP_COMMUNITY"):
            fw = ask_snmp_auth("the FortiGate", "_FIREWALL")
            nas = ask_snmp_auth("the NAS", "_NAS")
        else:
            same = ask("\n  Use the same credentials for the FortiGate and the NAS? (y/n)", "y")
            if same.lower().startswith("y"):
                fw = nas = sw
            else:
                fw = ask_snmp_auth("the FortiGate", "_FIREWALL")
                nas = ask_snmp_auth("the NAS", "_NAS")
        content = ("# written by grafana-setup.py - SNMP credentials, keep private\n"
                   "auths:\n" + "\n".join([auth_yaml("nirikshak", sw), auth_yaml("nirikshak_firewall", fw),
                                           auth_yaml("nirikshak_nas", nas)])
                   + "\nmodules:\n" + FORTIGATE_MODULE)
        write(path, content, mode=0o640, owner=("root", "prometheus"))
        ok(f"credentials saved to {path} (readable by root and prometheus only)")

    unit = f"""[Unit]
Description=Prometheus SNMP exporter (switches, FortiGate, NAS)
After=network-online.target

[Service]
User=prometheus
ExecStart=/usr/local/bin/snmp_exporter --config.file=/etc/snmp_exporter/snmp.yml --config.file=/etc/snmp_exporter/nirikshak.yml --web.listen-address={SNMP_LISTEN}
Restart=on-failure

[Install]
WantedBy=multi-user.target
"""
    changed = write("/etc/systemd/system/snmp_exporter.service", unit)
    code, out = run(["/usr/local/bin/snmp_exporter", "--dry-run",
                     "--config.file=/etc/snmp_exporter/snmp.yml",
                     "--config.file=/etc/snmp_exporter/nirikshak.yml"])
    if code != 0:
        raise Fatal(f"snmp_exporter rejected its config: {out[-300:]}")
    ok("snmp_exporter config valid")
    if changed:
        run(["systemctl", "daemon-reload"], check=True)
    run(["systemctl", "enable", "snmp_exporter"], check=True)
    run(["systemctl", "restart", "snmp_exporter"], check=True)
    ok(f"snmp_exporter running on {SNMP_LISTEN}")

# ======================================================= stage: prometheus

def prometheus_config():
    jobs = [
        "  - job_name: prometheus\n    static_configs:\n      - targets: ['127.0.0.1:9090']",
        "  - job_name: snmp_exporter\n    static_configs:\n      - targets: ['" + SNMP_LISTEN + "']",
    ]
    jobs.append("  - job_name: fortigate_api\n    scrape_timeout: 50s\n    file_sd_configs:\n"
                "      - files: ['/etc/prometheus/targets/fortigate_api.json']")
    jobs.append("  - job_name: node\n    file_sd_configs:\n"
                "      - files: ['/etc/prometheus/targets/node.json']")
    for job in ("windows", "windows_ws"):
        # instance = short machine name (pc016), not pc016.<domain>:9182
        jobs.append(f"""  - job_name: {job}
    scrape_timeout: 30s
    file_sd_configs:
      - files: ['/etc/prometheus/targets/{job}.json']
    relabel_configs:
      - source_labels: [__address__]
        regex: '([A-Za-z][^.:]*)[.:].*'
        target_label: instance
        replacement: '$1'""")
    for job, (modules, auth) in SNMP_JOBS.items():
        jobs.append(f"""  - job_name: {job}
    scrape_interval: 2m
    scrape_timeout: 90s
    metrics_path: /snmp
    params:
      module: [{modules}]
      auth: [{auth}]
    file_sd_configs:
      - files: ['/etc/prometheus/targets/{job}.json']
    relabel_configs:
      - source_labels: [__address__]
        target_label: __param_target
      - source_labels: [__param_target]
        target_label: instance
      - target_label: __address__
        replacement: {SNMP_LISTEN}""")
    return ("# written by grafana-setup.py - add hosts in /etc/prometheus/targets/*.json\n"
            "global:\n  scrape_interval: 1m\n  evaluation_interval: 1m\n\n"
            "scrape_configs:\n" + "\n\n".join(jobs) + "\n")


def stage_prometheus():
    head("prometheus: targets and retention")
    for group, hosts in TARGETS.items():
        content = json.dumps([{"targets": hosts, "labels": {"group": group}}], indent=2) + "\n"
        if write(f"/etc/prometheus/targets/{group}.json", content, overwrite=False):
            info(f"targets/{group}.json created: {', '.join(hosts)}")
    cfg = prometheus_config()
    if read("/etc/prometheus/prometheus.yml") and "grafana-setup.py" not in read("/etc/prometheus/prometheus.yml"):
        if not DRY:
            shutil.copy2(P("/etc/prometheus/prometheus.yml"),
                         P(f"/etc/prometheus/prometheus.yml.orig-{time.strftime('%Y%m%d')}"))
    changed = write("/etc/prometheus/prometheus.yml", cfg)
    if shutil.which("promtool") and not DRY:
        code, out = run(["promtool", "check", "config", P("/etc/prometheus/prometheus.yml")])
        if code != 0:
            raise Fatal(f"promtool rejected the config: {out[-300:]}")
        ok("prometheus.yml valid (promtool)")
    args = f'ARGS="--web.listen-address={PROM_LISTEN} --storage.tsdb.retention.time={PROM_RETENTION}"\n'
    changed |= write("/etc/default/prometheus",
                     "# written by grafana-setup.py\n" + args)
    if changed:
        run(["systemctl", "restart", "prometheus"], check=True)
    run(["systemctl", "enable", "--now", "prometheus", "prometheus-node-exporter"], check=True)
    ok(f"Prometheus on {PROM_LISTEN}, keeps {PROM_RETENTION}")

# ========================================================== stage: graylog

def token_path():
    return f"{STATE_DIR}/graylog-token"


def token_works(tok):
    code, _ = http(GL_URL + "/api/system", "GET", None,
                   {"Accept": "application/json"}, (tok, "token"))
    return code == 200


def share_view(grn, user_id):
    """Add a 'view' grant for the user without dropping existing grants."""
    prep = gl("POST", f"/authz/shares/entities/{grn}/prepare", {})
    selected = dict(prep.get("selected_grantee_capabilities") or {})
    for s in prep.get("active_shares") or []:
        selected.setdefault(s.get("grantee"), s.get("capability"))
    grantee = f"grn::::user:{user_id}"
    if selected.get(grantee) in ("view", "manage", "own"):
        return False
    selected[grantee] = "view"
    gl("POST", f"/authz/shares/entities/{grn}", {"selected_grantee_capabilities": selected})
    return True


def stage_graylog():
    head("graylog: read-only API token for Grafana")
    saved = read(token_path()).strip()
    if saved and token_works(saved):
        ok("existing Grafana token for Graylog still works")
        return saved
    tok = None
    try:
        users = gl("GET", "/users").get("users", [])
        u = next((x for x in users if x.get("username") == GL_READER), None)
        if not u:
            body = {"username": GL_READER, "password": secrets.token_urlsafe(24),
                    "email": cfg("GRAFANA_ADMIN_EMAIL", "admin@localhost"), "first_name": "Grafana",
                    "last_name": "Read-only", "roles": ["Reader"], "permissions": [],
                    "timezone": TIMEZONE, "session_timeout_ms": 3600000}
            try:
                gl("POST", "/users", body)
            except Fatal as e:
                if "entity cannot be null" not in str(e):
                    raise
                gl("POST", "/users", {"entity": body})
            u = next(x for x in gl("GET", "/users").get("users", []) if x.get("username") == GL_READER)
            ok(f"created Graylog user '{GL_READER}' (Reader role)")
        uid = u["id"]
        for sid, label in ((DEFAULT_STREAM, "Default Stream"), (EVENTS_STREAM, "All Events")):
            try:
                if share_view(f"grn::::stream:{sid}", uid):
                    ok(f"'{GL_READER}' may read {label}")
            except Fatal as e:
                warn(f"could not share {label} with '{GL_READER}': {str(e)[:120]}")
        r = gl("POST", f"/users/{uid}/tokens/grafana-{time.strftime('%Y%m%d')}", {})
        tok = r.get("token")
        if tok and not token_works(tok):
            tok = None
    except Fatal as e:
        warn(f"read-only user setup failed ({str(e)[:150]})")
    if not tok:
        warn("falling back to an API token for the Graylog admin account - "
             "works, but has full rights; fix the read-only user later")
        me = gl("GET", f"/users/{GL_ADMIN}")
        r = gl("POST", f"/users/{me.get('id', GL_ADMIN)}/tokens/grafana-{time.strftime('%Y%m%d')}", {})
        tok = r.get("token")
    if not tok and not DRY:
        raise Fatal("could not create a Graylog API token")
    write(token_path(), (tok or "dry-run") + "\n", mode=0o600)
    ok(f"token stored in {token_path()} (root only)")
    return tok or "dry-run"

# ========================================================== stage: windows
#
# Every Windows machine already sends its event log to Graylog. A timer asks
# Graylog for those host names every 15 minutes, checks which ones answer on
# the windows_exporter port, and writes the Prometheus target files:
#   windows.json     servers (kept for 30 days after last answer -> shown as down)
#   windows_ws.json  workstations (kept 7 days -> shown as offline, never alarmed)
# Hand-added entries in windows.json are kept.

WIN_DISCOVERY = "/usr/local/sbin/nirikshak-windows-targets"
WIN_DISCOVERY_SCRIPT = r'''#!/usr/bin/env python3
# written by grafana-setup.py - finds Windows machines running windows_exporter
import base64, concurrent.futures as cf, csv, io, json, os, re, sys, time, urllib.request

GL_URL = "@GL_URL@"
DOMAIN = "@DOMAIN@"
TOKEN_FILE = "@STATE_DIR@/graylog-token"
TARGETS = "/etc/prometheus/targets"
STATE = "/var/lib/nirikshak-grafana/windows-seen.json"
PORT = 9182
KEEP = {"server": 30 * 86400, "workstation": 7 * 86400}
NOPROXY = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def graylog_hosts():
    tok = open(TOKEN_FILE).read().strip()
    body = {"query": "_exists_:EventID AND _exists_:Channel", "streams": [],
            "timerange": {"type": "relative", "range": 7 * 86400},
            "group_by": [{"field": "source", "limit": 5000}],
            "metrics": [{"function": "count", "sort": "desc"}]}
    req = urllib.request.Request(GL_URL + "/api/search/aggregate", json.dumps(body).encode(), method="POST")
    req.add_header("Authorization", "Basic " + base64.b64encode(f"{tok}:token".encode()).decode())
    req.add_header("Content-Type", "application/json")
    req.add_header("Accept", "text/csv")
    req.add_header("X-Requested-By", "nirikshak-windows-targets")
    with NOPROXY.open(req, timeout=120) as r:
        rows = list(csv.reader(io.StringIO(r.read().decode(errors="replace"))))[1:]
    names = set()
    for row in rows:
        n = (row[0] if row else "").strip().lower()
        if re.fullmatch(r"[a-z][a-z0-9-]*(\.[a-z0-9-]+)*", n):
            names.add(n.split(".")[0])
    return names


def kind_of(text):
    m = re.search(r'^windows_os_info\{([^}]*)\}', text, re.M)
    if not m:
        return None
    labels = dict(re.findall(r'(\w+)="([^"]*)"', m.group(1)))
    desc = (labels.get("installation_type", "") + " " + labels.get("product", "")).lower()
    return "server" if "server" in desc else "workstation"


def fetch(url):
    with NOPROXY.open(url, timeout=8) as r:
        return r.read(8_000_000).decode(errors="replace")


def probe(name):
    for host in (f"{name}.{DOMAIN}", name):
        base = f"http://{host}:{PORT}/metrics"
        try:
            text = fetch(base + "?collect[]=os")
        except Exception:
            continue
        if "windows_" not in text:
            continue
        kind = kind_of(text)
        if kind is None:                       # os_info lives in another collector on this version
            try:
                kind = kind_of(fetch(base))
            except Exception:
                pass
        if kind is None:                       # last resort: the name
            kind = "server" if re.match(r"(dc\d|.*(srv|svr|server))", name) else "workstation"
        return name, f"{host}:{PORT}", kind
    return None


def load(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def save(path, data):
    text = json.dumps(data, indent=2, sort_keys=True) + "\n"
    try:
        if open(path).read() == text:
            return False
    except OSError:
        pass
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        f.write(text)
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)
    return True


def main():
    now = time.time()
    seen = load(STATE, {})
    try:
        names = graylog_hosts()
    except Exception as e:
        print(f"Graylog query failed: {e}", file=sys.stderr)
        return 1
    names |= set(seen)                         # re-check machines found before
    with cf.ThreadPoolExecutor(32) as pool:
        found = [r for r in pool.map(probe, sorted(names)) if r]
    for name, target, kind in found:
        seen[name] = {"target": target, "kind": kind, "last": now}
    seen = {n: v for n, v in seen.items() if now - v["last"] < KEEP[v["kind"]]}
    os.makedirs(os.path.dirname(STATE), exist_ok=True)
    save(STATE, seen)

    auto = {v["target"] for v in seen.values()}
    manual = []
    for grp in load(f"{TARGETS}/windows.json", []):
        if not grp.get("labels", {}).get("discovered"):
            manual += [t for t in grp.get("targets", []) if t not in auto]
    servers = sorted(v["target"] for v in seen.values() if v["kind"] == "server")
    stations = sorted(v["target"] for v in seen.values() if v["kind"] == "workstation")
    win = []
    if manual:
        win.append({"targets": sorted(set(manual)), "labels": {"group": "windows"}})
    if servers:
        win.append({"targets": servers, "labels": {"group": "windows", "discovered": "yes"}})
    save(f"{TARGETS}/windows.json", win)
    save(f"{TARGETS}/windows_ws.json",
         [{"targets": stations, "labels": {"group": "windows_ws", "discovered": "yes"}}] if stations else [])
    print(f"{len(names)} Windows hosts in Graylog, {len(found)} answer on {PORT}: "
          f"{len(servers)} servers, {len(stations)} workstations known")
    return 0


if __name__ == "__main__":
    sys.exit(main())
'''

WIN_DISCOVERY_UNITS = {
    "/etc/systemd/system/nirikshak-windows-targets.service": f"""[Unit]
Description=Find Windows machines running windows_exporter (grafana-setup.py)
After=network-online.target graylog-server.service

[Service]
Type=oneshot
ExecStart={WIN_DISCOVERY}
""",
    "/etc/systemd/system/nirikshak-windows-targets.timer": """[Unit]
Description=Refresh Windows targets every 15 minutes

[Timer]
OnBootSec=3min
OnUnitActiveSec=15min

[Install]
WantedBy=timers.target
""",
}


def stage_windows():
    head("windows: find machines running windows_exporter")
    script = (WIN_DISCOVERY_SCRIPT.replace("@GL_URL@", GL_URL).replace("@DOMAIN@", DOMAIN)
              .replace("@STATE_DIR@", STATE_DIR))
    changed = write(WIN_DISCOVERY, script, mode=0o755)
    for path, text in WIN_DISCOVERY_UNITS.items():
        changed |= write(path, text)
    if changed:
        run(["systemctl", "daemon-reload"], check=True)
    run(["systemctl", "enable", "--now", "nirikshak-windows-targets.timer"], check=True)
    code, out = run([P(WIN_DISCOVERY)])
    (ok if code == 0 else warn)(f"discovery: {out.strip()[-200:] or 'ran'}")
    info("refreshes every 15 min - machines appear in Grafana as windows_exporter reaches them")

# ======================================================== stage: fortigate
#
# The device list in the FortiGate GUI (Assets: hostname, OS, vendor, MAC,
# FortiClient user, online) is the firewall's device store. Traffic logs carry
# only parts of it, so Grafana reads it from the REST API instead.

# (column, keys FortiOS may use for it - the first one present wins, Infinity type)
FGT_COLUMNS = [
    ("Device",           ["hostname", "host_name", "name"], "string"),
    ("Type",             ["hardware_type", "device_type", "hardware_family", "type"], "string"),
    ("OS",               ["os_name", "os"], "string"),
    ("OS version",       ["os_version"], "string"),
    ("Vendor",           ["hardware_vendor", "vendor"], "string"),
    ("IP address",       ["ipv4_address", "ip", "ipv4"], "string"),
    ("MAC",              ["mac", "master_mac"], "string"),
    ("FortiClient user", ["forticlient_username", "forticlient_user", "ems_user"], "string"),
    ("User",             ["user", "unauth_user", "user_name", "username"], "string"),
    ("Interface",        ["detected_interface", "interface"], "string"),
    ("Online",           ["is_online", "online"], "string"),
    ("Last seen",        ["last_seen"], "timestamp_epoch_s"),
]
FGT_SETUP_HELP = f"""
  Create a read-only API user on the FortiGate (CLI), then run this stage again:

    config system accprofile
        edit "grafana-ro"
            set secfabgrp read
            set ftviewgrp read
            set authgrp read
            set sysgrp read
            set netgrp read
            set loggrp read
            set fwgrp read
            set vpngrp read
        next
    end
    config system api-user
        edit "grafana"
            set accprofile "grafana-ro"
            set vdom "root"
            config trusthost
                edit 1
                    set ipv4-trusthost {SERVER_IP} 255.255.255.255
                next
            end
        next
    end
    execute api-user generate-key grafana

  The last command prints the token (shown once). HTTPS admin access must be
  allowed on the interface the log server reaches. If the admin GUI is not on 443,
  give the URL with the port, e.g. https://192.0.2.1:8443
"""


def fgt_path():
    return f"{STATE_DIR}/fortigate-api.json"


def fgt_fetch(url, token):
    code, raw = http(url.rstrip("/") + FGT_DEVICE_PATH, "GET", None,
                     {"Authorization": f"Bearer {token}", "Accept": "application/json"},
                     timeout=60, insecure=True)
    body = jload(raw)
    if code != 200 or not isinstance(body.get("results"), list):
        return None, f"HTTP {code}: {raw[:160]}"
    return body["results"], None


def fgt_discover(results):
    """Pick, per column, the key this FortiOS actually returns."""
    seen = {}
    for r in results[:500]:
        for k, v in r.items():
            if not isinstance(v, (dict, list)) and v not in (None, ""):
                seen[k] = seen.get(k, 0) + 1
    cols = []
    for name, keys, typ in FGT_COLUMNS:
        key = next((k for k in keys if k in seen), None)
        if key:
            cols.append([name, key, typ])
    used = {c[1] for c in cols}
    return cols, sorted(k for k in seen if k not in used)


def stage_fortigate(asked):
    """asked: the stage was named on the command line, so prompt if needed."""
    global FGT
    head("fortigate: device inventory over the REST API")
    saved = jload(read(fgt_path()) or "{}")
    url = os.environ.get("FGT_URL") or saved.get("url")
    token = os.environ.get("FGT_TOKEN") or saved.get("token")
    if not (url and token):
        if not asked or not sys.stdin.isatty():
            info("not set up - device names in Grafana come from logs only. "
                 "Run with --only fortigate,dashboards to add it.")
            return None
        print(FGT_SETUP_HELP)
        url = input(f"FortiGate admin URL [{FGT_DEFAULT_URL}] (or 'skip'): ").strip() or FGT_DEFAULT_URL
        if url.lower() == "skip":
            return None
        if not url.startswith("http"):
            url = "https://" + url
        token = getpass.getpass("FortiGate API token (hidden): ").strip()
        if not token:
            return None
    url = url.rstrip("/")
    results, err = fgt_fetch(url, token)
    if results is None:
        warn(f"FortiGate API {url}{FGT_DEVICE_PATH} failed - {err}")
        if "401" in err or "403" in err:
            info("   token wrong, or the API user's trusted host / profile does not allow this server")
        return None
    cols, other = fgt_discover(results)
    if not cols:
        warn(f"FortiGate returned {len(results)} devices but no fields I recognise: {other[:20]}")
        return None
    FGT = {"url": url, "token": token, "columns": cols}
    write(fgt_path(), json.dumps(FGT, indent=1) + "\n", mode=0o600)
    named = sum(1 for r in results if r.get(next((c[1] for c in cols if c[0] == "Device"), ""), ""))
    ok(f"FortiGate knows {len(results)} devices, {named} with a hostname")
    ok("columns: " + ", ".join(f"{n} ({k})" for n, k, _ in cols))
    if other:
        info("other fields available: " + ", ".join(other[:25]))
    install_fgt_exporter()
    return FGT


# FortiGate live state (licences, SD-WAN, VPN, interfaces, bans, DHCP) comes
# from a small read-only exporter on the log server that Prometheus polls every
# minute, so the dashboard also has history (WAN latency over time etc.).
FGT_EXPORTER = "/usr/local/sbin/nirikshak-fortigate-exporter"
FGT_EXPORTER_LISTEN = "127.0.0.1:9124"
FGT_EXPORTER_SCRIPT = r'''#!/usr/bin/env python3
# written by grafana-setup.py - FortiGate REST API -> Prometheus metrics.
# Read-only: it only sends GET requests with the grafana API token.
import concurrent.futures as cf
import json
import os
import re
import ssl
import sys
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LISTEN = ("127.0.0.1", 9124)
CRED = (os.path.join(os.environ["CREDENTIALS_DIRECTORY"], "fgt")
        if os.environ.get("CREDENTIALS_DIRECTORY") else "@STATE_DIR@/fortigate-api.json")

ENDPOINTS = {
    "status":     "/api/v2/monitor/system/status",
    "webui":      "/api/v2/monitor/web-ui/state",
    "ha":         "/api/v2/monitor/system/ha-peer",
    "license":    "/api/v2/monitor/license/status",
    "sdwan":      "/api/v2/monitor/virtual-wan/health-check",
    "ipsec":      "/api/v2/monitor/vpn/ipsec",
    "sslvpn":     "/api/v2/monitor/vpn/ssl",
    "fwusers":    "/api/v2/monitor/user/firewall",
    "interfaces": "/api/v2/monitor/system/interface",
    "banned":     "/api/v2/monitor/user/banned",
    "dhcp":       "/api/v2/monitor/system/dhcp",
}

_CTX = ssl.create_default_context()
_CTX.check_hostname = False
_CTX.verify_mode = ssl.CERT_NONE                   # FortiGate admin certificate is self-signed
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                     urllib.request.HTTPSHandler(context=_CTX))


def cred():
    with open(CRED) as f:
        c = json.load(f)
    return c["url"].rstrip("/"), c["token"]


def get(url, token, path):
    req = urllib.request.Request(url + path, headers={"Authorization": f"Bearer {token}",
                                                      "Accept": "application/json"})
    with OPENER.open(req, timeout=20) as r:
        body = json.loads(r.read().decode("utf-8", "replace"))
    if body.get("status") not in (None, "success"):
        raise RuntimeError(body.get("status"))
    return body


class Out:
    """Collects samples and prints each metric family in one block."""
    def __init__(self):
        self.families = {}

    def add(self, name, value, help_text="", **labels):
        if value is None:
            return
        try:
            v = float(value)
        except (TypeError, ValueError):
            return
        fam = self.families.setdefault(name, (help_text or name, []))
        lab = ",".join(f'{k}="{esc(v2)}"' for k, v2 in labels.items())
        fam[1].append(f"{name}{{{lab}}} {v!r}" if lab else f"{name} {v!r}")

    def text(self):
        out = []
        for name, (help_text, samples) in self.families.items():
            kind = "counter" if name.endswith("_total") else "gauge"
            out += [f"# HELP {name} {help_text}", f"# TYPE {name} {kind}", *samples]
        return "\n".join(out) + "\n"


def esc(v):
    return str("" if v is None else v).replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")[:200]


def num(*vals):
    for v in vals:
        if isinstance(v, bool):
            return 1.0 if v else 0.0
        if isinstance(v, (int, float)):
            return float(v)
        if isinstance(v, str) and re.fullmatch(r"-?\d+(\.\d+)?", v.strip()):
            return float(v)
    return None


def secs(v):
    """Epoch in seconds from s or ms."""
    v = num(v)
    if not v:
        return v
    return v / 1000 if v > 1e11 else v


def p_status(o, body):
    r = body.get("results") or {}
    o.add("fgt_info", 1, "FortiGate model and firmware", hostname=r.get("hostname"),
          model=r.get("model_name") or r.get("model"), model_number=r.get("model_number"),
          version=body.get("version"), build=body.get("build"), serial=body.get("serial"))


def p_webui(o, body):
    r = body.get("results") or {}
    boot = secs(r.get("utc_last_reboot") or r.get("last_reboot_time"))
    if boot:
        o.add("fgt_boot_time_seconds", boot, "Last reboot, epoch seconds")


def p_ha(o, body):
    peers = body.get("results") or []
    if isinstance(peers, dict):
        peers = list(peers.values())
    o.add("fgt_ha_peers", len(peers), "Members in the HA cluster (0 = standalone)")
    for p in peers:
        if not isinstance(p, dict):
            continue
        primary = any(p.get(k) for k in ("primary", "is_primary", "is_root_primary", "is_manage_primary"))
        o.add("fgt_ha_peer_info", 1, "HA member", hostname=p.get("hostname"),
              serial=p.get("serial_no") or p.get("serial"), priority=p.get("priority"),
              role="primary" if primary else "secondary")


def p_license(o, body):
    def walk(path, d, depth):
        if not isinstance(d, dict) or depth > 3:
            return
        exp = num(d.get("expires"))
        if exp and exp > 0:
            o.add("fgt_license_expiry_timestamp", secs(exp), "Licence or contract expiry, epoch seconds",
                  feature=path, status=d.get("status", ""))
        for k, v in d.items():
            if isinstance(v, dict):
                walk(f"{path}.{k}" if path else k, v, depth + 1)
    walk("", body.get("results") or {}, 0)


def p_sdwan(o, body):
    for check, members in (body.get("results") or {}).items():
        if not isinstance(members, dict):
            continue
        for member, m in members.items():
            if not isinstance(m, dict):
                continue
            lab = {"check": check, "member": member}
            o.add("fgt_sdwan_up", 1 if str(m.get("status", "")).lower() == "up" else 0,
                  "SD-WAN health check: member up (1) or down (0)", **lab)
            o.add("fgt_sdwan_latency_ms", num(m.get("latency")), "Latency ms", **lab)
            o.add("fgt_sdwan_jitter_ms", num(m.get("jitter")), "Jitter ms", **lab)
            o.add("fgt_sdwan_packet_loss_percent", num(m.get("packet_loss")), "Packet loss %", **lab)


def p_ipsec(o, body):
    for t in body.get("results") or []:
        name = t.get("name")
        lab = {"tunnel": name, "remote": t.get("rgwy") or t.get("tun_id") or ""}
        proxies = t.get("proxyid") or []
        up = any(str(p.get("status", "")).lower() == "up" for p in proxies if isinstance(p, dict))
        o.add("fgt_ipsec_up", 1 if up else 0, "IPsec tunnel: any phase 2 up", **lab)
        o.add("fgt_ipsec_bytes_total", num(t.get("incoming_bytes")), "Bytes through the tunnel",
              direction="in", **lab)
        o.add("fgt_ipsec_bytes_total", num(t.get("outgoing_bytes")), "Bytes through the tunnel",
              direction="out", **lab)


def p_sslvpn(o, body):
    for u in body.get("results") or []:
        subs = u.get("subsessions") or []
        tip = next((s.get("aip") for s in subs if isinstance(s, dict) and s.get("aip")), "")
        o.add("fgt_remote_user_info", secs(u.get("last_login_time")) or 0, "SSL-VPN user, value = login time",
              user=u.get("user_name") or u.get("username"), source_ip=u.get("remote_host"),
              tunnel_ip=tip, kind="SSL-VPN")


def p_fwusers(o, body):
    now = time.time()
    for u in body.get("results") or []:
        dur = num(u.get("duration"))
        o.add("fgt_auth_user_info", now - dur if dur is not None else 0,
              "User signed in to the firewall, value = sign-in time",
              user=u.get("username") or u.get("user_name"), ip=u.get("ipaddr") or u.get("ip"),
              method=u.get("method") or u.get("type") or "", server=u.get("authserver") or "")


def p_interfaces(o, body):
    res = body.get("results") or {}
    items = res.values() if isinstance(res, dict) else res
    for i in items:
        if not isinstance(i, dict):
            continue
        lab = {"interface": i.get("name") or i.get("id"), "alias": i.get("alias") or ""}
        o.add("fgt_interface_up", num(i.get("link")), "Link up (1) or down (0)", **lab)
        o.add("fgt_interface_speed_mbps", num(i.get("speed")), "Negotiated speed Mbps", **lab)
        o.add("fgt_interface_full_duplex", num(i.get("duplex")), "1 = full duplex", **lab)
        for d, key in (("in", "rx"), ("out", "tx")):
            o.add("fgt_interface_bytes_total", num(i.get(f"{key}_bytes")), "Bytes", direction=d, **lab)
            o.add("fgt_interface_errors_total", num(i.get(f"{key}_errors")), "Errors", direction=d, **lab)


def p_banned(o, body):
    for b in body.get("results") or []:
        lab = {"ip": b.get("ip_address") or b.get("ip"), "source": b.get("source") or ""}
        o.add("fgt_banned_info", secs(b.get("expires")) or 0, "Banned IP, value = ban end (0 = until removed)", **lab)
        o.add("fgt_banned_created_timestamp", secs(b.get("created")), "When the ban started", **lab)


def p_dhcp(o, body):
    for l in body.get("results") or []:
        o.add("fgt_dhcp_lease_info", secs(l.get("expire_time")) or 0, "DHCP lease, value = lease end",
              ip=l.get("ip"), mac=l.get("mac"), hostname=l.get("hostname") or "",
              interface=l.get("interface") or "", reserved="yes" if l.get("reserved") else "no")


PARSERS = {"status": p_status, "webui": p_webui, "ha": p_ha, "license": p_license,
           "sdwan": p_sdwan, "ipsec": p_ipsec, "sslvpn": p_sslvpn, "fwusers": p_fwusers,
           "interfaces": p_interfaces, "banned": p_banned, "dhcp": p_dhcp}


def collect():
    t0 = time.time()
    o = Out()
    url, token = cred()

    def one(name):
        try:
            return name, get(url, token, ENDPOINTS[name]), None
        except Exception as e:
            return name, None, e

    with cf.ThreadPoolExecutor(6) as pool:
        results = list(pool.map(one, ENDPOINTS))
    for name, body, err in results:
        ok = 0
        if body is not None:
            try:
                PARSERS[name](o, body)
                ok = 1
            except Exception as e:
                err = e
        o.add("fgt_api_up", ok, "Endpoint answered and was understood", endpoint=name)
        if err:
            print(f"{name}: {err}", file=sys.stderr, flush=True)
    o.add("fgt_api_scrape_seconds", time.time() - t0, "Time to read the FortiGate API")
    return o.text()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path.split("?")[0] != "/metrics":
            self.send_response(404)
            self.end_headers()
            return
        try:
            body, code = collect().encode(), 200
        except Exception as e:
            body, code = f"# error: {e}\n".encode(), 500
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; version=0.0.4")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--once":
        sys.stdout.write(collect())
        sys.exit(0)
    ThreadingHTTPServer(LISTEN, Handler).serve_forever()
'''

FGT_EXPORTER_UNIT = f"""[Unit]
Description=FortiGate REST API to Prometheus (grafana-setup.py, read-only)
After=network-online.target

[Service]
ExecStart={FGT_EXPORTER}
DynamicUser=yes
LoadCredential=fgt:{STATE_DIR}/fortigate-api.json
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
Restart=on-failure
RestartSec=10

[Install]
WantedBy=multi-user.target
"""


def install_fgt_exporter():
    changed = write(FGT_EXPORTER, FGT_EXPORTER_SCRIPT.replace("@STATE_DIR@", STATE_DIR), mode=0o755)
    changed |= write("/etc/systemd/system/nirikshak-fortigate-exporter.service", FGT_EXPORTER_UNIT)
    changed |= write("/etc/prometheus/targets/fortigate_api.json",
                     json.dumps([{"targets": [FGT_EXPORTER_LISTEN], "labels": {"group": "fortigate_api"}}],
                                indent=2) + "\n")
    if DRY:
        return
    if changed:
        run(["systemctl", "daemon-reload"], check=True)
    run(["systemctl", "enable", "nirikshak-fortigate-exporter"], check=True)
    # restart every run: the token is copied into the service when it starts
    run(["systemctl", "restart", "nirikshak-fortigate-exporter"], check=True)
    if "fortigate_api" not in (read("/etc/prometheus/prometheus.yml") or ""):
        stage_prometheus()
    time.sleep(2)
    code, raw = http(f"http://{FGT_EXPORTER_LISTEN}/metrics", timeout=90)
    if code != 200:
        warn(f"FortiGate exporter answered HTTP {code}: {raw[:200]}")
        return
    ups = dict(re.findall(r'^fgt_api_up\{endpoint="(\w+)"\} (\S+)', raw, re.M))
    good = [k for k, v in ups.items() if float(v) == 1]
    missing = [k for k, v in ups.items() if float(v) != 1]
    ok(f"FortiGate live data: {', '.join(good) or 'nothing'}")
    if missing:
        info(f"   not available: {', '.join(missing)} - see: journalctl -u nirikshak-fortigate-exporter -n 30")
        if any(m in missing for m in ("ipsec", "sslvpn")):
            info('   VPN needs "set vpngrp read" in the grafana-ro admin profile')
        if "ha" in missing:
            info("   ha: normal on a standalone firewall")


def fgt_target(ref="A"):
    return {
        "refId": ref, "datasource": DS_FGT,
        "type": "json", "source": "url", "parser": "backend", "format": "table",
        "url": FGT_DEVICE_PATH,
        "url_options": {"method": "GET", "data": "", "headers": [], "params": []},
        "root_selector": "results",
        "columns": [{"selector": k, "text": n, "type": t} for n, k, t in FGT["columns"]],
        "filters": [], "computed_columns": [], "csv_options": {},
    }


def fgt_has(col):
    return bool(FGT) and any(c[0] == col for c in FGT["columns"])

# ========================================================== Graylog panels
#
# A Graylog panel is an aggregation: query + group by + metrics. It becomes
# an Infinity CSV query against /api/search/aggregate. The CSV column names
# are read from this Graylog during setup (discover_columns).

# Colours. Categorical slots in a fixed order (validated for colour-blind
# separation on Grafana's dark surface); status colours are reserved for
# good/warning/critical and always appear with a text label.
BLUE, ORANGE, AQUA, YELLOW, MAGENTA = "#3987e5", "#d95926", "#199e70", "#c98500", "#d55181"
GREEN, VIOLET, RED = "#008300", "#9085e9", "#e66767"
SLOTS = [BLUE, ORANGE, AQUA, YELLOW, MAGENTA, GREEN, VIOLET, RED]
OK_C, WARN_C, SERIOUS_C, CRIT_C = "#0ca30c", "#fab219", "#ec835a", "#d03b3b"
STATUS_PCT = [(OK_C, None), (WARN_C, 75), (CRIT_C, 90)]
STATUS_DISK = [(OK_C, None), (WARN_C, 75), (CRIT_C, 80)]
STATUS_ZERO = [(OK_C, None), (CRIT_C, 1)]


def _spec(kind, title, viz, **kw):
    d = {"kind": kind, "title": title, "viz": viz, "w": None, "h": None, "unit": None,
         "desc": None, "color": None, "thresholds": None, "mappings": None, "min": None,
         "max": None, "time_from": None, "colors": None, "sort": None, "calcs": None,
         "legend": None, "merge": None, "col_units": None, "col_maps": None,
         "bars": None, "shades": False, "status_col": None, "order": None}
    d.update(kw)
    return d


def ROW(title):
    return _spec("row", title, "row")


def G(title, query, group, metrics=("count",), viz="table", streams=None, limit=15, **kw):
    return _spec("graylog", title, viz, query=query, group=group, metrics=list(metrics),
                 streams=streams or [], limit=limit, **kw)


def GM(title, query, fields, streams=None, size=50, **kw):
    """Graylog raw messages table (/api/search/messages)."""
    return _spec("graylog_msgs", title, "table", query=query, fields=fields,
                 streams=streams or [], size=size, **kw)


def GT(title, parts, **kw):
    """Several Graylog time series in one chart: parts = [(query, label, colour)]."""
    return _spec("multi", title, "timeseries",
                 parts=[(G("", q, "time"), label, c) for q, label, c in parts], **kw)


def PQ(title, exprs, viz="timeseries", instant=False, **kw):
    """Prometheus panel. exprs: list of (expr, legend)."""
    return _spec("prom", title, viz, exprs=exprs, instant=instant, **kw)


def aggregate_body(spec, absolute=True):
    if spec["group"] == "time":
        group_by = [{"field": "timestamp", "scaling": 1.0}]
    else:
        group_by = [{"field": f, "limit": spec["limit"]} for f in spec["group"]]
    metrics = []
    # Graylog sorts groups by one metric; it refuses "latest" ("latest metric
    # cannot be used to sort aggregations"), so sort by the first other one.
    sort_i = next((i for i, m in enumerate(spec["metrics"]) if not m.startswith("latest")), None)
    for i, m in enumerate(spec["metrics"]):
        fn, _, field = m.partition(":")
        entry = {"function": fn}
        if field:
            entry["field"] = field
        if i == sort_i and spec["group"] != "time":
            entry["sort"] = "desc"
        metrics.append(entry)
    tr = ({"type": "absolute", "from": "${__from:date:iso}", "to": "${__to:date:iso}"}
          if absolute else {"type": "relative", "range": 86400})
    return {"query": spec["query"], "streams": spec["streams"], "timerange": tr,
            "group_by": group_by, "metrics": metrics}


def messages_body(spec, absolute=True):
    tr = ({"type": "absolute", "from": "${__from:date:iso}", "to": "${__to:date:iso}"}
          if absolute else {"type": "relative", "range": 86400})
    return {"query": spec["query"], "streams": spec["streams"], "fields": spec["fields"],
            "size": spec["size"], "timerange": tr}


def documented_headers(spec):
    """Column names as Graylog documents them - used if discovery fails."""
    if spec["kind"] == "graylog_msgs":
        return [f"field: {f}" for f in spec["fields"]]
    groups = ["timestamp"] if spec["group"] == "time" else spec["group"]
    out = [f"grouping: {g}" for g in groups]
    for m in spec["metrics"]:
        fn, _, field = m.partition(":")
        out.append(f"metric: {fn}({field})")
    return out


HEADER_CACHE = {}


def discover_columns(spec, tok):
    """Run the query once as Grafana's user and read the CSV header."""
    if spec["kind"] == "graylog_msgs":
        path, body = "/search/messages", messages_body(spec, absolute=False)
    else:
        path, body = "/search/aggregate", aggregate_body(spec, absolute=False)
    key = json.dumps([path, body], sort_keys=True)
    if key in HEADER_CACHE:
        return HEADER_CACHE[key]
    try:
        raw = gl("POST", path, body, auth=(tok, "token"), accept="text/csv")
        header = next(csv.reader(io.StringIO(raw)), [])
        err = None
    except Fatal as e:
        header, err = [], str(e)
    expected = len(documented_headers(spec))
    if len(header) != expected:
        header = documented_headers(spec)
    HEADER_CACHE[key] = (header, err)
    return header, err


# Friendly column names. Columns used by col_maps (EventID, SubStatus, Status,
# event_definition_id) keep their field names so their value mappings apply.
PRETTY = {
    "srcip": "Source IP", "dstport": "Port", "service": "Service",
    "fortigate_user": "User", "fortigate_unauthuser": "User (not signed in)",
    "fortigate_remip": "Remote IP", "fortigate_attack": "Attack",
    "fortigate_severity": "Severity", "fortigate_logdesc": "Event",
    "fortigate_cfgpath": "Config path", "fortigate_srcname": "Hostname",
    "fortigate_devtype": "Type", "fortigate_osname": "OS",
    "fortigate_srchwvendor": "Vendor", "fortigate_srcmac": "MAC",
    "TargetUserName": "Account", "WorkstationName": "Workstation",
    "TargetDomainName": "Caller computer", "SubjectUserName": "Done by",
    "source": "Host", "net_interface": "Port", "net_event": "Event", "net_user": "User",
}
NUMERIC_FIELDS = ("fortigate_sentbyte", "fortigate_rcvdbyte", "net_severity")


def metric_type(m):
    fn, _, field = m.partition(":")
    if fn == "latest":
        if field == "timestamp":
            return "timestamp"
        return "number" if field in NUMERIC_FIELDS else "string"
    return "number"


def metric_label(m):
    fn, _, field = m.partition(":")
    if fn == "count":
        return "Count"
    if fn == "latest" and field in PRETTY:
        return PRETTY[field]
    if fn == "latest" and field == "timestamp":
        return "Last seen"
    if fn == "sum" and field.endswith("byte"):
        return "Received" if "rcvd" in field else "Sent"
    return f"{fn} {field}"


def graylog_target(spec, tok, ref="A", label=None):
    header, err = discover_columns(spec, tok)
    columns = []
    if spec["kind"] == "graylog_msgs":
        for name, f in zip(header, spec["fields"]):
            columns.append({"selector": name, "text": {"timestamp": "Time"}.get(f, f),
                            "type": "timestamp" if f == "timestamp" else "string"})
        url, body = "/api/search/messages", messages_body(spec)
    else:
        groups = ["timestamp"] if spec["group"] == "time" else spec["group"]
        for name, g in zip(header, groups):
            columns.append({"selector": name,
                            "text": "Time" if g == "timestamp" else PRETTY.get(g, g),
                            "type": "timestamp" if g == "timestamp" else "string"})
        for name, m in zip(header[len(groups):], spec["metrics"]):
            text = label if label and len(spec["metrics"]) == 1 else metric_label(m)
            columns.append({"selector": name, "text": text, "type": metric_type(m)})
        url, body = "/api/search/aggregate", aggregate_body(spec)
    return {
        "refId": ref, "datasource": DS_GRAYLOG,
        "type": "csv", "source": "url", "parser": "backend", "format": "table",
        "url": url,
        "url_options": {"method": "POST", "data": json.dumps(body),
                        "body_type": "raw", "body_content_type": "application/json",
                        # Infinity sends "text/csv; charset=utf-8" for CSV queries and
                        # Graylog 7.1 answers 500 "Media type ... not supported";
                        # a query header replaces Infinity's Accept header.
                        "headers": [{"key": "Accept", "value": "text/csv"}], "params": []},
        "columns": columns, "filters": [], "computed_columns": [],
        "root_selector": "", "csv_options": {},
    }, err


def prom_target(expr, legend, ref, instant, table=None):
    # table format only for tables: stat and bar gauges need series named by legendFormat
    table = instant if table is None else table
    return {"refId": ref, "datasource": DS_PROM, "expr": expr,
            "legendFormat": legend or "__auto", "instant": instant, "range": not instant,
            "format": "table" if table else "time_series"}

# ======================================================== dashboard content

DCS = "source:(" + " OR ".join(f"{h}*" for h in cfg_list("DC_HOSTS", "dc01,dc02")) + ")"
ALERT_DC = ("EventID:4625 AND Channel:Security AND " + DCS + " "
            "AND NOT TargetUserName:/.*\\$/")
KERB_DC = ("EventID:4771 AND Channel:Security AND " + DCS + " "
           "AND NOT TargetUserName:/.*\\$/")
FAILED_DC = "EventID:(4625 OR 4771) AND Channel:Security AND " + DCS
LOCKOUT = "EventID:4740 AND Channel:Security"
ADMIN = ('(EventID:(4720 OR 4722 OR 4725 OR 4726 OR 4724 OR 4728 OR 4732 OR 4756 OR 4698) '
         'AND Channel:Security) OR ((EventID:1102 OR EventID:104) AND '
         'SourceName:"Microsoft-Windows-Eventlog") OR (EventID:7045 AND '
         'SourceName:"Service Control Manager")')
FW = "source:firewall*"
# FortiGate WAN interfaces and their labels: WAN_LINKS="port16=ISP-A,port15=ISP-B"
WAN_LINKS = [tuple((x.split("=", 1) + [x])[:2]) for x in cfg_list("WAN_LINKS", "wan1=WAN1,wan2=WAN2")]
WAN = "fortigate_dstintf:(" + " OR ".join(p for p, _ in WAN_LINKS) + ")"
UPLINKS = f'ifDescr=~"{cfg("SWITCH_UPLINKS_REGEX", "Ethernet1/(49|50)|Ethernet4/1")}"'
SWITCH_JOBS = 'job=~"snmp_switch|snmp_core"'
SNMP_JOBS_RE = 'job=~"snmp_switch|snmp_core|snmp_firewall|snmp_nas"'
LINUX_FS = 'fstype!~"tmpfs|overlay|squashfs|ramfs|cifs|nfs.*|fuse.*"'


def _wan(direction):
    ports = "|".join(p for p, _ in WAN_LINKS)
    x = f'rate(ifHC{direction}Octets{{job="snmp_firewall",ifName=~"{ports}"}}[5m]) * 8'
    for port, name in WAN_LINKS:
        x = f'label_replace({x}, "link", "{name}", "ifName", "{port}")'
    return x


WAN_PANEL = dict(
    exprs=[(_wan("In"), "{{link}} in"), (_wan("Out"), "{{link}} out")],
    unit="bps", colors={n: c for (_, n), c in zip(WAN_LINKS, [BLUE, ORANGE, GREEN, VIOLET])},
    legend="table",
    desc="Internet traffic per link. Download above the line, upload below it. "
         + ", ".join(f"{n} = {p}" for p, n in WAN_LINKS) + ".")

UPDOWN = {"1": ("up", OK_C), "2": ("down", CRIT_C), "7": ("lower-layer down", SERIOUS_C)}
UPZERO = {"1": ("up", OK_C), "0": ("NOT RESPONDING", CRIT_C)}
SUBSTATUS = {"0xc000006a": "wrong password", "0xc0000064": "no such account",
             "0xc0000234": "locked out", "0xc0000072": "account disabled",
             "0xc0000071": "password expired", "0xc0000070": "workstation not allowed",
             "0xc000006f": "outside logon hours", "0xc0000193": "account expired",
             "0xc0000224": "must change password", "0xc000015b": "logon type not granted",
             "0x0": "-"}
KERB_CODES = {"0x18": "bad password", "0x12": "disabled / locked / expired",
              "0x17": "password expired", "0x25": "clock skew", "0x6": "unknown account",
              "0x10": "smart card / PKINIT", "0x20": "ticket expired"}
EVENT_NAMES = {"4720": "account created", "4722": "account enabled", "4725": "account disabled",
               "4726": "account deleted", "4724": "password reset by admin",
               "4728": "added to global group", "4732": "added to local group",
               "4756": "added to universal group", "4698": "scheduled task created",
               "1102": "security log cleared", "104": "event log cleared",
               "7045": "service installed"}


# Devices the FortiGate sees, one row per internal IP. Grouping by several
# fields would silently drop any device missing one of them (e.g. no hostname),
# so the descriptive fields are "latest value seen" metrics instead.
FW_DEVICES_Q = f"{FW} AND fortigate_type:traffic AND srcip:(10.* OR 172.16.* OR 192.168.*)"
FW_DEVICE_METRICS = ("latest:fortigate_srcname", "latest:fortigate_devtype", "latest:fortigate_osname",
                     "latest:fortigate_srchwvendor", "latest:fortigate_user",
                     "latest:fortigate_unauthuser", "latest:fortigate_srcmac",
                     "count", "latest:timestamp")
FW_DEVICE_ORDER = ["Source IP", "Hostname", "Type", "OS", "Vendor", "User",
                   "User (not signed in)", "MAC", "Count", "Last seen"]


def FG(title, viz="table", **kw):
    """Panel on the FortiGate device inventory (REST API)."""
    return _spec("fgt", title, viz, **kw)


ONLINE = {"true": ("online", OK_C), "1": ("online", OK_C),
          "false": ("offline", None), "0": ("offline", None)}


def fgt_inventory_table(**kw):
    order = [n for n, _, _ in FGT["columns"]]
    return FG("Devices on the network (FortiGate inventory)", w=24, h=16, order=order,
              sort=("Last seen", True) if fgt_has("Last seen") else None,
              col_units={"Last seen": "dateTimeFromNow"} if fgt_has("Last seen") else None,
              col_maps={"Online": ONLINE} if fgt_has("Online") else None,
              desc="Live from the FortiGate device store - the same list as Assets in the "
                   "FortiGate GUI. Hostname, OS and vendor come from device identification "
                   "and FortiClient/EMS.", **kw)


def fgt_count_by(col, title, **kw):
    """Devices per <col> - grouped in Grafana from the inventory."""
    key = next(n for n, _, _ in FGT["columns"] if n in ("MAC", "IP address", "Device"))
    return FG(title, viz="bargauge", group_col=col, count_col=key, color=BLUE, **kw)


# ---- FortiGate live panels (exporter on the log server; only when the API is set up)
ST_UPDOWN = {"1": ("up", OK_C), "0": ("down", CRIT_C)}
DAYS_LEFT = [(CRIT_C, None), (WARN_C, 7), (OK_C, 30)]
UPDOWN_STEPS = [(CRIT_C, None), (OK_C, 1)]
FGT_API = 'job="fortigate_api"'
WAN_COLOURS = {}
for (_p, _n), _c in zip(WAN_LINKS, [BLUE, ORANGE, GREEN, VIOLET]):
    WAN_COLOURS.update({_p: _c, f"HC_{_n.upper()}": _c})


def _link_traffic(name, port):
    q = lambda d: f'rate(ifHC{d}Octets{{job="snmp_firewall",ifName="{port}"}}[5m]) * 8'
    return PQ(f"{name} ({port})", [(q("In"), "download in"), (q("Out"), "upload out")],
              unit="bps", w=12, h=8, colors={"download": BLUE, "upload": ORANGE},
              desc="Download above the line, upload below it.")


def _bars(title, query, field, **kw):
    """Graylog top-N as horizontal bars."""
    kw.setdefault("color", BLUE)
    return G(title, query, [field], viz="bargauge", limit=kw.pop("limit", 10), **kw)


def _ports_in_use(metric):
    return (f"max by (interface, alias) ({metric}{{{FGT_API}}}) and on (interface) "
            f"(max by (interface) (max_over_time(fgt_interface_up{{{FGT_API}}}[1d])) == 1)")


def fw_devices_table(**kw):
    if FGT:
        return fgt_inventory_table(**kw)
    return G("Devices seen by the firewall", FW_DEVICES_Q, ["srcip"], metrics=FW_DEVICE_METRICS,
             limit=1000, w=24, h=14, time_from="7d", order=FW_DEVICE_ORDER,
             sort=("Last seen", True), col_units={"Last seen": "dateTimeFromNow"},
             desc="Every internal address with traffic through the FortiGate in the last 7 days. "
                  "Hostname, type, OS and vendor come from FortiGate device identification and "
                  "FortiClient; they are blank where the firewall could not identify the device. "
                  "Count = sessions logged.", **kw)


def fw_devices_stat(**kw):
    if FGT:
        return FG("Devices in FortiGate inventory", viz="stat", calcs=["count"],
                  count_col=FGT["columns"][0][0], color=BLUE, **kw)
    return G("Devices seen by the firewall (7 days)", FW_DEVICES_Q, ["srcip"], viz="stat",
             limit=1000, time_from="7d", calcs=["count"], color=BLUE, **kw)


def win_idle(sel):
    """Idle CPU rate per core. windows_exporter renamed the counter between
    versions (windows_cpu_time_total -> windows_cpu_time_seconds_total)."""
    return (f'(rate(windows_cpu_time_seconds_total{{{sel},mode="idle"}}[5m]) '
            f'or rate(windows_cpu_time_total{{{sel},mode="idle"}}[5m]))')


def win_net(direction, sel):
    """Network bytes per second, either metric name."""
    return (f'(rate(windows_net_bytes_{direction}_total{{{sel}}}[5m]) '
            f'or rate(windows_net_{direction}_bytes_total{{{sel}}}[5m]))')


def dashboards(alert_titles):
    alerts_map = {i: (t, None) for i, t in alert_titles.items()}
    return [
        {"uid": "nirikshak-overview", "title": f"{ORG} Overview", "panels": [
            ROW("Security - last 24 hours"),
            G("Failed logons on DCs", ALERT_DC, "time", viz="stat", w=6, h=4,
              desc="NTLM failures (4625) on DC01/DC02, excluding computer accounts."),
            G("Kerberos failures on DCs", KERB_DC, "time", viz="stat", w=6, h=4,
              desc="Kerberos pre-authentication failures (4771) - most wrong passwords land here."),
            G("Account lockouts", LOCKOUT, "time", viz="stat", w=6, h=4),
            G("Alerts fired", "*", "time", viz="stat", streams=[EVENTS_STREAM], w=6, h=4,
              desc="Graylog alerts raised in the time range."),
            ROW("Health"),
            PQ("Systems not responding", [('count(up{job!="windows_ws"} == 0) or vector(0)', "")], viz="stat",
               w=6, h=5, thresholds=STATUS_ZERO, mappings={"0": ("all responding", OK_C)},
               desc="Monitored devices and servers that did not answer the last poll."),
            PQ("Log disk (OpenSearch)", [(
                '100 * (1 - node_filesystem_avail_bytes{mountpoint="/srv/opensearch"} '
                '/ node_filesystem_size_bytes{mountpoint="/srv/opensearch"})', "")],
               viz="gauge", unit="percent", w=6, h=5, thresholds=STATUS_DISK, min=0, max=100,
               desc="Above 80% the disk guard deletes the oldest log index."),
            PQ("FortiGate CPU", [("fgSysCpuUsage", "")], viz="stat", unit="percent", w=6, h=5,
               thresholds=STATUS_PCT),
            PQ("FortiGate sessions", [("fgSysSesCount", "")], viz="stat", w=6, h=5,
               color=BLUE, desc="Active connections through the firewall."),
            ROW("Traffic and logging"),
            PQ("Internet traffic", w=12, h=8, **WAN_PANEL),
            G("Messages indexed", "*", "time", viz="timeseries", w=12, h=8, color=BLUE,
              desc="Log messages written to Graylog per interval."),
            ROW("Network and alerts"),
            PQ("Core uplinks", [(f"ifOperStatus{{{SWITCH_JOBS},{UPLINKS}}}", "")], viz="table",
               instant=True, w=12, h=8, status_col=UPDOWN,
               merge={"exclude": ["Time", "__name__", "job", "group", "ifIndex", "ifAlias", "ifName"],
                      "rename": {"instance": "Switch", "ifDescr": "Port", "Value": "Link"}},
               desc="Access-switch uplinks to the Arista core and the Arista Et4/1 link."),
            GM("Recent alerts", "*", ["timestamp", "message", "key"], streams=[EVENTS_STREAM],
               size=30, w=12, h=8),
        ]},
        {"uid": "nirikshak-security", "title": f"{ORG} Security", "panels": [
            ROW("At a glance"),
            G("Failed logons (4625)", ALERT_DC, "time", viz="stat", w=6, h=4),
            G("Kerberos failures (4771)", KERB_DC, "time", viz="stat", w=6, h=4),
            G("Lockouts (4740)", LOCKOUT, "time", viz="stat", w=6, h=4),
            G("Admin and audit changes", ADMIN, "time", viz="stat", w=6, h=4),
            ROW("Failed logons on the domain controllers"),
            GT("Failed logons over time", [(ALERT_DC, "NTLM (4625)", BLUE),
                                           (KERB_DC, "Kerberos (4771)", ORANGE)], w=24, h=8),
            G("Top failing accounts", f"{FAILED_DC} AND NOT TargetUserName:/.*\\$/",
              ["TargetUserName"], w=8, h=10),
            G("By workstation", FAILED_DC, ["WorkstationName"], w=8, h=10),
            G("Why NTLM logons failed", f"EventID:4625 AND Channel:Security AND {DCS}",
              ["SubStatus"], w=8, h=5, col_maps={"SubStatus": SUBSTATUS}),
            G("Why Kerberos logons failed", KERB_DC, ["Status"], w=8, h=5,
              col_maps={"Status": KERB_CODES}),
            ROW("Accounts and admin activity"),
            G("Lockouts", LOCKOUT, ["TargetUserName", "TargetDomainName"], w=12, h=9),
            G("Admin and audit changes", ADMIN, ["EventID", "TargetUserName", "SubjectUserName"],
              w=12, h=9, col_maps={"EventID": EVENT_NAMES}),
            ROW("Alerts"),
            G("Alerts by rule", "*", ["event_definition_id"], streams=[EVENTS_STREAM],
              w=12, h=9, col_maps={"event_definition_id": alerts_map}),
            GM("Recent alerts", "*", ["timestamp", "message", "key"], streams=[EVENTS_STREAM],
               size=50, w=12, h=9),
        ]},
        {"uid": "nirikshak-firewall", "title": f"{ORG} Firewall", "panels": [
            ROW("FortiGate health"),
            PQ("CPU", [("fgSysCpuUsage", "")], viz="stat", unit="percent", w=4, h=4,
               thresholds=STATUS_PCT),
            PQ("Memory", [("fgSysMemUsage", "")], viz="stat", unit="percent", w=4, h=4,
               thresholds=STATUS_PCT),
            PQ("Active sessions", [("fgSysSesCount", "")], viz="stat", w=4, h=4, color=BLUE),
            G("Denied connections", f"{FW} AND action:deny", "time", viz="stat", w=4, h=4),
            *([PQ("Uptime", [(f"time() - fgt_boot_time_seconds{{{FGT_API}}}", "")], viz="stat",
                  instant=True, unit="s", w=4, h=4, color=BLUE, desc="Time since the last reboot."),
               PQ("Licences ending in 30 days", [(
                   f"count((fgt_license_expiry_timestamp{{{FGT_API}}} - time()) < 30 * 86400) or vector(0)", "")],
                  viz="stat", instant=True, w=4, h=4, thresholds=STATUS_ZERO,
                  mappings={"0": ("none", OK_C)},
                  desc="FortiCare / FortiGuard contracts ending within 30 days. See Licences below."),
               PQ("Firmware", [(f"fgt_info{{{FGT_API}}}", "{{version}}  build {{build}}")], viz="stat",
                  instant=True, text_mode="name", value_size=26, w=6, h=3, color=BLUE),
               PQ("HA cluster", [(f"max(fgt_ha_peers{{{FGT_API}}}) or vector(0)", "")], viz="stat",
                  instant=True, value_size=26, w=6, h=3, color=BLUE,
                  mappings={"0": "standalone", "1": "standalone"}),
               PQ("VPN users now", [(f"count(fgt_remote_user_info{{{FGT_API}}}) or vector(0)", "")],
                  viz="stat", instant=True, value_size=26, w=6, h=3, color=BLUE),
               PQ("IPs blocked now", [(f"count(fgt_banned_info{{{FGT_API}}}) or vector(0)", "")],
                  viz="stat", instant=True, value_size=26, w=6, h=3, color=BLUE,
                  desc="Banned or quarantined by IPS, DoS policy or an admin.")] if FGT else []),

            ROW("Internet"),
            *([PQ("WAN links", [(f"fgt_sdwan_up{{{FGT_API}}}", "{{member}}  {{check}}")],
                  viz="stat", instant=True, text_mode="value_and_name", value_size=22,
                  w=8, h=6, thresholds=UPDOWN_STEPS, mappings=ST_UPDOWN,
                  desc="SD-WAN health checks. " + ", ".join(f"{p} = {n}" for p, n in WAN_LINKS) + "."),
               PQ("WAN link history", [(f"fgt_sdwan_up{{{FGT_API}}}", "{{member}}  {{check}}")],
                  viz="state-timeline", w=16, h=6, thresholds=UPDOWN_STEPS, mappings=ST_UPDOWN,
                  desc="Green while the link passes its health check, red while it fails.")]
              if FGT else []),
            *[_link_traffic(n, p) for p, n in WAN_LINKS],
            *([PQ("Latency", [(f"fgt_sdwan_latency_ms{{{FGT_API}}}", "{{member}}  {{check}}")],
                  unit="ms", w=8, h=7, colors=WAN_COLOURS, desc="Round trip to the health-check server."),
               PQ("Jitter", [(f"fgt_sdwan_jitter_ms{{{FGT_API}}}", "{{member}}  {{check}}")],
                  unit="ms", w=8, h=7, colors=WAN_COLOURS),
               PQ("Packet loss", [(f"fgt_sdwan_packet_loss_percent{{{FGT_API}}}", "{{member}}  {{check}}")],
                  unit="percent", min=0, w=8, h=7, colors=WAN_COLOURS,
                  desc="Above a few percent, calls and video break up.")] if FGT else []),

            ROW("Remote access"),
            PQ("VPN and ZTNA traffic", [
                ('rate(ifHCInOctets{job="snmp_firewall",ifName=~"ssl.root|ZTNA-Full-VPN|l2t.root"}[5m]) * 8',
                 "{{ifName}} in"),
                ('rate(ifHCOutOctets{job="snmp_firewall",ifName=~"ssl.root|ZTNA-Full-VPN|l2t.root"}[5m]) * 8',
                 "{{ifName}} out")],
               unit="bps", w=16 if FGT else 24, h=8,
               colors={"ZTNA-Full-VPN": BLUE, "ssl.root": ORANGE, "l2t.root": AQUA},
               desc="Traffic through the remote-access tunnels. In above the line, out below."),
            *([PQ("VPN users connected", [(f"count(fgt_remote_user_info{{{FGT_API}}}) or vector(0)", "users")],
                  w=8, h=8, color=BLUE),
               PQ("Site-to-site tunnels", [(f"max by (tunnel) (fgt_ipsec_up{{{FGT_API}}})", "{{tunnel}}")],
                  viz="state-timeline", w=24, h=5, thresholds=UPDOWN_STEPS, mappings=ST_UPDOWN,
                  desc="Each IPsec tunnel: green while up, red while down.")] if FGT else []),
            _bars("VPN logins by user", f"{FW} AND fortigate_subtype:vpn AND action:tunnel-up",
                  "fortigate_user", w=8, h=9),
            _bars("Failed VPN logins by user", f'{FW} AND fortigate_subtype:vpn AND (action:"ssl-login-fail" '
                  f'OR fortigate_status:(failure OR negotiate_error))', "fortigate_user", w=8, h=9,
                  color=ORANGE),
            _bars("Failed VPN logins by source IP", f'{FW} AND fortigate_subtype:vpn AND (action:"ssl-login-fail" '
                  f'OR fortigate_status:(failure OR negotiate_error))', "fortigate_remip", w=8, h=9,
                  color=ORANGE),

            ROW("Blocked traffic"),
            G("Denied over time", f"{FW} AND action:deny", "time", viz="timeseries", w=24, h=7,
              color=BLUE),
            _bars("Top blocked sources", f"{FW} AND action:deny", "srcip", w=8, h=9),
            _bars("Top blocked ports", f"{FW} AND action:deny", "dstport", w=8, h=9),
            *([PQ("Blocked IPs by reason", [(f"count by (source) (fgt_banned_info{{{FGT_API}}})", "{{source}}")],
                  viz="bargauge", instant=True, w=8, h=9, color=ORANGE, no_value="nothing blocked",
                  desc="IPs the firewall has banned right now, by what banned them.")]
              if FGT else [_bars("Intrusion prevention", f"{FW} AND fortigate_subtype:ips",
                                 "fortigate_attack", w=8, h=9, color=ORANGE)]),

            *([ROW("Ports"),
               PQ("Port link history (ports in use)", [(_ports_in_use("fgt_interface_up"),
                                                         "{{interface}} {{alias}}")],
                  viz="state-timeline", w=24, h=9, thresholds=UPDOWN_STEPS, mappings=ST_UPDOWN,
                  desc="Every port that had a link in the last day. Red stretches = link down."),
               PQ("Traffic per port now", [(
                   f"topk(12, sum by (interface, alias) (rate(fgt_interface_bytes_total{{{FGT_API}}}[5m])) * 8)",
                   "{{interface}} {{alias}}")], viz="bargauge", instant=True, unit="bps", w=12, h=9,
                  color=BLUE, desc="In plus out, averaged over 5 minutes."),
               PQ("Port errors in the last hour", [(
                   f"sum by (interface, alias) (increase(fgt_interface_errors_total{{{FGT_API}}}[1h])) > 0",
                   "{{interface}} {{alias}}")], viz="bargauge", instant=True, w=12, h=9,
                  color=ORANGE, no_value="no errors",
                  desc="Rising errors usually mean a bad cable or a speed / duplex mismatch.")]
              if FGT else []),

            ROW("Devices on the network"),
            *([fw_devices_stat(w=4, h=9),
               *([fgt_count_by("OS", "Devices by OS", w=10, h=9)] if fgt_has("OS") else []),
               *([fgt_count_by("Type", "Devices by type", w=10, h=9)] if fgt_has("Type") else []),
               PQ("DHCP leases per network", [(f"count by (interface) (fgt_dhcp_lease_info{{{FGT_API}}})",
                                               "{{interface}}")], viz="bargauge", instant=True,
                  w=12, h=9, color=AQUA, desc="Addresses handed out by the FortiGate DHCP servers."),
               _bars("Busiest internal hosts (sessions, 7 days)", FW_DEVICES_Q, "srcip", w=12, h=9,
                     time_from="7d", limit=12,
                     desc=f"Full device list with names: {ORG} Assets dashboard.")]
              if FGT else
              [fw_devices_stat(w=6, h=9),
               _bars("Device types", FW_DEVICES_Q, "fortigate_devtype", w=9, h=9, time_from="7d"),
               _bars("Operating systems", FW_DEVICES_Q, "fortigate_osname", w=9, h=9, time_from="7d")]),

            ROW("Threats and administration"),
            *([_bars("Intrusion prevention", f"{FW} AND fortigate_subtype:ips", "fortigate_attack",
                     w=12, h=9, color=ORANGE)] if FGT else []),
            G("Top internal hosts by download", f"{FW} AND fortigate_type:traffic AND {WAN}",
              ["srcip"], metrics=("sum:fortigate_rcvdbyte",), viz="bargauge", limit=10,
              bar_field="Received", unit="decbytes", w=12 if FGT else 24, h=9, color=BLUE),
            _bars("Firewall admin logins", f"{FW} AND fortigate_logdesc:/Admin log.*/",
                  "fortigate_user", w=12, h=8),
            _bars("Firewall config changes by admin", f"{FW} AND _exists_:fortigate_cfgpath",
                  "fortigate_user", w=12, h=8, color=VIOLET),

            *([ROW("Licences"),
               PQ("Licence and contract days left", [(
                   f"sort((fgt_license_expiry_timestamp{{{FGT_API}}} - time()) / 86400)", "{{feature}}")],
                  viz="bargauge", instant=True, unit="suffix: days", w=24, h=9, min=0,
                  thresholds=DAYS_LEFT, decimals=0,
                  desc="Red under 7 days, amber under 30. An expired IPS or antivirus contract stops "
                       "updates without any other warning.")] if FGT else []),
        ]},
        {"uid": "nirikshak-switches", "title": f"{ORG} Network - Switches", "panels": [
            ROW("Switch status"),
            PQ("Ports enabled but down", [(
                f"count by (instance) (ifOperStatus{{{SWITCH_JOBS}}} == 2 "
                f"and on (instance, ifIndex) ifAdminStatus{{{SWITCH_JOBS}}} == 1) "
                f"or on (instance) (sysUpTime{{{SWITCH_JOBS}}} * 0)", "{{instance}}")],
               viz="bargauge", instant=True, w=12, h=7,
               thresholds=[(OK_C, None), (WARN_C, 1)],
               desc="Ports configured up whose link is down - unplugged or faulty."),
            PQ("Uptime", [(f"sysUpTime{{{SWITCH_JOBS}}} / 100", "{{instance}}")],
               viz="bargauge", instant=True, unit="s", w=12, h=7, color=BLUE,
               desc="A short uptime means the switch rebooted."),
            ROW("Uplinks to the core"),
            PQ("Uplink status", [(f"ifOperStatus{{{SWITCH_JOBS},{UPLINKS}}}", "")], viz="table",
               instant=True, w=10, h=9, status_col=UPDOWN,
               merge={"exclude": ["Time", "__name__", "job", "group", "ifIndex", "ifAlias", "ifName"],
                      "rename": {"instance": "Switch", "ifDescr": "Port", "Value": "Link"}}),
            PQ("Uplink traffic per switch", [
                (f"sum by (instance) (rate(ifHCInOctets{{{SWITCH_JOBS},{UPLINKS}}}[5m])) * 8", "{{instance}} in"),
                (f"sum by (instance) (rate(ifHCOutOctets{{{SWITCH_JOBS},{UPLINKS}}}[5m])) * 8", "{{instance}} out")],
               unit="bps", w=14, h=9, legend="table",
               colors={"switch1": BLUE, "switch2": ORANGE, "switch3": AQUA, "switch4": YELLOW,
                       "core_switch": MAGENTA},
               desc="Both uplinks of each switch added together. In above the line, out below."),
            ROW("Ports"),
            PQ("Busiest ports now", [(f"topk(12, rate(ifHCInOctets{{{SWITCH_JOBS}}}[5m]) * 8)",
                                      "{{instance}} {{ifDescr}}")],
               viz="bargauge", instant=True, unit="bps", w=12, h=10, color=BLUE),
            PQ("Ports with errors now", [(
                f"topk(12, rate(ifInErrors{{{SWITCH_JOBS}}}[5m]) + rate(ifOutErrors{{{SWITCH_JOBS}}}[5m]) > 0)",
                "{{instance}} {{ifDescr}}")],
               viz="bargauge", instant=True, unit="pps", w=12, h=10, color=SERIOUS_C,
               desc="Errored packets per second. Empty is good."),
            ROW("Switch events (from the switch logs)"),
            G("Link-down events", "net_state:down AND _exists_:net_interface", "time",
              viz="timeseries", w=24, h=7, color=BLUE),
            G("Ports going down most", "net_state:down AND _exists_:net_interface",
              ["source", "net_interface"], w=12, h=9),
            G("Errors and critical events (severity 0-3)", "net_severity:[0 TO 3]",
              ["source", "net_event"], w=12, h=9),
            G("Config changes and logins",
              "net_mnemonic:/.*CONFIG_I.*/ OR net_facility:(AAA OR AUTHPRIV OR SECURITY)",
              ["source", "net_user", "net_event"], w=12, h=9),
            G("MLAG, VRRP and spanning tree", "net_facility:(MLAG OR VRRP OR STP OR SPANTREE)",
              ["source", "net_event"], w=12, h=9),
        ]},
        {"uid": "nirikshak-servers", "title": f"{ORG} Servers", "panels": [
            ROW("Health"),
            PQ("Systems not responding", [('count(up{job!="windows_ws"} == 0) or vector(0)', "")], viz="stat",
               w=6, h=5, thresholds=STATUS_ZERO, mappings={"0": ("all responding", OK_C)}),
            PQ("Log disk (OpenSearch)", [(
                '100 * (1 - node_filesystem_avail_bytes{mountpoint="/srv/opensearch"} '
                '/ node_filesystem_size_bytes{mountpoint="/srv/opensearch"})', "")],
               viz="gauge", unit="percent", w=6, h=5, thresholds=STATUS_DISK, min=0, max=100),
            PQ(f"{os.uname().nodename} system disk", [(
                '100 * (1 - node_filesystem_avail_bytes{instance="localhost:9100",mountpoint="/"} '
                '/ node_filesystem_size_bytes{instance="localhost:9100",mountpoint="/"})', "")],
               viz="gauge", unit="percent", w=6, h=5, thresholds=STATUS_DISK, min=0, max=100),
            G("Messages indexed", "*", "time", viz="stat", w=6, h=5),
            ROW("Right now"),
            PQ("CPU", [
                ('100 - avg by (instance) (rate(node_cpu_seconds_total{mode="idle"}[5m])) * 100', "{{instance}}"),
                ('100 - avg by (instance) ' + win_idle('job="windows"') + ' * 100', "{{instance}}"),
                ("100 - ssCpuIdle", "{{instance}}")],
               viz="bargauge", instant=True, unit="percent", w=8, h=10, min=0, max=100,
               thresholds=STATUS_PCT),
            PQ("Memory", [
                ("100 * (1 - node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes)", "{{instance}}"),
                ('100 * (1 - windows_memory_physical_free_bytes{job="windows"} / windows_memory_physical_total_bytes{job="windows"})', "{{instance}}"),
                ("100 * (1 - memAvailReal / memTotalReal)", "{{instance}}")],
               viz="bargauge", instant=True, unit="percent", w=8, h=10, min=0, max=100,
               thresholds=STATUS_PCT),
            PQ("Disk used", [
                (f"100 * (1 - node_filesystem_avail_bytes{{{LINUX_FS}}} / node_filesystem_size_bytes{{{LINUX_FS}}})",
                 "{{instance}} {{mountpoint}}"),
                ('100 * (1 - windows_logical_disk_free_bytes{job="windows",volume=~"[A-Z]:"} '
                 '/ windows_logical_disk_size_bytes{job="windows",volume=~"[A-Z]:"})', "{{instance}} {{volume}}")],
               viz="bargauge", instant=True, unit="percent", w=8, h=10, min=0, max=100,
               thresholds=STATUS_DISK),
            ROW("Trends"),
            PQ("CPU over time", [
                ('100 - avg by (instance) (rate(node_cpu_seconds_total{mode="idle"}[5m])) * 100', "{{instance}}"),
                ('100 - avg by (instance) ' + win_idle('job="windows"') + ' * 100', "{{instance}}")],
               unit="percent", w=12, h=8, min=0, max=100, shades=True, legend="table"),
            PQ("Memory over time", [
                ("100 * (1 - node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes)", "{{instance}}"),
                ('100 * (1 - windows_memory_physical_free_bytes{job="windows"} / windows_memory_physical_total_bytes{job="windows"})', "{{instance}}")],
               unit="percent", w=12, h=8, min=0, max=100, shades=True, legend="table"),
            ROW("Monitoring and logging"),
            PQ("Monitoring targets", [('up{job!="windows_ws"}', "")], viz="table", instant=True, w=12, h=10,
               status_col=UPZERO,
               merge={"exclude": ["Time", "__name__"],
                      "rename": {"job": "Type", "instance": "Target", "group": "Group",
                                 "Value": "Status"}}),
            G("Busiest log sources", "*", ["source"], w=12, h=10),
        ]},
        {"uid": "nirikshak-assets", "title": f"{ORG} Assets", "panels": [
            ROW("Summary"),
            PQ("Network devices answering", [(f"count(sysUpTime{{{SNMP_JOBS_RE}}})", "")],
               viz="stat", w=6, h=4, color=BLUE),
            PQ("Servers monitored", [('count(up{job=~"node|windows"} == 1) or vector(0)', "")],
               viz="stat", w=6, h=4, color=BLUE),
            G("Hosts sending logs (7 days)", "*", ["source"], viz="stat", limit=500, w=6, h=4,
              time_from="7d", calcs=["count"], color=BLUE,
              desc="Distinct log sources seen by Graylog in the last 7 days."),
            PQ("Not responding", [('count(up{job!="windows_ws"} == 0) or vector(0)', "")], viz="stat", w=6, h=4,
               thresholds=STATUS_ZERO, mappings={"0": ("none", OK_C)}),
            ROW("Devices on the network (seen by the firewall)"),
            fw_devices_table(),
            ROW("Network devices (SNMP)"),
            PQ("Network devices", [
                (f"sysName{{{SNMP_JOBS_RE}}}", ""), (f"sysDescr{{{SNMP_JOBS_RE}}}", ""),
                (f"sysUpTime{{{SNMP_JOBS_RE}}} / 100", "")],
               viz="table", instant=True, w=24, h=8,
               merge={"exclude": ["Time", "__name__", "group", "Value #A", "Value #B"],
                      "rename": {"instance": "Address", "job": "Type", "sysName": "Name",
                                 "sysDescr": "Model / software", "Value #C": "Uptime"}},
               col_units={"Uptime": "s"}),
            PQ("Interfaces per device", [
                (f"count by (instance) (ifOperStatus{{{SNMP_JOBS_RE}}} == 1)", ""),
                (f"count by (instance) (ifOperStatus{{{SNMP_JOBS_RE}}})", "")],
               viz="table", instant=True, w=12, h=8,
               merge={"exclude": ["Time"], "rename": {"instance": "Device", "Value #A": "Up",
                                                      "Value #B": "Total"}},
               bars="Up"),
            PQ("Interfaces up", [(f"count by (instance) (ifOperStatus{{{SNMP_JOBS_RE}}} == 1)",
                                  "{{instance}}")],
               viz="bargauge", instant=True, w=12, h=8, color=BLUE),
            ROW("Servers"),
            PQ("Linux servers", [
                ("node_uname_info", ""), ("time() - node_boot_time_seconds", "")],
               viz="table", instant=True, w=12, h=8,
               merge={"exclude": ["Time", "__name__", "job", "group", "Value #A", "domainname",
                                  "sysname", "version"],
                      "rename": {"instance": "Target", "nodename": "Host", "release": "Kernel",
                                 "machine": "Arch", "Value #B": "Uptime"}},
               col_units={"Uptime": "s"}),
            PQ("Windows servers", [
                ('windows_os_info{job="windows"}', ""), ('time() - windows_system_boot_time_timestamp{job="windows"}', "")],
               viz="table", instant=True, w=12, h=8,
               merge={"exclude": ["Time", "__name__", "job", "group", "Value #A", "major_version",
                                  "minor_version", "revision"],
                      "rename": {"instance": "Target", "product": "Windows", "version": "Version",
                                 "build_number": "Build", "installation_type": "Type",
                                 "Value #B": "Uptime"}},
               col_units={"Uptime": "s"}),
            ROW("Everything sending logs"),
            G("Hosts sending logs - quietest first", "*", ["source"],
              metrics=("count", "latest:timestamp"), limit=500, w=24, h=14, time_from="7d",
              sort=("Last seen", False), col_units={"Last seen": "dateTimeFromNow"},
              desc="Every host Graylog received logs from in the last 7 days. "
                   "Hosts at the top have been silent the longest."),
        ]},
        windows_dashboard(),
    ]


# Windows fleet - every machine running windows_exporter (servers and workstations)
# $type is the Type drop-down: job "windows" = servers, "windows_ws" = workstations
# (sorted by the discovery timer). The instance filter hides series from before
# the short-name relabelling (dc01.<domain>:9182).
WIN_JOBS = 'job=~"$type",instance!~".+:[0-9]+"'
WIN_CPU = f'100 - avg by (instance) {win_idle(WIN_JOBS)} * 100'
WIN_MEM = (f'100 * max by (instance) (1 - windows_memory_physical_free_bytes{{{WIN_JOBS}}} '
           f'/ windows_memory_physical_total_bytes{{{WIN_JOBS}}})')
WIN_DISK = (f'100 * (1 - windows_logical_disk_free_bytes{{{WIN_JOBS},volume=~"[A-Z]:"}} '
            f'/ windows_logical_disk_size_bytes{{{WIN_JOBS},volume=~"[A-Z]:"}})')
WIN_C = (f'100 * max by (instance) (1 - windows_logical_disk_free_bytes{{{WIN_JOBS},volume="C:"}} '
         f'/ windows_logical_disk_size_bytes{{{WIN_JOBS},volume="C:"}})')
WIN_UPTIME = f'max by (instance) (time() - windows_system_boot_time_timestamp{{{WIN_JOBS}}})'
ONLINE_UP = {"1": ("online", OK_C), "0": ("offline", "#6e7079")}


def _typed(expr):
    return expr


def windows_dashboard():
    one = 'instance="$host"'
    return {"uid": "nirikshak-windows", "title": f"{ORG} Windows machines", "vars": [
        {"name": "type", "label": "Type", "type": "custom",
         "query": "Workstation : windows_ws,Server : windows",
         "includeAll": True, "allValue": "windows|windows_ws",
         "options": [], "current": {"text": "All", "value": "$__all"}},
        {"name": "host", "label": "Machine", "type": "query", "datasource": DS_PROM,
         "query": {"query": 'label_values(up{job=~"$type",instance!~".+:[0-9]+"}, instance)',
                   "refId": "host"},
         "refresh": 2, "sort": 1, "includeAll": False}],
        "panels": [
        ROW("Fleet"),
        PQ("Workstations online", [('count(up{job="windows_ws"} == 1) or vector(0)', "")],
           viz="stat", w=6, h=4, color=BLUE,
           desc="Workstations answering right now. Laptops at home or switched off are offline - "
                "that is normal and never alarms."),
        PQ("Workstations offline", [('count(up{job="windows_ws"} == 0) or vector(0)', "")],
           viz="stat", w=6, h=4, color=BLUE, desc="Seen in the last 7 days but not answering now."),
        PQ("Servers not responding", [('count(up{job="windows"} == 0) or vector(0)', "")],
           viz="stat", w=6, h=4, thresholds=STATUS_ZERO, mappings={"0": ("all responding", OK_C)}),
        PQ("Machines with a disk over 90%", [(f"count(count by (instance) ({WIN_DISK} > 90)) or vector(0)", "")],
           viz="stat", w=6, h=4, thresholds=STATUS_ZERO, mappings={"0": ("none", OK_C)}),
        ROW("All machines"),
        PQ("Windows machines", [
            # every query reduced to one series per machine so the rows merge on Machine
            (f'max by (instance, job) (up{{{WIN_JOBS}}})', ""),
            (f'max by (instance, product, build_number) (windows_os_info{{{WIN_JOBS}}})', ""),
            (WIN_CPU, ""), (WIN_MEM, ""), (WIN_C, ""), (WIN_UPTIME, "")],
           viz="table", instant=True, w=24, h=16,
           merge={"exclude": ["Time", "Value #B"],
                  "rename": {"instance": "Machine", "job": "Type", "product": "Windows",
                             "build_number": "Build", "Value #A": "Status", "Value #C": "CPU",
                             "Value #D": "Memory", "Value #E": "C: used", "Value #F": "Uptime"}},
           order=["Machine", "Type", "Status", "Windows", "Build", "CPU", "Memory", "C: used", "Uptime"],
           status_col=ONLINE_UP, status_name="Status",
           pct_cols=["CPU", "Memory", "C: used"], col_maps={"Type": {"windows": "Server", "windows_ws": "Workstation"}},
           col_units={"Uptime": "s"}, sort=("Machine", False),
           desc="One row per machine. Offline machines show only their status."),
        ROW("Busiest right now"),
        PQ("CPU - top 10", [(f"topk(10, {_typed(WIN_CPU)})", "{{instance}}")], viz="bargauge",
           instant=True, unit="percent", w=8, h=10, min=0, max=100, thresholds=STATUS_PCT),
        PQ("Memory - top 10", [(f"topk(10, {_typed(WIN_MEM)})", "{{instance}}")], viz="bargauge",
           instant=True, unit="percent", w=8, h=10, min=0, max=100, thresholds=STATUS_PCT),
        PQ("Fullest disks - top 10", [(f"topk(10, {_typed(WIN_DISK)})", "{{instance}} {{volume}}")],
           viz="bargauge", instant=True, unit="percent", w=8, h=10, min=0, max=100,
           thresholds=STATUS_DISK),
        ROW("One machine (choose it at the top)"),
        PQ("CPU", [(f'100 - avg {win_idle(one)} * 100', "CPU")],
           unit="percent", w=12, h=8, min=0, max=100),
        PQ("Memory", [(f'100 * (1 - windows_memory_physical_free_bytes{{{one}}} '
                       f'/ windows_memory_physical_total_bytes{{{one}}})', "Memory")],
           unit="percent", w=12, h=8, min=0, max=100),
        PQ("Disks used", [(f'100 * (1 - windows_logical_disk_free_bytes{{{one},volume=~"[A-Z]:"}} '
                           f'/ windows_logical_disk_size_bytes{{{one},volume=~"[A-Z]:"}})', "{{volume}}")],
           viz="bargauge", instant=True, unit="percent", w=12, h=8, min=0, max=100,
           thresholds=STATUS_DISK),
        PQ("Network", [
            (f'sum {win_net("received", one)} * 8', "received in"),
            (f'sum {win_net("sent", one)} * 8', "sent out")],
           unit="bps", w=12, h=8, colors={"received": BLUE, "sent": ORANGE},
           desc="Received above the line, sent below."),
    ]}

# ========================================================= Grafana builders

def thresholds_cfg(spec_thresholds):
    return {"mode": "absolute",
            "steps": [{"color": c, "value": v} for c, v in spec_thresholds]}


def value_mappings(mapping):
    """{value: text} or {value: (text, colour)} -> Grafana value mappings."""
    opts = {}
    for i, (k, v) in enumerate(mapping.items()):
        text, colour = (v if isinstance(v, tuple) else (v, None))
        opts[str(k)] = {"text": text, "index": i, **({"color": colour} if colour else {})}
    return [{"type": "value", "options": opts}]


def series_count(spec):
    if spec["kind"] == "multi":
        return len(spec["parts"])
    if spec["kind"] == "prom":
        return 2 if len(spec["exprs"]) > 1 or spec.get("colors") or spec.get("shades") else 1
    return 1


def build_panel(spec, pid, pos, tok):
    if spec["kind"] == "row":
        return {"id": pid, "type": "row", "title": spec["title"], "collapsed": False,
                "gridPos": pos, "panels": []}, []

    errors = []
    if spec["kind"] == "prom":
        exprs = spec["exprs"]
        if spec["viz"] in ("stat", "gauge") and len(exprs) == 1 and not exprs[0][1]:
            # one number: collapse duplicate series (e.g. a filesystem reported
            # twice) and name it after the panel instead of its raw labels
            exprs = [(f"max({exprs[0][0]})", spec["title"])]
        targets = [prom_target(e, l, chr(65 + i), spec["instant"], spec["viz"] == "table")
                   for i, (e, l) in enumerate(exprs)]
    elif spec["kind"] == "fgt":
        targets = [fgt_target()]
    elif spec["kind"] == "multi":
        targets = []
        for i, (part, label, _) in enumerate(spec["parts"]):
            t, err = graylog_target(part, tok, chr(65 + i), label)
            targets.append(t)
            if err:
                errors.append(err)
    else:
        t, err = graylog_target(spec, tok)
        targets = [t]
        if err:
            errors.append(err)

    viz = spec["viz"]
    defaults, overrides = {}, []
    for key in ("unit", "min", "max", "decimals"):
        if spec.get(key) is not None:
            defaults[key] = spec[key]
    if spec.get("no_value"):
        defaults["noValue"] = spec["no_value"]
    if spec.get("mappings"):
        defaults["mappings"] = value_mappings(spec["mappings"])
    if spec.get("thresholds"):
        defaults["thresholds"] = thresholds_cfg(spec["thresholds"])
        defaults["color"] = {"mode": "thresholds"}
    elif spec.get("shades"):
        defaults["color"] = {"mode": "shades", "fixedColor": BLUE}
    else:
        defaults["color"] = {"mode": "fixed", "fixedColor": spec.get("color") or BLUE}

    # identity colours follow the entity, never the series order
    for name, colour in (spec.get("colors") or {}).items():
        overrides.append({"matcher": {"id": "byRegexp", "options": f".*{re.escape(name)}.*"},
                          "properties": [{"id": "color", "value": {"mode": "fixed", "fixedColor": colour}}]})
    if spec["kind"] == "multi":
        for _, label, colour in spec["parts"]:
            overrides.append({"matcher": {"id": "byName", "options": label},
                              "properties": [{"id": "color", "value": {"mode": "fixed", "fixedColor": colour}}]})

    panel = {"id": pid, "type": viz, "title": spec["title"], "gridPos": pos,
             "datasource": targets[0]["datasource"], "targets": targets,
             "fieldConfig": {"defaults": defaults, "overrides": overrides}, "options": {}}
    if spec.get("desc"):
        panel["description"] = spec["desc"]
    if spec.get("time_from"):
        panel["timeFrom"] = spec["time_from"]

    if viz == "stat":
        neutral = not spec.get("thresholds")
        calcs = spec.get("calcs") or (["lastNotNull"] if spec["kind"] == "prom" else ["sum"])
        panel["options"] = {"reduceOptions": {"calcs": calcs, "fields": "", "values": False},
                            # status colours the number only - a full-tile fill is too loud
                            "colorMode": "none" if neutral else "value",
                            # sparkline only for neutral counts over time
                            "graphMode": "area" if neutral and not spec.get("calcs") and
                                         not spec.get("instant") else "none",
                            "textMode": spec.get("text_mode") or "value", "justifyMode": "center",
                            # fixed sizes: auto-sizing blows short words up to poster size
                            "text": {"titleSize": 15, "valueSize": spec.get("value_size") or 34},
                            "wideLayout": True, "showPercentChange": False}
    elif viz == "gauge":
        panel["options"] = {"reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False},
                            "showThresholdLabels": False, "showThresholdMarkers": True,
                            "minVizHeight": 75, "minVizWidth": 75, "sizing": "auto"}
    elif viz == "bargauge":
        rows = spec["kind"] == "graylog"          # one bar per table row, labelled by its text column
        field = spec.get("bar_field") or "Count"
        panel["options"] = {"reduceOptions": {"calcs": ["lastNotNull"],
                                              "fields": f"/^{field}$/" if rows else "", "values": rows},
                            "displayMode": "basic", "orientation": "horizontal",
                            "showUnfilled": True, "valueMode": "text", "namePlacement": "left",
                            "sizing": "manual", "minVizHeight": 16, "maxVizHeight": 22,
                            "minVizWidth": 8, "legend": {"showLegend": False}}
    elif viz == "state-timeline":
        defaults["custom"] = {"lineWidth": 0, "fillOpacity": 85}
        panel["options"] = {"mergeValues": True, "showValue": "never", "alignValue": "left",
                            "rowHeight": 0.75, "legend": {"showLegend": False},
                            "tooltip": {"mode": "single", "sort": "none"}}
    elif viz == "timeseries":
        bars = spec["kind"] in ("graylog",) or False
        custom = {"drawStyle": "bars" if bars else "line",
                  "lineWidth": 0 if bars else 2,
                  "fillOpacity": 80 if bars else 12,
                  "gradientMode": "none" if bars else "opacity",
                  "barAlignment": 0, "barWidthFactor": 0.7,
                  "showPoints": "auto", "spanNulls": True,
                  "axisBorderShow": False, "axisPlacement": "auto",
                  "lineInterpolation": "smooth" if not bars else "linear"}
        defaults["custom"] = custom
        if any(l and l.endswith(" out") for _, l in spec.get("exprs") or []):
            custom["axisCenteredZero"] = False
            overrides.append({"matcher": {"id": "byRegexp", "options": ".* out$"},
                              "properties": [{"id": "custom.transform", "value": "negative-Y"}]})
        n = series_count(spec)
        legend = spec.get("legend") or "list"
        panel["options"] = {
            "legend": {"showLegend": n > 1, "placement": "bottom",
                       "displayMode": "table" if legend == "table" else "list",
                       "calcs": ["mean", "max"] if legend == "table" else []},
            "tooltip": {"mode": "multi", "sort": "desc"}}
    elif viz == "table":
        panel["options"] = {"showHeader": True, "cellHeight": "sm",
                            "footer": {"show": False, "reducer": ["sum"], "fields": ""}}
        if spec.get("sort"):
            name, desc = spec["sort"]
            panel["options"]["sortBy"] = [{"displayName": name, "desc": desc}]
        # one bar per row, one colour (a value ramp on nominal rows would be noise)
        bar_col = spec.get("bars") or ("Count" if spec["kind"] == "graylog" else None)
        if bar_col:
            overrides.append({"matcher": {"id": "byName", "options": bar_col}, "properties": [
                {"id": "custom.cellOptions", "value": {"type": "gauge", "mode": "basic",
                                                       "valueDisplayMode": "text"}},
                {"id": "color", "value": {"mode": "fixed", "fixedColor": BLUE}},
                {"id": "min", "value": 0}]})
        if spec.get("status_col"):
            col = spec.get("status_name") or (spec.get("merge") or {}).get("rename", {}).get("Value", "Value")
            overrides.append({"matcher": {"id": "byName", "options": col}, "properties": [
                {"id": "mappings", "value": value_mappings(spec["status_col"])},
                {"id": "custom.cellOptions", "value": {"type": "color-background", "mode": "basic"}},
                {"id": "custom.width", "value": 150}]})
        for col in spec.get("pct_cols") or []:
            overrides.append({"matcher": {"id": "byName", "options": col}, "properties": [
                {"id": "unit", "value": "percent"}, {"id": "min", "value": 0}, {"id": "max", "value": 100},
                {"id": "decimals", "value": 0},
                {"id": "thresholds", "value": thresholds_cfg(STATUS_DISK if "used" in col else STATUS_PCT)},
                {"id": "color", "value": {"mode": "thresholds"}},
                {"id": "custom.cellOptions", "value": {"type": "gauge", "mode": "basic",
                                                       "valueDisplayMode": "text"}}]})
        for col, mapping in (spec.get("col_maps") or {}).items():
            overrides.append({"matcher": {"id": "byName", "options": col},
                              "properties": [{"id": "mappings", "value": value_mappings(mapping)}]})
        if spec["kind"] == "graylog" and spec.get("col_maps", {}) and \
                "event_definition_id" in spec["col_maps"]:
            overrides.append({"matcher": {"id": "byName", "options": "event_definition_id"},
                              "properties": [{"id": "displayName", "value": "Alert rule"}]})
        if spec.get("order") and not spec.get("merge"):
            panel["transformations"] = [{"id": "organize", "options": {
                "excludeByName": {}, "renameByName": {},
                "indexByName": {name: i for i, name in enumerate(spec["order"])}}}]
        if spec.get("merge"):
            m = spec["merge"]
            panel["transformations"] = [
                {"id": "merge", "options": {}},
                {"id": "organize", "options": {
                    "excludeByName": {k: True for k in m.get("exclude", [])},
                    "renameByName": m.get("rename", {}),
                    # organize indexes by the original field names
                    "indexByName": {next((k for k, v in m.get("rename", {}).items() if v == n), n): i
                                    for i, n in enumerate(spec.get("order") or [])}}}]
    for col, unit in (spec.get("col_units") or {}).items():
        overrides.append({"matcher": {"id": "byName", "options": col},
                          "properties": [{"id": "unit", "value": unit}]})

    if spec["kind"] == "fgt":
        if viz == "stat":
            panel["options"]["reduceOptions"]["fields"] = f"/^{re.escape(spec['count_col'])}$/"
        elif viz == "bargauge":
            # devices per value of one column, largest first
            panel["transformations"] = [
                {"id": "groupBy", "options": {"fields": {
                    spec["group_col"]: {"operation": "groupby", "aggregations": []},
                    spec["count_col"]: {"operation": "aggregate", "aggregations": ["count"]}}}},
                {"id": "organize", "options": {"renameByName": {
                    f"{spec['count_col']} (count)": "Devices"}, "excludeByName": {}, "indexByName": {}}},
                {"id": "sortBy", "options": {"sort": [{"field": "Devices", "desc": True}]}},
                {"id": "limit", "options": {"limitField": 12}}]
            panel["options"]["reduceOptions"] = {"calcs": ["lastNotNull"], "fields": "/^Devices$/",
                                                 "values": True}
        elif viz == "table" and spec.get("col_maps", {}) and "Online" in spec["col_maps"]:
            overrides.append({"matcher": {"id": "byName", "options": "Online"}, "properties": [
                {"id": "custom.cellOptions", "value": {"type": "color-text"}},
                {"id": "custom.width", "value": 90}]})
    return panel, errors


def layout(specs):
    """gridPos left-to-right in 24 columns; rows take a full-width line."""
    x = y = row_h = 0
    out = []
    for s in specs:
        if s["kind"] == "row":
            if x:
                y, x, row_h = y + row_h, 0, 0
            out.append({"x": 0, "y": y, "w": 24, "h": 1})
            y += 1
            continue
        w = s.get("w") or 12
        h = s.get("h") or (8 if s["viz"] == "timeseries" else 9)
        if x + w > 24:
            x, y, row_h = 0, y + row_h, 0
        out.append({"x": x, "y": y, "w": w, "h": h})
        x += w
        row_h = max(row_h, h)
    return out


def build_dashboard(d, tok):
    panels, errors = [], []
    for pid, (spec, pos) in enumerate(zip(d["panels"], layout(d["panels"])), start=1):
        p, errs = build_panel(spec, pid, pos, tok)
        panels.append(p)
        errors += [(spec["title"], e) for e in errs]
    return {
        "uid": d["uid"], "title": d["title"], "tags": ["nirikshak"],
        "timezone": "browser", "schemaVersion": 39, "editable": True,
        "graphTooltip": 1,                      # shared crosshair across panels
        "time": {"from": "now-24h", "to": "now"}, "refresh": "5m",
        "links": [{"title": f"{ORG} dashboards", "type": "dashboards", "tags": ["nirikshak"],
                   "asDropdown": False, "includeVars": False, "keepTime": True,
                   "targetBlank": False, "icon": "external link"}],
        "panels": panels, "templating": {"list": d.get("vars") or []}, "annotations": {"list": []},
    }, errors

# ========================================================== stage: grafana

def grafana_port():
    env = read("/etc/default/grafana-server")
    m = re.search(r"^GF_SERVER_HTTP_PORT=(\d+)", env, re.M)
    if m:
        return int(m.group(1))
    for port in GRAFANA_PORTS:
        if not port_in_use(port) or owner_of(port).startswith("grafana"):
            return port
    raise Fatal(f"ports {GRAFANA_PORTS} are all in use")


def set_env_lines(path, values):
    lines = [l for l in read(path).splitlines()
             if not any(l.startswith(k + "=") for k in values)]
    lines += [f"{k}={v}" for k, v in values.items()]
    return write(path, "\n".join(lines).strip() + "\n")


def grafana_login_ok(port, pw):
    code, _ = http(f"http://127.0.0.1:{port}/api/user", auth=("admin", pw))
    return code == 200


def ensure_admin_password(port):
    """First run: replace Grafana's default admin/admin. Later runs: verify."""
    marker = f"{STATE_DIR}/grafana-admin-set"
    pw = os.environ.get("GRAFANA_PASS")
    if read(marker):
        pw = pw or getpass.getpass("Grafana admin password: ")
        if not DRY and not grafana_login_ok(port, pw):
            raise Fatal("Grafana rejected the admin password")
        os.environ["GRAFANA_PASS"] = pw
        return
    if DRY:
        info("[dry-run] would set the Grafana admin password")
        return
    if grafana_login_ok(port, "admin"):
        while not pw:
            a = getpass.getpass("Choose a Grafana admin password (8+ characters): ")
            b = getpass.getpass("Repeat it: ")
            if a and a == b and len(a) >= 8:
                pw = a
            else:
                print("  passwords differ or are too short - try again")
        code, raw = http(f"http://127.0.0.1:{port}/api/user/password", "PUT",
                         {"oldPassword": "admin", "newPassword": pw, "confirmNew": pw},
                         {"Content-Type": "application/json"}, auth=("admin", "admin"))
        if code != 200:
            raise Fatal(f"could not change the Grafana admin password: {raw[:200]}")
        ok("Grafana admin password set (user: admin)")
    else:
        pw = pw or getpass.getpass("Grafana admin password (already set before): ")
        if not grafana_login_ok(port, pw):
            raise Fatal("Grafana rejected the admin password")
        ok("Grafana admin password verified")
    write(marker, time.strftime("%Y-%m-%d\n"), mode=0o600)
    os.environ["GRAFANA_PASS"] = pw


def stage_grafana(tok, port):
    head(f"grafana: data sources and dashboards (port {port})")
    url = f"http://{SERVER_IP}:{port}/"
    changed = set_env_lines("/etc/default/grafana-server", {
        "GF_SERVER_HTTP_PORT": str(port),
        "GF_SERVER_ROOT_URL": url,
        "GF_USERS_ALLOW_SIGN_UP": "false",
        "GF_ANALYTICS_REPORTING_ENABLED": "false",
        "GF_DATE_FORMATS_DEFAULT_TIMEZONE": "browser",
    })

    datasources = {"apiVersion": 1, "datasources": [
        {"name": "Prometheus", "uid": DS_PROM["uid"], "type": "prometheus", "access": "proxy",
         "url": f"http://{PROM_LISTEN}", "isDefault": True, "editable": False,
         "jsonData": {"timeInterval": "1m"}},
        {"name": "Graylog", "uid": DS_GRAYLOG["uid"], "type": INFINITY_PLUGIN,
         "url": GL_URL, "editable": False,
         "basicAuth": True, "basicAuthUser": tok,
         "jsonData": {"auth_method": "basicAuth", "allowedHosts": [GL_URL],
                      "timeoutInSeconds": 60, "httpHeaderName1": "X-Requested-By"},
         "secureJsonData": {"basicAuthPassword": "token", "httpHeaderValue1": "grafana"}},
    ]}
    if FGT:
        datasources["datasources"].append(
            {"name": "FortiGate", "uid": DS_FGT["uid"], "type": INFINITY_PLUGIN,
             "url": FGT["url"], "editable": False,
             "jsonData": {"allowedHosts": [FGT["url"]], "tlsSkipVerify": True,
                          "timeoutInSeconds": 60, "httpHeaderName1": "Authorization"},
             "secureJsonData": {"httpHeaderValue1": f"Bearer {FGT['token']}"}})
    changed |= write("/etc/grafana/provisioning/datasources/nirikshak.yaml",
                     json.dumps(datasources, indent=2) + "\n", mode=0o640, owner=("root", "grafana"))
    provider = {"apiVersion": 1, "providers": [{
        "name": "nirikshak", "folder": ORG, "type": "file", "disableDeletion": False,
        "allowUiUpdates": True, "updateIntervalSeconds": 60,
        "options": {"path": "/var/lib/grafana/dashboards/nirikshak"}}]}
    changed |= write("/etc/grafana/provisioning/dashboards/nirikshak.yaml", json.dumps(provider, indent=2) + "\n")

    # alert titles for the "Alerts by rule" table
    titles = {}
    try:
        body = gl("GET", "/events/definitions?per_page=1000")
        for d in body.get("event_definitions") or body.get("elements") or []:
            titles[d["id"]] = d["title"]
    except Fatal:
        pass

    built = []
    for d in dashboards(titles):
        dash, errors = build_dashboard(d, tok)
        built.append(dash)
        changed |= write(f"/var/lib/grafana/dashboards/nirikshak/{d['uid']}.json",
                         json.dumps(dash, indent=2) + "\n", owner=("grafana", "grafana"))
        real = [p for p in dash["panels"] if p["type"] != "row"]
        ok(f"{d['title']:<26} {len(real):>2} panels  {url}d/{d['uid']}")
        for title, e in errors:
            warn(f"  {d['title']} / {title}: Graylog rejected the query ({e[e.find('HTTP'):][:100]})")

    run(["systemctl", "enable", "grafana-server"], check=True)
    if changed or not port_in_use(port):
        run(["systemctl", "restart", "grafana-server"], check=True)
        info("waiting for Grafana ...")
        for _ in range(60):
            if DRY:
                break
            code, _ = http(f"http://127.0.0.1:{port}/api/health")
            if code == 200:
                break
            time.sleep(2)
        else:
            raise Fatal("Grafana did not start - journalctl -u grafana-server -n 50")

    ensure_admin_password(port)
    ok(f"Grafana: {url}")
    return built

# ============================================================ stage: check

def stage_check(port, built=None):
    head("check: every panel, every target")
    gurl = f"http://127.0.0.1:{port}"
    code, _ = http(gurl + "/api/health")
    (ok if code == 200 else bad)(f"Grafana health on port {port}: HTTP {code}")
    if code != 200:
        return
    pw = os.environ.get("GRAFANA_PASS") or getpass.getpass("Grafana admin password (for the check): ")
    auth = ("admin", pw)

    for uid in (DS_PROM["uid"], DS_GRAYLOG["uid"]) + ((DS_FGT["uid"],) if FGT else ()):
        c, raw = http(f"{gurl}/api/datasources/uid/{uid}/health", auth=auth)
        st = jload(raw)
        msg = st.get("message", raw[:120])
        (ok if c == 200 and st.get("status", "OK").upper() == "OK" else bad)(f"data source {uid}: {msg}")

    if built is None:
        built = []
        for uid in ("nirikshak-overview", "nirikshak-security", "nirikshak-firewall", "nirikshak-switches", "nirikshak-servers",
                    "nirikshak-assets", "nirikshak-windows"):
            c, raw = http(f"{gurl}/api/dashboards/uid/{uid}", auth=auth)
            if c == 200:
                built.append(jload(raw)["dashboard"])
            else:
                bad(f"dashboard {uid} not found in Grafana (HTTP {c})")

    for dash in built:
        good, empty, failed = 0, [], []
        for p in dash["panels"]:
            for t in p.get("targets", []):
                q = dict(t, refId="A", intervalMs=60000, maxDataPoints=500)
                if "expr" in q:      # dashboard variables: all types, any machine
                    q["expr"] = q["expr"].replace("$type", ".*").replace('instance="$host"', 'instance=~".+"')
                c, raw = http(f"{gurl}/api/ds/query", "POST",
                              {"from": "now-24h", "to": "now", "queries": [q]},
                              {"Content-Type": "application/json"}, auth=auth, timeout=120)
                res = (jload(raw).get("results") or {}).get("A") or {}
                err = res.get("error") or (raw[:150] if c != 200 else None)
                rows = sum(len(((f.get("data") or {}).get("values") or [[]])[0] or [])
                           for f in res.get("frames") or [])
                if err:
                    failed.append(f"{p['title']}: {str(err)[:140]}")
                elif rows == 0:
                    empty.append(p["title"])
                else:
                    good += 1
        total = good + len(empty) + len(failed)
        (ok if not failed else bad)(f"{dash['title']:<26} {good}/{total} queries returned data"
                                    + (f", {len(empty)} empty" if empty else ""))
        for f in failed:
            bad(f"    {f}")
        for e in empty:
            info(f"    no data yet: {e}")

    # right after a Prometheus restart nothing is scraped yet - wait up to 3 minutes
    for i in range(19):
        c, raw = http(f"http://{PROM_LISTEN}/api/v1/targets?state=active")
        targets = (jload(raw).get("data") or {}).get("activeTargets") or []
        fresh = [t for t in targets if str(t.get("lastScrape", "")).startswith("0001")]
        if not fresh or i == 18:
            break
        if i == 0:
            info(f"waiting for Prometheus to poll {len(fresh)} target(s) for the first time ...")
        time.sleep(10)
    up = [t for t in targets if t.get("health") == "up"]
    ok(f"Prometheus targets up: {len(up)}/{len(targets)}")
    for t in targets:
        if t.get("health") != "up":
            lbl = t.get("labels", {})
            warn(f"    {lbl.get('job')}: {lbl.get('instance')} - {t.get('lastError', '')[:120] or 'not scraped yet'}")
    if any(t.get("labels", {}).get("job") == "windows" and t.get("health") != "up" for t in targets):
        info("    DCs need windows_exporter - see the PowerShell lines printed at the end")

# ===================================================================== main

STAGES = ["install", "snmp", "prometheus", "graylog", "windows", "fortigate", "dashboards", "check"]

WINDOWS_HELP = f"""
Windows machines: install windows_exporter {WIN_EXPORTER_VERSION} on every PC and server with the
GPO startup script Install-WindowsExporter.ps1 (instructions at its top).
Port 9182 is opened to the log server ({SERVER_IP}) only. Machines show up in Grafana
(the Windows machines dashboard) within 15 minutes of answering - no lists to edit.
"""


def main():
    global DRY, GL_PASS
    ap = argparse.ArgumentParser(description="Grafana for logs, alerts, network and servers (Nirikshak).")
    ap.add_argument("--only", help="comma-separated stages: " + ",".join(STAGES))
    ap.add_argument("--skip", help="comma-separated stages to skip")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--snmp-reset", action="store_true", help="ask for SNMP credentials again")
    a = ap.parse_args()
    DRY = a.dry_run
    stages = a.only.split(",") if a.only else list(STAGES)
    if a.skip:
        stages = [s for s in stages if s not in a.skip.split(",")]
    bad_stages = [s for s in stages if s not in STAGES]
    if bad_stages:
        ap.error(f"unknown stage(s): {', '.join(bad_stages)}")
    if os.geteuid() != 0 and not DRY and not ROOT:
        print("run as root:  sudo -E python3 grafana-setup.py", file=sys.stderr)
        return 2

    print(f"grafana-setup  stages: {', '.join(stages)}" + ("   [DRY RUN]" if DRY else ""))
    if any(s in stages for s in ("graylog", "windows", "dashboards")):
        GL_PASS = os.environ.get("GL_PASS") or getpass.getpass(f"Graylog password for {GL_ADMIN}: ")
        code, _ = http(GL_URL + "/api/system", "GET", None, {"Accept": "application/json"},
                       (GL_ADMIN, GL_PASS))
        if code != 200:
            print(f"Graylog API at {GL_URL} answered HTTP {code} - check the password", file=sys.stderr)
            return 1

    tok, built, port = None, None, None
    try:
        if "install" in stages:
            stage_install()
        if "snmp" in stages:
            stage_snmp(a.snmp_reset)
        if "prometheus" in stages:
            stage_prometheus()
        if any(s in stages for s in ("graylog", "windows", "dashboards")):
            tok = stage_graylog()
        if "windows" in stages:
            stage_windows()
        if any(s in stages for s in ("fortigate", "dashboards", "check")):
            stage_fortigate(asked="fortigate" in stages)
        if "dashboards" in stages or "check" in stages:
            port = grafana_port()
        if "dashboards" in stages:
            built = stage_grafana(tok, port)
        if "check" in stages and not DRY:
            stage_check(port, built)
    except Fatal as e:
        bad(str(e))

    print()
    if FAILURES:
        print(_c("31", f"{len(FAILURES)} problem(s):"))
        for f in FAILURES:
            print(f"   - {f}")
    if WARNINGS:
        print(_c("33", f"{len(WARNINGS)} warning(s):"))
        for w in WARNINGS:
            print(f"   - {w}")
    if port:
        print(_c("32", f"\nGrafana: http://{SERVER_IP}:{port}/   (user admin, folder {ORG})"))
    if "check" in stages or "prometheus" in stages:
        print(WINDOWS_HELP)
    return 1 if FAILURES else 0


if __name__ == "__main__":
    sys.exit(main())
