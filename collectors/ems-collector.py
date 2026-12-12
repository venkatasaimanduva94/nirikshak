#!/usr/bin/env python3
"""
FortiClient EMS Cloud -> Graylog (GELF)

Uses the FortiCloud public API gateway, which proxies EMS API calls:

    login   POST https://forticlient.forticloud.com/fct/api/public/v1/ems_api_cloud/login/
    call    ANY  https://forticlient.forticloud.com/fct/api/public/v1/ems_api<EMS_API_PATH>
    logout  POST https://forticlient.forticloud.com/fct/api/public/v1/ems_api_cloud/logout/

Writes newline-delimited JSON to the NAS archive and sends each record to
Graylog as GELF.

GELF rather than syslog: GELF carries structured fields natively, so no
pipeline parsing rule is needed. Sending via syslog meant Python's
SysLogHandler emitted "<PRI>EMSCLOUD {json}", which rsyslog parsed as a
hostname rather than a tag, and the JSON never became queryable fields.

Outbound HTTPS to FortiCloud, UDP to Graylog on localhost. No inbound
firewall rule required.

Deployment:
    /opt/nirikshak/collectors/ems-collector.py
    /etc/nirikshak/ems-collector.ini  (chmod 600 - holds the access key)
    /var/lib/ems-collector/state.json  (incremental cursor)

Graylog needs a GELF UDP input on port 12201.
"""

import argparse
import configparser
import fcntl
import json
import logging
import os
import socket
import sys
import time
from datetime import datetime, timezone, timedelta
from pathlib import Path

import requests

GATEWAY = "https://forticlient.forticloud.com/fct/api/public/v1"
LOGIN_URL = f"{GATEWAY}/ems_api_cloud/login/"
LOGOUT_URL = f"{GATEWAY}/ems_api_cloud/logout/"
API_BASE = f"{GATEWAY}/ems_api"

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

CONFIG_PATH = os.environ.get("EMS_CONFIG") or "/etc/nirikshak/ems-collector.ini"
STATE_PATH = "/var/lib/ems-collector/state.json"
LOCK_PATH = "/var/lock/ems-collector.lock"
ARCHIVE_DIR = os.path.join(ARCHIVE_ROOT, "ems-cloud")
LOG_PATH = "/var/log/ems-collector.log"

GELF_HOST = "127.0.0.1"
GELF_PORT = 12201

TIMEOUT = 60

# ---------------------------------------------------------------- logging

log = logging.getLogger("ems-collector")
log.setLevel(logging.INFO)
_fmt = logging.Formatter("%(asctime)s %(levelname)s %(message)s")
_fh = logging.FileHandler(LOG_PATH)
_fh.setFormatter(_fmt)
log.addHandler(_fh)
_sh = logging.StreamHandler(sys.stdout)
_sh.setFormatter(_fmt)
log.addHandler(_sh)


# ---------------------------------------------------------------- helpers

def load_config():
    cfg = configparser.ConfigParser()
    if not cfg.read(CONFIG_PATH):
        log.error("config not found: %s", CONFIG_PATH)
        sys.exit(1)
    section = cfg["ems"]
    for key in ("access_key", "account_email"):
        if not section.get(key):
            log.error("config missing required key: %s", key)
            sys.exit(1)
    return section


def load_state():
    try:
        with open(STATE_PATH) as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        since = datetime.now(timezone.utc) - timedelta(hours=1)
        return {"last_event_time": since.strftime("%Y-%m-%d %H:%M:%S"),
                "last_inventory": 0}


def save_state(state):
    Path(STATE_PATH).parent.mkdir(parents=True, exist_ok=True)
    tmp = STATE_PATH + ".tmp"
    with open(tmp, "w") as f:
        json.dump(state, f, indent=2)
    os.replace(tmp, STATE_PATH)


# ---------------------------------------------------------------- client

class EMSCloudClient:
    """Talks to EMS through the FortiCloud public API gateway."""

    def __init__(self, access_key, account_email):
        self.access_key = access_key
        self.account_email = account_email
        self.session_id = None
        self.http = requests.Session()

    def login(self):
        r = self.http.post(
            LOGIN_URL,
            json={"access_key": self.access_key,
                  "account_email": self.account_email},
            headers={"Content-Type": "application/json"},
            timeout=TIMEOUT,
        )
        r.raise_for_status()
        body = r.json()
        self.session_id = body.get("session_id")
        if not self.session_id:
            raise RuntimeError(f"no session_id in login response: {body}")
        log.info("authenticated (result=%s)", body.get("result"))

    def logout(self):
        if not self.session_id:
            return
        try:
            self.http.post(
                LOGOUT_URL,
                headers={"Authorization": self.session_id},
                timeout=TIMEOUT,
            )
            log.info("session closed")
        except requests.RequestException as e:
            log.warning("logout failed (session will expire): %s", e)
        finally:
            self.session_id = None

    def call(self, ems_path, params=None):
        """GET an EMS API path through the gateway."""
        r = self.http.get(
            API_BASE + ems_path,
            params=params,
            headers={
                "Authorization": self.session_id,
                "Ems-Api-Header-Content-Type": "application/json",
            },
            timeout=TIMEOUT,
        )
        r.raise_for_status()
        return r.json()

    def get_paged(self, ems_path, params=None, page_size=200, cap=20000):
        """Yield records from a paginated EMS endpoint."""
        params = dict(params or {})
        offset, total = 0, 0
        while True:
            params.update({"offset": offset, "count": page_size})
            body = self.call(ems_path, params)

            data = body.get("data", body)
            if isinstance(data, dict):
                # EMS nests the list under a key that varies by endpoint.
                for key in ("endpoints", "events", "logs", "results", "items"):
                    if isinstance(data.get(key), list):
                        data = data[key]
                        break
                else:
                    log.warning("unrecognised response shape for %s: keys=%s",
                                ems_path, list(data.keys())[:8])
                    return
            if not isinstance(data, list) or not data:
                return

            for item in data:
                yield item

            total += len(data)
            if len(data) < page_size or total >= cap:
                if total >= cap:
                    log.warning("hit record cap (%d) for %s", cap, ems_path)
                return
            offset += page_size


# ---------------------------------------------------------------- output

def archive(records, kind):
    if not records:
        return
    Path(ARCHIVE_DIR).mkdir(parents=True, exist_ok=True)
    day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    path = os.path.join(ARCHIVE_DIR, f"{kind}-{day}.ndjson")
    with open(path, "a") as f:
        for rec in records:
            f.write(json.dumps(rec, separators=(",", ":")) + "\n")
    log.info("archived %d %s -> %s", len(records), kind, path)


def send_gelf(records, kind):
    """
    Send each record to Graylog as GELF.

    Custom fields must be prefixed with an underscore; Graylog strips it
    when indexing, so "_ems_type" is searchable as "ems_type".
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sent = skipped = 0
    try:
        for rec in records:
            try:
                short = (rec.get("message") or rec.get("host")
                         or rec.get("name") or f"ems {kind}")
                gelf = {
                    "version": "1.1",
                    "host": "ems-cloud",
                    "short_message": str(short)[:250],
                    "level": 6,  # informational
                    "timestamp": datetime.now(timezone.utc).timestamp(),
                    "_ems_type": kind,
                }
                for k, v in rec.items():
                    # Skip nested structures entirely. Serialising them
                    # embeds escaped JSON inside JSON, which breaks
                    # Graylog's GELF parser.
                    if isinstance(v, (dict, list)):
                        continue
                    gelf["_" + k] = v

                # Uncompressed: Graylog's GELF decoder is stricter about
                # zlib-framed payloads, and these records are small enough
                # that compression buys nothing.
                payload = json.dumps(gelf, default=str).encode("utf-8")
                if len(payload) > 8000:
                    skipped += 1
                    continue
                sock.sendto(payload, (GELF_HOST, GELF_PORT))
                sent += 1
            except Exception as e:  # noqa: BLE001
                log.warning("gelf send failed for a record: %s", e)
    finally:
        sock.close()

    if sent:
        log.info("sent %d %s to Graylog via GELF", sent, kind)
    if skipped:
        log.warning("%d %s records too large for GELF UDP, archived only",
                    skipped, kind)


def newest_timestamp(records, current):
    """Track the newest event time seen, for the incremental cursor."""
    best = current
    for rec in records:
        for key in ("date", "timestamp", "time", "event_time", "log_time"):
            ts = rec.get(key)
            if ts and (best is None or str(ts) > str(best)):
                best = str(ts)
                break
    return best


# ---------------------------------------------------------------- main

def run(probe_only=False):
    cfg = load_config()
    state = load_state()
    client = EMSCloudClient(cfg["access_key"], cfg["account_email"])

    try:
        client.login()
    except requests.HTTPError as e:
        log.error("auth failed: %s - %s", e,
                  getattr(e.response, "text", "")[:300])
        return 2
    except (requests.RequestException, RuntimeError) as e:
        log.error("cannot reach FortiCloud gateway: %s", e)
        return 2

    try:
        # Connectivity probe - cheapest call that proves the whole chain.
        try:
            sn = client.call("/api/v1/system/serial_number")
            log.info("EMS reachable, serial_number response: %s",
                     json.dumps(sn)[:200])
        except requests.HTTPError as e:
            log.error("probe call failed: %s - %s", e,
                      getattr(e.response, "text", "")[:300])
            return 3

        if probe_only:
            log.info("probe complete, exiting (--probe)")
            return 0

        # ---- events (incremental) ----
        # /api/v1/logs/index is the working path on EMS 7.4.x. No
        # server-side time filter confirmed, so filter client-side on the
        # 'date' field returned by EMS.
        since = state.get("last_event_time")
        try:
            events = list(client.get_paged("/api/v1/logs/index"))
            events = [e for e in events
                      if str(e.get("date", "")) > str(since)]
        except requests.HTTPError as e:
            log.error("event pull failed: %s - %s", e,
                      getattr(e.response, "text", "")[:300])
            events = []

        if events:
            archive(events, "events")
            send_gelf(events, "event")
            state["last_event_time"] = newest_timestamp(
                events, state.get("last_event_time")
            )
        else:
            log.info("no new events since %s", since)

        # ---- endpoint inventory (hourly snapshot) ----
        if time.time() - state.get("last_inventory", 0) > 3600:
            try:
                endpoints = list(client.get_paged("/api/v1/endpoints/index"))
                if endpoints:
                    archive(endpoints, "endpoints")
                    send_gelf(endpoints, "endpoint")
                    state["last_inventory"] = time.time()
            except requests.HTTPError as e:
                log.error("endpoint pull failed: %s - %s", e,
                          getattr(e.response, "text", "")[:300])

        save_state(state)
        log.info("run complete")
        return 0

    finally:
        client.logout()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--probe", action="store_true",
                    help="authenticate and call serial_number only")
    args = ap.parse_args()

    Path(LOCK_PATH).parent.mkdir(parents=True, exist_ok=True)
    lock_fd = open(LOCK_PATH, "w")
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        log.info("another run is in progress, exiting")
        return 0

    try:
        return run(probe_only=args.probe)
    finally:
        fcntl.flock(lock_fd, fcntl.LOCK_UN)
        lock_fd.close()


if __name__ == "__main__":
    sys.exit(main())
