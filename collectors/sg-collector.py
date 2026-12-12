#!/usr/bin/env python3
"""
ShotGrid / Flow Production Tracking -> Graylog (GELF)

Polls the EventLogEntry table using an incrementing id cursor, writes
newline-delimited JSON to the NAS archive, and sends each record to Graylog
as GELF.

GELF rather than syslog: GELF carries structured fields natively, so no
pipeline parsing rule is needed. Sending via syslog meant Python's
SysLogHandler emitted "<PRI>SHOTGRID {json}", which rsyslog parsed as a
hostname rather than a tag, and the JSON never became queryable fields.

Outbound HTTPS to ShotGrid, UDP to Graylog on localhost. No inbound
firewall rule required.

Deployment:
    /opt/nirikshak/collectors/sg-collector.py
    /etc/nirikshak/sg-collector.ini   (chmod 600 - holds the API key)
    /var/lib/sg-collector/state.json   (last processed event id)

Graylog needs a GELF UDP input on port 12201.
"""

import argparse
import configparser
import fcntl
import json
import logging
import os
import smtplib
import socket
import sys
from datetime import datetime, timezone
from email.message import EmailMessage
from pathlib import Path

try:
    import shotgun_api3
except ImportError:
    sys.stderr.write(
        "shotgun_api3 not installed. Run:\n"
        "  sudo pip3 install shotgun-api3 --break-system-packages\n"
    )
    sys.exit(1)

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

CONFIG_PATH = os.environ.get("SG_CONFIG") or "/etc/nirikshak/sg-collector.ini"
STATE_PATH = "/var/lib/sg-collector/state.json"
LOCK_PATH = "/var/lock/sg-collector.lock"
ARCHIVE_DIR = os.path.join(ARCHIVE_ROOT, "shotgrid")
LOG_PATH = "/var/log/sg-collector.log"

GELF_HOST = "127.0.0.1"
GELF_PORT = 12201

# Records per API call. ShotGrid handles 500 comfortably.
BATCH_SIZE = 500

# Safety cap per run so a large backlog doesn't produce an unbounded run.
# Remaining records are collected on the next run.
MAX_PER_RUN = 10000

EVENT_FIELDS = [
    "id",
    "event_type",
    "description",
    "created_at",
    "user",
    "entity",
    "project",
    "attribute_name",
    "meta",
    "session_uuid",
]

# High-volume, low-value event types excluded at the API call so they are
# never transferred or indexed. These come from ordinary UI use (thumbnail
# loads, saving a column layout) rather than production activity.
#
# Shotgun_Attachment_View records who viewed which media. If media access
# auditing matters, remove it from this list and accept the volume.
# Only alert on events newer than this. The id cursor already prevents
# re-collecting, but if the collector has been stopped for hours it picks
# up the whole backlog on the next run - without this, that means an inbox
# full of notifications about deletions that happened overnight.
#
# Those events are still archived and sent to Graylog; they just do not
# generate mail.
ALERT_MAX_AGE_MINUTES = 60


# Event types that trigger an email the moment they are collected.
# Substring match, so "_Retirement" catches every entity type at once.
#
# Deletions are the case worth alerting on: a mistaken bulk retirement is
# recoverable if someone notices within minutes and expensive if nobody
# notices for a week.
ALERT_EVENT_TYPES = [
    "Shotgun_Shot_Retirement",
    "Shotgun_Asset_Retirement",
    "Shotgun_Sequence_Retirement",
    "Shotgun_Version_Retirement",
    "Shotgun_PublishedFile_Retirement",
    "Shotgun_HumanUser_New",
    "Shotgun_ApiUser_New",
    "Shotgun_PermissionRuleSet_Change",
]


EXCLUDED_EVENT_TYPES = [
    "Shotgun_Attachment_View",
    "Shotgun_PageSetting_New",
    "Shotgun_PageSetting_Change",
    "Shotgun_Page_View",
]

# ---------------------------------------------------------------- logging

log = logging.getLogger("sg-collector")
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
    section = cfg["shotgrid"]
    for key in ("server_url", "script_name", "api_key"):
        if not section.get(key):
            log.error("config missing required key: %s", key)
            sys.exit(1)
    return section


def load_state():
    try:
        with open(STATE_PATH) as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return {"last_event_id": None}


def save_state(state):
    Path(STATE_PATH).parent.mkdir(parents=True, exist_ok=True)
    tmp = STATE_PATH + ".tmp"
    with open(tmp, "w") as f:
        json.dump(state, f, indent=2)
    os.replace(tmp, STATE_PATH)


def json_safe(obj):
    """ShotGrid returns datetime objects; make them serialisable."""
    if isinstance(obj, datetime):
        return obj.isoformat()
    return str(obj)


def flatten(event):
    """
    Collapse ShotGrid's nested entity dicts into flat, queryable fields.

    ShotGrid returns things like:
        "user": {"type": "HumanUser", "id": 42, "name": "Jane Doe"}

    Nested objects are awkward to query, so promote the useful parts to
    top-level fields.
    """
    out = {
        "sg_type": "event",
        "sg_event_id": event.get("id"),
        "event_type": event.get("event_type"),
        "description": event.get("description"),
        "created_at": json_safe(event.get("created_at")),
        "attribute_name": event.get("attribute_name"),
        "session_uuid": event.get("session_uuid"),
    }

    for key, prefix in (("user", "user"),
                        ("entity", "entity"),
                        ("project", "project")):
        val = event.get(key)
        if isinstance(val, dict):
            out[f"{prefix}_name"] = val.get("name")
            out[f"{prefix}_id"] = val.get("id")
            out[f"{prefix}_type"] = val.get("type")

    # meta is a nested dict whose shape varies by event type. Serialising
    # it to a string embeds escaped JSON inside JSON, which breaks
    # Graylog's GELF parser. Extract the useful scalars instead - they are
    # more queryable than an opaque blob would have been.
    meta = event.get("meta")
    if isinstance(meta, dict):
        for key in ("type", "attribute_name", "entity_type", "entity_id",
                    "in_create", "field_data_type", "old_value",
                    "new_value"):
            val = meta.get(key)
            if val is not None and not isinstance(val, (dict, list)):
                out["meta_" + key] = val

    return {k: v for k, v in out.items() if v is not None}


# ---------------------------------------------------------------- output

def archive(records):
    if not records:
        return
    Path(ARCHIVE_DIR).mkdir(parents=True, exist_ok=True)
    day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    path = os.path.join(ARCHIVE_DIR, f"events-{day}.ndjson")
    with open(path, "a") as f:
        for rec in records:
            f.write(json.dumps(rec, default=json_safe,
                               separators=(",", ":")) + "\n")
    log.info("archived %d events -> %s", len(records), path)


def send_gelf(records):
    """
    Send each record to Graylog as GELF.

    Custom fields must be prefixed with an underscore; Graylog strips it
    when indexing, so "_sg_type" is searchable as "sg_type".

    GELF over UDP has a practical datagram limit. Compressed payloads are
    well under it for these records, but oversized ones are skipped with a
    warning rather than silently truncated.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sent = skipped = 0
    try:
        for rec in records:
            try:
                gelf = {
                    "version": "1.1",
                    "host": "shotgrid",
                    "short_message": str(
                        rec.get("description") or rec.get("event_type")
                        or "shotgrid event"
                    )[:250],
                    "level": 6,  # informational
                    "timestamp": datetime.now(timezone.utc).timestamp(),
                }
                for k, v in rec.items():
                    gelf["_" + k] = v

                # Uncompressed: Graylog's GELF decoder is stricter about
                # zlib-framed payloads, and these records are small enough
                # that compression buys nothing.
                payload = json.dumps(
                    gelf, default=json_safe
                ).encode("utf-8")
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
        log.info("sent %d events to Graylog via GELF", sent)
    if skipped:
        log.warning("%d records too large for GELF UDP, archived only",
                    skipped)


def load_alert_config():
    """Alerting is optional - absent config means it stays off."""
    cfg = configparser.ConfigParser()
    cfg.read(CONFIG_PATH)
    if "alerts" not in cfg:
        return None
    a = cfg["alerts"]
    if a.get("enabled", "false").lower() not in ("true", "yes", "1"):
        return None
    if not a.get("to"):
        log.warning("alerts enabled but no recipient set; skipping")
        return None
    return a


def event_age_minutes(rec):
    """Minutes since the event happened, or None if unparseable."""
    raw = str(rec.get("created_at", ""))
    if not raw:
        return None
    try:
        # ShotGrid returns ISO 8601 with an offset: 2026-09-24T16:31:24+05:30
        when = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return (datetime.now(timezone.utc) - when).total_seconds() / 60


def matching_alerts(records):
    """
    Records that match ALERT_EVENT_TYPES and are recent enough to be worth
    mailing about.
    """
    out, stale = [], 0
    for rec in records:
        et = str(rec.get("event_type", ""))
        if not any(pattern in et for pattern in ALERT_EVENT_TYPES):
            continue

        age = event_age_minutes(rec)
        if age is not None and age > ALERT_MAX_AGE_MINUTES:
            stale += 1
            continue
        out.append(rec)

    if stale:
        log.info("suppressed %d alert%s for events older than %d minutes",
                 stale, "s" if stale != 1 else "", ALERT_MAX_AGE_MINUTES)
    return out


def friendly_label(event_type):
    """
    Turn ShotGrid's internal event names into plain English.

        Shotgun_Shot_Retirement   -> Shot Deleted
        Shotgun_HumanUser_New     -> User Created
        Shotgun_Task_Change       -> Task Changed

    Worth doing because these emails go to production and pipeline, not
    just IT. "Retirement" is ShotGrid's word for deletion and means
    nothing to anyone who has not read the API docs.
    """
    name = str(event_type).replace("Shotgun_", "")
    if "_" not in name:
        return name

    entity, _, action = name.rpartition("_")

    actions = {
        "Retirement": "Deleted",
        "Revival": "Restored",
        "New": "Created",
        "Change": "Changed",
    }
    entities = {
        "HumanUser": "User",
        "ApiUser": "API User",
        "PublishedFile": "Published File",
        "PermissionRuleSet": "Permissions",
        "PlaylistVersionConnection": "Playlist Link",
    }

    entity = entities.get(entity, entity)
    action = actions.get(action, action)

    # "Permissions Changed" reads better than "Permissions Change"
    return f"{entity} {action}".strip()


def _html_escape(s):
    return (str(s).replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;").replace('"', "&quot;"))


def _event_colour(event_type):
    """Red for deletions, amber for changes, green for creations."""
    et = str(event_type).lower()
    if "_retirement" in et or "delete" in et:
        return "#c0392b"
    if "_new" in et or "create" in et:
        return "#1e8449"
    return "#b7791f"


def build_alert_html(records, by_user):
    """
    Table-based layout with inline styles.

    Mail clients strip <style> blocks and ignore flexbox and grid, so this
    uses tables and style attributes throughout. It looks dated as markup
    because that is what renders consistently in Outlook.
    """
    n = len(records)
    rows = []

    for user, recs in sorted(by_user.items()):
        rows.append(
            f'<tr><td colspan="2" style="padding:18px 16px 6px;'
            f'border-bottom:2px solid #e2e8f0;">'
            f'<span style="font:600 15px/1.3 Arial,sans-serif;color:#1a202c;">'
            f'{_html_escape(user)}</span> '
            f'<span style="font:400 13px/1.3 Arial,sans-serif;color:#718096;">'
            f'&middot; {len(recs)} event{"s" if len(recs) != 1 else ""}'
            f'</span></td></tr>'
        )

        for r in sorted(recs, key=lambda x: str(x.get("created_at", ""))):
            when = str(r.get("created_at", ""))[:19].replace("T", " ")
            et = friendly_label(r.get("event_type", ""))
            colour = _event_colour(r.get("event_type", ""))
            proj = r.get("project_name", "")
            entity = r.get("entity_name", "")
            desc = str(r.get("description", ""))[:250]

            context = " / ".join(x for x in (proj, entity) if x)

            rows.append(
                f'<tr>'
                f'<td style="padding:10px 0 10px 16px;vertical-align:top;'
                f'white-space:nowrap;border-bottom:1px solid #edf2f7;'
                f'border-left:3px solid {colour};">'
                f'<span style="font:400 12px/1.4 Consolas,Menlo,monospace;'
                f'color:#718096;">{_html_escape(when)}</span>'
                f'</td>'
                f'<td style="padding:10px 16px;vertical-align:top;'
                f'border-bottom:1px solid #edf2f7;">'
                f'<div style="font:600 13px/1.4 Arial,sans-serif;'
                f'color:{colour};">{_html_escape(et)}</div>'
                + (f'<div style="font:400 12px/1.5 Arial,sans-serif;'
                   f'color:#4a5568;margin-top:2px;">'
                   f'{_html_escape(context)}</div>' if context else "")
                + (f'<div style="font:400 12px/1.5 Arial,sans-serif;'
                   f'color:#718096;margin-top:3px;">'
                   f'{_html_escape(desc)}</div>' if desc else "")
                + f'</td></tr>'
            )

    return f"""<!doctype html>
<html><body style="margin:0;padding:0;background:#f7fafc;">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0"
       style="background:#f7fafc;padding:24px 12px;">
<tr><td align="center">
  <table role="presentation" width="640" cellpadding="0" cellspacing="0"
         style="max-width:640px;width:100%;background:#ffffff;
                border:1px solid #e2e8f0;border-radius:6px;">

    <tr><td colspan="2" style="padding:18px 16px;background:#2d3748;
                   border-radius:6px 6px 0 0;">
      <div style="font:600 16px/1.3 Arial,sans-serif;color:#ffffff;">
        ShotGrid activity alert
      </div>
      <div style="font:400 13px/1.4 Arial,sans-serif;color:#a0aec0;
                  margin-top:3px;">
        {n} event{"s" if n != 1 else ""} matched alerting rules
      </div>
    </td></tr>

    {"".join(rows)}

    <tr><td colspan="2" style="padding:14px 16px;background:#f7fafc;
             border-top:1px solid #e2e8f0;border-radius:0 0 6px 6px;">
      <div style="font:400 11px/1.5 Arial,sans-serif;color:#a0aec0;">
        {ORG} &middot; automated ShotGrid monitoring &middot;
        {datetime.now().strftime("%Y-%m-%d %H:%M")}
      </div>
    </td></tr>

  </table>
</td></tr>
</table>
</body></html>"""


def build_alert_text(records, by_user):
    """Plain-text alternative, for clients that will not render HTML."""
    n = len(records)
    lines = [
        f"{n} ShotGrid event{'s' if n != 1 else ''} matched alerting rules.",
        "",
    ]
    for user, recs in sorted(by_user.items()):
        lines.append(f"{user}  ({len(recs)})")
        lines.append("-" * 60)
        for r in sorted(recs, key=lambda x: str(x.get("created_at", ""))):
            when = str(r.get("created_at", ""))[:19].replace("T", " ")
            et = friendly_label(r.get("event_type", ""))
            proj = r.get("project_name", "")
            entity = r.get("entity_name", "")
            desc = r.get("description", "")
            lines.append(f"  {when}  {et}")
            if proj or entity:
                sep = " / " if proj and entity else ""
                lines.append(f"      {proj}{sep}{entity}")
            if desc:
                lines.append(f"      {desc[:200]}")
        lines.append("")
    lines += [
        "-" * 60,
        f"{ORG} - automated ShotGrid monitoring",
        f"Sent: {datetime.now().strftime('%Y-%m-%d %H:%M')}",
    ]
    return "\n".join(lines)


def send_alert(records, cfg):
    """
    One email per run listing every matching event, not one per event.

    A bulk retirement produces dozens of events in the same second - the
    screenshot that prompted this showed nine within one second. Sending
    an email each would bury the signal in its own noise.

    Sent as multipart/alternative: HTML for normal reading, plain text for
    clients that refuse it.
    """
    if not records:
        return

    by_user = {}
    for r in records:
        by_user.setdefault(r.get("user_name", "unknown"), []).append(r)

    n = len(records)
    users = ", ".join(sorted(by_user))
    kinds = sorted({friendly_label(r.get("event_type", ""))
                    for r in records})

    # Lead with what happened, not a count - the subject line is read in a
    # notification preview, where "Shot Deleted" lands and "1 event" does
    # not.
    subject = "[ShotGrid] " + ", ".join(kinds[:2])
    if len(kinds) > 2:
        subject += f" +{len(kinds) - 2} more"
    if n > 1:
        subject += f" ({n})"
    subject += f" - {users}"

    # Comma-separated list, tolerant of spaces and trailing commas.
    # send_message() reads recipients from the To header, so a malformed
    # entry here silently drops that person rather than erroring.
    recipients = [a.strip() for a in cfg["to"].split(",") if a.strip()]
    if not recipients:
        log.warning("no valid recipients in alert config; skipping")
        return

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = cfg.get("from", os.environ.get("SMTP_FROM") or "shotgrid-alerts@localhost")
    msg["To"] = ", ".join(recipients)
    msg.set_content(build_alert_text(records, by_user))
    msg.add_alternative(build_alert_html(records, by_user), subtype="html")

    try:
        with smtplib.SMTP(cfg.get("smtp_host", os.environ.get("SMTP_HOST") or "localhost"),
                          int(cfg.get("smtp_port", 25)), timeout=30) as s:
            s.send_message(msg)
        log.info("alert sent: %d events to %d recipient%s: %s",
                 n, len(recipients), "s" if len(recipients) != 1 else "",
                 ", ".join(recipients))
    except Exception as e:  # noqa: BLE001
        # A failed alert must not stop collection - the events are already
        # archived and sent to Graylog by this point.
        log.error("alert email failed: %s", e)


# ---------------------------------------------------------------- main

def run(probe_only=False, backfill_from=None, alerts=True):
    cfg = load_config()
    state = load_state()
    alert_cfg = load_alert_config() if alerts else None

    try:
        sg = shotgun_api3.Shotgun(
            cfg["server_url"],
            script_name=cfg["script_name"],
            api_key=cfg["api_key"],
        )
    except Exception as e:  # noqa: BLE001
        log.error("could not create ShotGrid connection: %s", e)
        return 2

    # sg.info() alone does NOT validate credentials - it returns the server
    # version to anonymous callers. A real read is required.
    try:
        info = sg.info()
        sg.find_one("EventLogEntry", filters=[], fields=["id"])
        log.info("authenticated to ShotGrid %s", info.get("version"))
    except Exception as e:  # noqa: BLE001
        log.error("auth or connection failed: %s", e)
        return 2

    if probe_only:
        log.info("probe complete, exiting (--probe)")
        return 0

    last_id = backfill_from if backfill_from is not None \
        else state.get("last_event_id")

    # First run with no cursor: start from the newest event rather than
    # pulling the entire history, which can be millions of records.
    if last_id is None:
        newest = sg.find_one(
            "EventLogEntry", filters=[], fields=["id"],
            order=[{"field_name": "id", "direction": "desc"}],
        )
        last_id = newest["id"] if newest else 0
        log.info("no cursor found, starting from current event id %d", last_id)
        state["last_event_id"] = last_id
        save_state(state)
        return 0

    total = 0
    while total < MAX_PER_RUN:
        try:
            events = sg.find(
                "EventLogEntry",
                filters=[
                    ["id", "greater_than", last_id],
                    ["event_type", "not_in", EXCLUDED_EVENT_TYPES],
                ],
                fields=EVENT_FIELDS,
                order=[{"field_name": "id", "direction": "asc"}],
                limit=BATCH_SIZE,
            )
        except Exception as e:  # noqa: BLE001
            log.error("event query failed: %s", e)
            break

        if not events:
            break

        records = [flatten(e) for e in events]
        archive(records)
        send_gelf(records)

        if alert_cfg:
            send_alert(matching_alerts(records), alert_cfg)

        last_id = events[-1]["id"]
        state["last_event_id"] = last_id
        # Save after each batch so a crash mid-run does not replay
        # already-processed events.
        save_state(state)

        total += len(events)
        if len(events) < BATCH_SIZE:
            break

    if total:
        log.info("run complete, %d events processed, cursor at id %d",
                 total, last_id)
        if total >= MAX_PER_RUN:
            log.warning("hit per-run cap (%d); backlog remains, next run "
                        "will continue", MAX_PER_RUN)
    else:
        log.info("no new events since id %s", last_id)

    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--probe", action="store_true",
                    help="authenticate and exit")
    ap.add_argument("--backfill-from", type=int, metavar="EVENT_ID",
                    help="ignore saved cursor and pull from this event id")
    ap.add_argument("--no-alerts", action="store_true",
                    help="collect without sending alert emails")
    args = ap.parse_args()

    # Prevent overlapping runs. The systemd timer can fire while a previous
    # run is still draining a backlog.
    Path(LOCK_PATH).parent.mkdir(parents=True, exist_ok=True)
    lock_fd = open(LOCK_PATH, "w")
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        log.info("another run is in progress, exiting")
        return 0

    try:
        # Backfilling replays historical events; alerting on them would
        # send a flood of notifications about things that already happened.
        alerts = not (args.no_alerts or args.backfill_from)
        return run(probe_only=args.probe,
                   backfill_from=args.backfill_from,
                   alerts=alerts)
    finally:
        fcntl.flock(lock_fd, fcntl.LOCK_UN)
        lock_fd.close()


if __name__ == "__main__":
    sys.exit(main())
