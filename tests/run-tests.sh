#!/usr/bin/env bash
# Offline tests: config parsing in Python and bash, generated queries,
# installer dry run. No root, network or services needed.
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1
cd "$(dirname "$0")/.."
pass=0
t() { printf '  %-60s' "$1"; }
okk() { echo ok; pass=$((pass + 1)); }

conf=$(mktemp); trap 'rm -f "$conf"' EXIT
cat > "$conf" <<'CONF'
ORG_NAME="Example Corp"
SERVER_IP=192.0.2.10
TIMEZONE=Europe/London
AD_DOMAIN=corp.example.com
DC_HOSTS=adc1,adc2
LOGON_SERVERS=adc1,files1
ADMIN_SOURCES=10.0.60.0/24,ADMIN-PC1
ADMIN_ACCOUNTS=Administrator,itadmin
WAN_LINKS=port16=ISP-A,port15=ISP-B
ALERT_TO=it@example.com
SMTP_HOST=mail.example.com
SWITCH_UPLINKS_REGEX="Ethernet1/(49|50)"
CONF

t "config parses in bash (set -a; .)"
bash -c "set -euo pipefail; set -a; . '$conf'; [[ \$ORG_NAME == 'Example Corp' && \$SWITCH_UPLINKS_REGEX == 'Ethernet1/(49|50)' ]]" && okk

t "graylog-preset reads the config"
out=$(NIRIKSHAK_CONF="$conf" python3 - <<'PY'
import importlib.util, sys
sys.argv = ["x"]
s = importlib.util.spec_from_file_location("p", "graylog/graylog-preset.py")
p = importlib.util.module_from_spec(s); s.loader.exec_module(p)
assert p.ORG == "Example Corp", p.ORG
assert p.DCS == "source:(adc1* OR adc2*)", p.DCS
assert p.LOGON_SERVERS == ["adc1", "files1"]
assert p.ALERT_TO == ["it@example.com"]
assert p.SERVER_SETTINGS["transport_email_hostname"] == "mail.example.com"
assert p.TIMEZONE == "Europe/London"
assert "fortigate_dstintf:(port16 OR port15)" == p.WAN_OUT, p.WAN_OUT
titles = [a[0] for a in p.EXTRA_ALERTS]
assert "RDP to DC from Unknown Machine" in titles
rdp = [a for a in p.EXTRA_ALERTS if a[0].startswith("RDP")][0][2]
assert "IpAddress:10.0.60.*" in rdp and 'WorkstationName:"ADMIN-PC1"' in rdp, rdp
assert "Example Corp" in p.LOGON_BODY and "${SIGNATURE}" not in p.GENERIC_BODY
print(len(titles) + 3)
PY
) && [[ $out == 17 ]] && okk || { echo "FAILED ($out)"; exit 1; }

t "graylog-preset without ADMIN_SOURCES has 16 alerts"
out=$(NIRIKSHAK_CONF=/dev/null ALERT_TO=x@example.com python3 - <<'PY'
import importlib.util, sys
sys.argv = ["x"]
s = importlib.util.spec_from_file_location("p", "graylog/graylog-preset.py")
p = importlib.util.module_from_spec(s); s.loader.exec_module(p)
print(len(p.EXTRA_ALERTS) + 3)
PY
) && [[ $out == 16 ]] && okk || { echo "FAILED ($out)"; exit 1; }

t "grafana-setup reads the config"
NIRIKSHAK_CONF="$conf" python3 - <<'PY' && okk
import importlib.util, sys
sys.argv = ["x"]
s = importlib.util.spec_from_file_location("g", "grafana/grafana-setup.py")
g = importlib.util.module_from_spec(s); s.loader.exec_module(g)
assert g.DOMAIN == "corp.example.com"
assert g.TARGETS["windows"] == ["adc1.corp.example.com:9182", "adc2.corp.example.com:9182"], g.TARGETS
assert 'ifName=~"port16|port15"' in g.WAN_PANEL["exprs"][0][0]
assert '"link", "ISP-A", "ifName", "port16"' in g.WAN_PANEL["exprs"][0][0]
assert g.DCS == "source:(adc1* OR adc2*)"
assert 'Ethernet1/(49|50)' in g.UPLINKS
PY

t "truenas-audit loads and uses the archive dir"
NIRIKSHAK_CONF="$conf" ARCHIVE_DIR=/srv/archive python3 - <<'PY' && okk
import importlib.util, sys
sys.argv = ["x"]
s = importlib.util.spec_from_file_location("t", "collectors/truenas-audit.py")
t = importlib.util.module_from_spec(s); s.loader.exec_module(t)
assert t.ARCHIVE_DIR == "/srv/archive"
assert str(t.LOCAL_TZ) == "Europe/London"
a, d = t.interpret({"event": "CLOSE", "event_data": {"file": {"path": "a/b.exr"},
                    "operations": {"read_bytes": "2048", "write_bytes": 0}}})
assert (a, d["path"], d["read_bytes"]) == ("READ", "a/b.exr", 2048), (a, d)
assert t.is_junk({"path": "x/.DS_Store"}, t.DEFAULT_SKIP.split(","))
PY

t "web tools and collectors import"
for f in web/logviewer.py web/tv-dashboard.py web/user-search.py collectors/ems-collector.py collectors/sg-collector.py tools/who-was-on.py; do
    python3 -m py_compile "$f"
done && okk

t "installer dry run (all components)"
out=$(./install.sh --dry-run --yes 2>&1) || { echo "FAILED"; echo "$out" | tail -20; exit 1; }
grep -q "== done ==" <<<"$out" && okk

t "installer rejects an unknown component"
if ./install.sh --dry-run --yes --components nope >/dev/null 2>&1; then echo FAILED; exit 1; else okk; fi

echo "  $pass passed"
