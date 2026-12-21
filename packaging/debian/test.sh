#!/bin/sh
# Installs, reinstalls, removes and purges the package on a systemd host and checks each step.
# Run as root on a disposable machine such as a CI runner. The test purges the collector data.
#
#   sudo packaging/debian/test.sh out/release/fastacme-collector_1.3.0_amd64.deb
set -u

if [ "$#" -ne 1 ] || [ "$(id -u)" -ne 0 ] || [ ! -d /run/systemd/system ]; then
    echo "Usage: $0 PACKAGE (as root, on a host that runs systemd)" >&2
    exit 2
fi
package=$(realpath "$1")
unit=fastacme-collector.service
data=/var/lib/fastacme-collector
failed=0
export DEBIAN_FRONTEND=noninteractive

if dpkg-query -W -f='${Status}' fastacme-collector 2>/dev/null | grep -q 'ok installed' || [ -e "$data" ]; then
    echo "A collector is already installed on this machine." >&2
    exit 2
fi

check() {
    name=$1
    shift
    if "$@" >/dev/null 2>&1; then
        echo "PASS $name"
    else
        echo "FAIL $name"
        failed=1
    fi
}

# Repeats a command for up to 30 seconds until it succeeds.
eventually() {
    attempt=0
    until "$@" >/dev/null 2>&1; do
        attempt=$((attempt + 1))
        [ "$attempt" -lt 60 ] || return 1
        sleep 0.5
    done
}

dashboard() {
    [ "$(curl -sk --noproxy '*' -o /tmp/fastacme-collector-test.html -w '%{http_code}' https://127.0.0.1:9443/)" = 200 ] &&
        grep -q FastACME /tmp/fastacme-collector-test.html
}

port() {
    fastacme-collector status | sed -n 's/^UDP port: //p'
}

echo "== Install"
check "apt install" apt-get install -y "$package"
check "service enabled" systemctl is-enabled --quiet "$unit"
check "service running" eventually systemctl is-active --quiet "$unit"
check "service account" test "$(systemctl show -p User --value "$unit")" = fastacme-collector
check "read API not enabled" sh -c '! systemctl is-enabled --quiet fastacme-collector-api.service'
first=$(port)
check "status command" test -n "$first"
check "alerts command" fastacme-collector alerts status
check "pairing key command" sh -c 'fastacme-collector key | grep -q "^fac1\."'
check "dashboard answers" eventually dashboard
check "service log" sh -c "journalctl -u $unit --no-pager | grep -q 'Reporting on UDP'"
check "private data directory" test "$(stat -c '%a %U' "$data")" = "700 fastacme-collector"

echo "== Upgrade"
check "apt reinstall" apt-get install -y --reinstall "$package"
check "service running after upgrade" eventually systemctl is-active --quiet "$unit"
check "reporting identity kept" test "$(port)" = "$first"
check "dashboard answers after upgrade" eventually dashboard

if [ "$failed" -ne 0 ]; then
    systemctl status "$unit" --no-pager || true
    journalctl -u "$unit" --no-pager | tail -n 40 || true
fi

echo "== Remove"
check "apt remove" apt-get remove -y fastacme-collector
check "service stopped" sh -c "! systemctl is-active --quiet $unit"
check "program files removed" test ! -e /opt/fastacme-collector/FastACME.Collector
check "collector data kept" test -e "$data/state/identity.json"

echo "== Purge"
check "apt purge" apt-get purge -y fastacme-collector
check "collector data removed" test ! -e "$data"

rm -f /tmp/fastacme-collector-test.html
[ "$failed" -eq 0 ] && echo "All checks passed." || echo "Some checks failed."
exit "$failed"
