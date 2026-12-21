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
cookies=$(mktemp)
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

# Requests the sign-in page from another loopback address.
client() {
    curl -sk --noproxy '*' --interface 127.0.0.2 --max-time 5 -b "$cookies" -c "$cookies" "$@"
}

wrong_password() {
    token=$(client https://127.0.0.1:9443/login | grep -o 'name=csrf value="[^"]*"' | head -n 1 | cut -d '"' -f 2)
    [ "$(client -o /dev/null -w '%{http_code}' -H 'Origin: https://127.0.0.1:9443' \
        --data-urlencode "csrf=$token" --data username=collector --data password=wrong https://127.0.0.1:9443/login)" = 403 ]
}

banned() {
    fail2ban-client status fastacme-collector | grep 'Banned IP list' | grep -q '127\.0\.0\.2'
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
check "update requests watched" systemctl is-active --quiet fastacme-collector-update.path
check "recovery enabled" systemctl is-enabled --quiet fastacme-collector-update-recovery.service
check "update service not running" sh -c '! systemctl is-active --quiet fastacme-collector-update.service'
# The program of the recovery service exists only after the first update, so it cannot be verified here.
check "valid units" systemd-analyze verify fastacme-collector.service fastacme-collector-update.service \
    fastacme-collector-update.path
first=$(port)
check "status command" test -n "$first"
check "alerts command" fastacme-collector alerts status
check "update command" sh -c 'fastacme-collector update --status | grep -q "No update was installed"'
check "pairing key command" sh -c 'fastacme-collector key | grep -q "^fac1\."'
check "dashboard answers" eventually dashboard
check "service log" sh -c "journalctl -u $unit --no-pager | grep -q 'Reporting on UDP'"
check "administrator missing" sh -c 'fastacme-collector setup --check; [ $? -eq 3 ]'
check "private data directory" test "$(stat -c '%a %U' "$data")" = "700 fastacme-collector"

echo "== Upgrade"
check "apt reinstall" sh -c "apt-get install -y --reinstall '$package' > /tmp/fastacme-collector-test.log"
check "setup command offered" grep -q 'sudo fastacme-collector setup' /tmp/fastacme-collector-test.log
check "service running after upgrade" eventually systemctl is-active --quiet "$unit"
check "reporting identity kept" test "$(port)" = "$first"
check "dashboard answers after upgrade" eventually dashboard

if [ "$failed" -ne 0 ]; then
    systemctl status "$unit" --no-pager || true
    journalctl -u "$unit" --no-pager | tail -n 40 || true
fi

echo "== Sign-in and fail2ban"
link=$(fastacme-collector setup 2>/dev/null)
check "setup link" sh -c "curl -sk --noproxy '*' '$link' | grep -q 'Create your administrator account'"
check "fail2ban jail loaded" eventually fail2ban-client status fastacme-collector
check "setup password command" sh -c 'fastacme-collector dashboard-key | grep -Eq "^[A-Za-z0-9_-]{43}$"'
check "dashboard asks to sign in" eventually sh -c \
    "curl -sk --noproxy '*' -o /dev/null -w '%{redirect_url}' https://127.0.0.1:9443/ | grep -q '/login$'"
for attempt in 1 2 3 4 5; do
    check "wrong password $attempt" wrong_password
done
check "sign-in log" sh -c "journalctl -u $unit --no-pager | grep -q 'auth: failure client=127.0.0.2 reason=password user=collector'"
check "filter matches the journal" sh -c \
    "fail2ban-regex systemd-journal /etc/fail2ban/filter.d/fastacme-collector.conf | grep -Eq '^Lines: .* [1-9][0-9]* matched'"
check "address banned" eventually banned
check "banned address blocked" sh -c "! curl -sk --noproxy '*' --interface 127.0.0.2 --max-time 5 -o /dev/null https://127.0.0.1:9443/login"
check "other addresses not blocked" curl -sk --noproxy '*' --max-time 5 -o /dev/null https://127.0.0.1:9443/login

if [ "$failed" -ne 0 ]; then
    fail2ban-client status fastacme-collector || true
    journalctl -u fail2ban.service --no-pager | tail -n 20 || true
    tail -n 20 /var/log/fail2ban.log || true
fi

echo "== Remove"
check "apt remove" apt-get remove -y fastacme-collector
check "update units stopped" sh -c '! systemctl is-active --quiet fastacme-collector-update.path'
check "service stopped" sh -c "! systemctl is-active --quiet $unit"
check "program files removed" test ! -e /opt/fastacme-collector/FastACME.Collector
check "collector data kept" test -e "$data/state/identity.json"

echo "== Purge"
check "apt purge" apt-get purge -y fastacme-collector
check "collector data removed" test ! -e "$data"
check "update data removed" test ! -e /var/lib/fastacme-collector-update
check "fail2ban files removed" sh -c '! ls /etc/fail2ban/*/fastacme-collector.conf'
check "fail2ban jail removed" sh -c '! fail2ban-client status fastacme-collector'

rm -f /tmp/fastacme-collector-test.html /tmp/fastacme-collector-test.log "$cookies"
[ "$failed" -eq 0 ] && echo "All checks passed." || echo "Some checks failed."
exit "$failed"
