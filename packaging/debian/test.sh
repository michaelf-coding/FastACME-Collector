#!/bin/sh
# Installs, reinstalls, removes and purges the package on a systemd host and checks each step.
# Run as root on a disposable machine such as a CI runner. The test purges the collector data.
#
#   sudo packaging/debian/test.sh candidate.deb [previous.deb]
set -u

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ] || [ "$(id -u)" -ne 0 ] || [ ! -d /run/systemd/system ]; then
    echo "Usage: $0 PACKAGE [PREVIOUS] (as root, on a disposable host that runs systemd)" >&2
    exit 2
fi
package=$(realpath -e "$1") || exit 2
previous=
if [ "$#" -eq 2 ]; then
    previous=$(realpath -e "$2") || exit 2
    [ "$previous" != "$package" ] || exit 2
fi
unit=fastacme-collector.service
api=fastacme-collector-api.service
readers=/etc/fastacme-collector/readers
data=/var/lib/fastacme-collector
failed=0
export DEBIAN_FRONTEND=noninteractive

if dpkg-query -W fastacme-collector >/dev/null 2>&1; then
    echo "A collector is already installed on this machine." >&2
    exit 2
fi
for path in "$data" /opt/fastacme-collector /var/lib/fastacme-collector-update /etc/fastacme-collector \
    "/etc/systemd/system/$unit" "/etc/systemd/system/$api"; do
    if [ -e "$path" ] || [ -L "$path" ]; then
        echo "Refusing to change the existing path $path." >&2
        exit 2
    fi
done
scratch=$(mktemp -d) || exit 1
cookies=$scratch/cookies
trap 'rm -rf -- "$scratch"' EXIT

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
    [ "$(curl -sk --noproxy '*' -o "$scratch/page" -w '%{http_code}' https://127.0.0.1:9443/)" = 200 ] &&
        grep -q FastACME "$scratch/page"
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

# fail2ban lists an address shortly before the firewall rule is in place.
blocked() {
    ! client -o /dev/null https://127.0.0.1:9443/login
}

identity() {
    fastacme-collector status | grep -E '^(UDP port|Reporting key SHA256|Dashboard certificate SHA256): '
}

client_retained() {
    fastacme-collector status | awk -v id="$client_id" '$1 == id && $2 == "pending" { found=1 } END { exit !found }'
}

reader() {
    curl -fsS --noproxy '*' --max-time 5 --cacert "$scratch/server.crt" \
        --cert "$scratch/reader.crt" --key "$scratch/reader.key" \
        https://127.0.0.1:49743/api/v1/certificates | grep -Fxq '[]'
}

verify_version() {
    expected=$(dpkg-deb -f "$1" Version | tr '~' '-')
    actual=$(fastacme-collector --version) || exit 1
    check "installed Collector $expected" test "$actual" = "$expected"
    dpkg-deb -x "$1" "$scratch/extracted" || exit 1
    check "application matches package" cmp "$scratch/extracted/opt/fastacme-collector/FastACME.Collector.dll" \
        /opt/fastacme-collector/FastACME.Collector.dll
}

verify_installation() {
    check "collector enabled" systemctl is-enabled --quiet "$unit"
    check "dashboard answers" eventually dashboard
    check "service data path" sh -c 'systemctl show -p ExecStart --value "$1" | grep -Fq -- "--data $2 "' sh "$unit" "$data"
    check "port, reporting key and certificate kept" test "$(identity)" = "$first"
    check "client kept" client_retained
    if [ -n "$previous" ]; then
        check "read API enabled" systemctl is-enabled --quiet "$api"
        check "reader still authorized" eventually reader
    else
        check "read API disabled" sh -c '! systemctl is-enabled --quiet "$1" && ! systemctl is-active --quiet "$1"' sh "$api"
    fi
}

reinstall() {
    apt-get install -y --reinstall "$package" > "$scratch/apt.log"
}

echo "== Install"
apt-get install -y "${previous:-$package}" || exit 1
verify_version "${previous:-$package}"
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
first=$(identity)
check "status includes port and both fingerprints" test "$(printf '%s\n' "$first" | wc -l)" -eq 3
client_id=$(fastacme-collector key | awk -F '[.]' '$1 == "fac1" && NF == 4 { print $3 }')
check "pairing key has a client ID" test -n "$client_id"
check "initial dashboard answers" eventually dashboard
if [ -n "$previous" ]; then
    # Exercise the optional API across a real upgrade. The regular reinstall run keeps it disabled.
    echo "== Authorize a temporary local reader on the previous release"
    fastacme-collector server-cert > "$scratch/server.crt" || exit 1
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
        -keyout "$scratch/reader.key" -out "$scratch/reader.crt" -days 1 -subj '/CN=CI reader' \
        -addext 'basicConstraints=critical,CA:FALSE' -addext 'keyUsage=critical,digitalSignature' \
        -addext 'extendedKeyUsage=clientAuth' || exit 1
    install -d -o root -g fastacme-collector -m 0750 "$readers" || exit 1
    install -o root -g fastacme-collector -m 0640 "$scratch/reader.crt" "$readers/ci.crt" || exit 1
    systemctl enable --now "$api" || exit 1
    verify_installation
    echo "== Upgrade the shipped package to the candidate"
    reinstall || exit 1
    verify_version "$package"
    verify_installation
    check "restart both services" systemctl restart "$unit" "$api"
    verify_installation
fi
check "alerts command" fastacme-collector alerts status
check "update command" sh -c 'fastacme-collector update --status | grep -q "No update was installed"'
check "pairing key command" sh -c 'fastacme-collector key | grep -q "^fac1\."'
check "dashboard answers" eventually dashboard
check "service log" sh -c "journalctl -u $unit --no-pager | grep -q 'Reporting on UDP'"
check "administrator missing" sh -c 'fastacme-collector setup --check; [ $? -eq 3 ]'
check "private data directory" test "$(stat -c '%a %U' "$data")" = "700 fastacme-collector"

echo "== Reinstall candidate"
check "apt reinstall" reinstall
verify_version "$package"
check "setup command offered" grep -q 'sudo fastacme-collector setup' "$scratch/apt.log"
check "service running after upgrade" eventually systemctl is-active --quiet "$unit"
verify_installation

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
check "banned address blocked" eventually blocked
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

if [ -n "$previous" ]; then
    check "read API stopped" sh -c '! systemctl is-active --quiet "$1"' sh "$api"
    rm -f "$readers/ci.crt"
    rmdir "$readers" /etc/fastacme-collector
fi
[ "$failed" -eq 0 ] && echo "All checks passed." || echo "Some checks failed."
exit "$failed"
