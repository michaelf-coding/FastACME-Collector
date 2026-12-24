#!/bin/sh
# Builds the Debian package from a published, self-contained linux-x64 directory.
#
#   dotnet publish src/FastACME.Collector -c Release -r linux-x64 --self-contained true -o out/linux-x64
#   packaging/debian/build.sh out/linux-x64 1.3.0 out/release
#
# Requires dpkg-deb. A version with a pre-release suffix, such as 1.3.0-rc.1, becomes 1.3.0~rc.1,
# which sorts before 1.3.0. The file name keeps the hyphen, because release files are published under
# names of letters, digits, dots, hyphens and underscores only.
set -eu

if [ "$#" -ne 3 ]; then
    echo "Usage: $0 PUBLISH_DIRECTORY VERSION OUTPUT_DIRECTORY" >&2
    exit 2
fi
source=$1
version=$2
output=$3
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repository=$(CDPATH= cd -- "$here/../.." && pwd)

if ! printf '%s\n' "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$'; then
    echo "Use a version such as 1.3.0 or 1.3.0-rc.1, not '$version'." >&2
    exit 2
fi
if [ ! -x "$source/FastACME.Collector" ]; then
    echo "The published directory lacks FastACME.Collector: $source" >&2
    exit 2
fi
package_version=$(printf '%s' "$version" | sed 's/-/~/')

root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
chmod 0755 "$root"
application=$root/opt/fastacme-collector
documentation=$root/usr/share/doc/fastacme-collector

install -d -m 0755 "$root/DEBIAN" "$application" "$root/usr/bin" "$root/usr/lib/systemd/system" \
    "$documentation/examples"
cp -R "$source"/. "$application/"
# The units and the fail2ban files are installed below. The optional setting is an example.
rm -rf "$application/deploy"
find "$application" -type d -exec chmod 0755 {} +
find "$application" -type f -exec chmod 0644 {} +
chmod 0755 "$application/FastACME.Collector"
if [ -f "$application/createdump" ]; then
    chmod 0755 "$application/createdump"
fi

install -m 0644 "$repository"/deploy/fastacme-collector.service "$repository"/deploy/fastacme-collector-api.service \
    "$repository"/deploy/fastacme-collector-update.path "$repository"/deploy/fastacme-collector-update.service \
    "$repository"/deploy/fastacme-collector-update-recovery.service "$root/usr/lib/systemd/system/"
# Tells the program that it can be updated with this kind of package.
echo deb > "$application/install-kind"
chmod 0644 "$application/install-kind"
install -m 0644 "$repository/deploy/90-fastacme-collector.conf" "$documentation/examples/"
for kind in filter.d jail.d; do
    install -d -m 0755 "$root/etc/fail2ban/$kind"
    install -m 0644 "$repository/deploy/fail2ban/$kind/fastacme-collector.conf" "$root/etc/fail2ban/$kind/"
    echo "/etc/fail2ban/$kind/fastacme-collector.conf" >> "$root/DEBIAN/conffiles"
done
chmod 0644 "$root/DEBIAN/conffiles"
install -m 0644 "$here/copyright" "$documentation/copyright"
install -m 0755 "$here/fastacme-collector" "$root/usr/bin/fastacme-collector"
install -m 0755 "$here/postinst" "$here/prerm" "$here/postrm" "$root/DEBIAN/"

size=$(du -sk --exclude=DEBIAN "$root" | cut -f1)
sed -e "s/@VERSION@/$package_version/" -e "s/@SIZE@/$size/" "$here/control" > "$root/DEBIAN/control"

mkdir -p "$output"
package=$output/fastacme-collector_${version}_amd64.deb
# xz is readable by every supported dpkg. Files are owned by root regardless of the build account.
dpkg-deb --root-owner-group -Zxz --build "$root" "$package" >/dev/null
echo "$package"
