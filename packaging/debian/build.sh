#!/bin/sh
# Build the entra-ldap Debian packages (both architecture all):
#   entra-ldap      the LDAP gateway, the password portal's code, their
#                   systemd services and the admin command entra-ldap
#   entra-ldap-web  Apache with mod_auth_openidc in front of the portal; asks
#                   for the tenant ID, client ID and secret, domain name and
#                   the portal's host name
#
# Usage: packaging/debian/build.sh
# Needs dpkg-deb, curl, sha256sum and unzip; no root. Packages are written to
# dist/. VERSION overrides the version, which otherwise comes from git.
set -eu

# ldaptor, the LDAP server library, isn't packaged in Debian, so a pinned
# release is bundled. The checksum is the one PyPI publishes for this file.
LDAPTOR_VERSION=21.2.0
LDAPTOR_WHEEL=ldaptor-$LDAPTOR_VERSION-py2.py3-none-any.whl
LDAPTOR_URL=https://files.pythonhosted.org/packages/bb/46/dc64e99bdb84d76db673de4b86447626a99bd121335f5496491645b764a5/$LDAPTOR_WHEEL
LDAPTOR_SHA256=70521851c74b67b340619fc58bb7105619714e40287309572edb6e86f6d75bd0

here=$(cd "$(dirname "$0")" && pwd)
top=$(cd "$here/../.." && pwd)
dist=$top/dist
cd "$top"

if [ -z "${VERSION:-}" ]; then
	if tag=$(git describe --tags --exact-match 2>/dev/null); then
		VERSION=${tag#v}
		if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
			VERSION="$VERSION+dirty"
		fi
	else
		# Before the first release: 0.1.0~git<date>.<commit>, sorting before 0.1.0.
		VERSION="0.1.0~git$(git log -1 --format=%cd --date=format:%Y%m%d).$(git rev-parse --short=7 HEAD)"
		if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
			VERSION="$VERSION.dirty"
		fi
	fi
fi

maintainer="$(git log -1 --format='%an <%ae>')"
date=$(date -R)
mkdir -p "$dist/cache"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Fetch ldaptor once, and check it every build.
wheel=$dist/cache/$LDAPTOR_WHEEL
if [ ! -e "$wheel" ]; then
	echo "Downloading $LDAPTOR_WHEEL..." >&2
	curl -fsSL -o "$wheel.part" "$LDAPTOR_URL"
	mv "$wheel.part" "$wheel"
fi
if ! echo "$LDAPTOR_SHA256  $wheel" | sha256sum -c --quiet -; then
	echo "build.sh: $wheel doesn't match its published checksum; delete it and try again." >&2
	exit 1
fi

# docs PACKAGE ROOT: the copyright file and changelog Debian requires.
docs() {
	d=$2/usr/share/doc/$1
	install -d -m 755 "$d"
	install -m 644 "$here/copyright" "$d/copyright"
	printf '%s (%s) unstable; urgency=medium\n\n  * Built from %s.\n\n -- %s  %s\n' \
		"$1" "$VERSION" "$(git rev-parse --short=12 HEAD)" "$maintainer" "$date" |
		gzip -9n > "$d/changelog.Debian.gz"
	chmod 644 "$d/changelog.Debian.gz"
}

# ---- entra-ldap ---------------------------------------------------------------
g=$here/gateway
root=$work/entra-ldap
lib=$root/usr/lib/entra-ldap
install -d -m 755 "$root/DEBIAN" "$lib/entraldap" "$lib/vendor" "$root/usr/sbin" \
	"$root/usr/lib/systemd/system" "$root/etc/entra-ldap"
install -m 644 entraldap/*.py "$lib/entraldap/"
# The library only: not its tests.
unzip -q "$wheel" 'ldaptor/*' -x 'ldaptor/test/*' -d "$lib/vendor"
find "$lib/vendor" -type d -exec chmod 755 {} +
find "$lib/vendor" -type f -exec chmod 644 {} +
install -m 755 "$g/entra-ldap" "$root/usr/sbin/entra-ldap"
install -m 644 "$g/entra-ldap.service" "$g/entra-ldap-portal.service" "$root/usr/lib/systemd/system/"
install -m 644 "$g/config.yaml" "$root/etc/entra-ldap/config.yaml"
echo /etc/entra-ldap/config.yaml > "$root/DEBIAN/conffiles"
chmod 644 "$root/DEBIAN/conffiles"
docs entra-ldap "$root"
d=$root/usr/share/doc/entra-ldap
install -m 644 README.md config.example.yaml apache-entra-ldap-portal.conf "$g/README.Debian" "$d/"
gzip -9n "$d/README.md"
# The bundled ldaptor's licence goes in the copyright file.
{
	printf '\nFiles: usr/lib/entra-ldap/vendor/ldaptor/*\nCopyright: the ldaptor authors\nLicense: Expat\n'
	unzip -p "$wheel" "ldaptor-$LDAPTOR_VERSION.dist-info/LICENSE" | sed 's/^$/./; s/^/ /'
} >> "$d/copyright"
for f in postinst prerm postrm; do
	install -m 755 "$g/$f" "$root/DEBIAN/$f"
done
size=$(du -sk --exclude=DEBIAN "$root" | cut -f1)
cat > "$root/DEBIAN/control" <<EOF
Package: entra-ldap
Version: $VERSION
Architecture: all
Maintainer: $maintainer
Installed-Size: $size
Depends: python3 (>= 3.11), python3-twisted, python3-openssl, python3-service-identity,
 python3-yaml, python3-cryptography, python3-flask, python3-waitress, python3-passlib,
 python3-pyparsing, python3-six, python3-zope.interface, adduser, ssl-cert,
 init-system-helpers
Suggests: entra-ldap-web
Section: net
Priority: optional
Homepage: https://github.com/cureton/LDAP-gateway
Description: LDAP directory of Microsoft Entra ID users for SSSD and Samba
 entra-ldap publishes users from a Microsoft Entra ID tenant as POSIX and
 Samba accounts over LDAPS, so Linux hosts (through SSSD) and Samba file
 servers can use them. Each person gets a fixed uid and gid, and sets a
 file-share and Linux password in a self-service web portal after signing
 in with Entra. Accounts disabled or removed in Entra stop working.
 .
 This package contains the LDAP service, the portal's code and the admin
 command entra-ldap. Install entra-ldap-web to set up the Entra tenant and
 the portal behind Apache.
EOF
dpkg-deb --root-owner-group -Zxz --build "$root" "$dist/entra-ldap_${VERSION}_all.deb" >/dev/null
echo "$dist/entra-ldap_${VERSION}_all.deb"

# ---- entra-ldap-web -----------------------------------------------------------
w=$here/web
root=$work/entra-ldap-web
install -d -m 755 "$root/DEBIAN"
docs entra-ldap-web "$root"
for f in config postinst prerm postrm; do
	install -m 755 "$w/$f" "$root/DEBIAN/$f"
done
install -m 644 "$w/templates" "$root/DEBIAN/templates"
size=$(du -sk --exclude=DEBIAN "$root" | cut -f1)
cat > "$root/DEBIAN/control" <<EOF
Package: entra-ldap-web
Version: $VERSION
Architecture: all
Maintainer: $maintainer
Installed-Size: $size
Depends: entra-ldap (= $VERSION), apache2, libapache2-mod-auth-openidc, ssl-cert,
 debconf (>= 0.5) | debconf-2.0, init-system-helpers
Section: net
Priority: optional
Homepage: https://github.com/cureton/LDAP-gateway
Description: Apache sign-in with Microsoft Entra ID for the entra-ldap portal
 Sets up Apache with mod_auth_openidc in front of entra-ldap's password
 portal. It asks for the Entra tenant ID, the app registration's client ID
 and secret, the domain name (which gives the LDAP base DN) and the
 portal's host name. It writes the Apache site, enables it over HTTPS, and
 configures the gateway's tenant, which it reads users from with the same
 app registration.
EOF
dpkg-deb --root-owner-group -Zxz --build "$root" "$dist/entra-ldap-web_${VERSION}_all.deb" >/dev/null
echo "$dist/entra-ldap-web_${VERSION}_all.deb"
