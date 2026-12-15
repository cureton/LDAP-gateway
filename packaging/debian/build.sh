#!/bin/sh
# Build the entra-ldap Debian packages (both architecture all):
#   entra-ldap      the LDAP gateway, the password portal's code, their
#                   systemd services and the admin command entra-ldap
#   entra-ldap-web  Apache with mod_auth_openidc, running the portal through
#                   mod_wsgi; asks for the tenant ID, client ID and secret,
#                   domain name and the portal's host name
#   entra-ldap-nis  entra-ldap-nis-sync and its timer: keeps an NIS master's
#                   passwd, group and shadow up to date
#
# Usage: packaging/debian/build.sh
# Needs dpkg-deb; no root. Packages are written to
# dist/. VERSION overrides the version, which otherwise comes from git.
set -eu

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
mkdir -p "$dist"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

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
install -d -m 755 "$root/DEBIAN" "$lib/entraldap" "$root/usr/sbin" \
	"$root/usr/lib/systemd/system" "$root/etc/entra-ldap"
install -m 644 entraldap/*.py "$lib/entraldap/"
install -m 755 "$g/entra-ldap" "$root/usr/sbin/entra-ldap"
install -m 644 "$g/entra-ldap.service" "$g/entra-ldap-portal.service" "$root/usr/lib/systemd/system/"
install -m 644 "$g/config.yaml" "$root/etc/entra-ldap/config.yaml"
echo /etc/entra-ldap/config.yaml > "$root/DEBIAN/conffiles"
chmod 644 "$root/DEBIAN/conffiles"
docs entra-ldap "$root"
d=$root/usr/share/doc/entra-ldap
install -m 644 README.md docs/technical.md config.example.yaml apache-entra-ldap-portal.conf \
	"$g/README.Debian" packaging/entra/app-registration.json "$d/"
gzip -9n "$d/README.md" "$d/technical.md"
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
Depends: python3 (>= 3.11), python3-pyasn1, python3-yaml, python3-cryptography,
 python3-flask, python3-waitress, libcrypt1, adduser, ssl-cert, init-system-helpers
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
install -d -m 755 "$root/DEBIAN" "$root/usr/share/entra-ldap-web"
install -m 644 "$w/portal.wsgi" "$root/usr/share/entra-ldap-web/portal.wsgi"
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
Depends: entra-ldap (= $VERSION), apache2, libapache2-mod-auth-openidc,
 libapache2-mod-wsgi-py3, ssl-cert, debconf (>= 0.5) | debconf-2.0, init-system-helpers
Section: net
Priority: optional
Homepage: https://github.com/cureton/LDAP-gateway
Description: Apache sign-in with Microsoft Entra ID for the entra-ldap portal
 Sets up Apache with mod_auth_openidc in front of entra-ldap's password
 portal, which Apache runs through mod_wsgi. It asks for the Entra tenant ID, the app registration's client ID
 and secret, the domain name (which gives the LDAP base DN) and the
 portal's host name. It writes the Apache site, enables it over HTTPS, and
 configures the gateway's tenant, which it reads users from with the same
 app registration.
EOF
dpkg-deb --root-owner-group -Zxz --build "$root" "$dist/entra-ldap-web_${VERSION}_all.deb" >/dev/null
echo "$dist/entra-ldap-web_${VERSION}_all.deb"

# ---- entra-ldap-nis -----------------------------------------------------------
n=$here/nis
root=$work/entra-ldap-nis
install -d -m 755 "$root/DEBIAN" "$root/usr/sbin" "$root/usr/lib/systemd/system" "$root/etc/default"
install -m 755 "$n/entra-ldap-nis-sync" "$root/usr/sbin/entra-ldap-nis-sync"
install -m 644 "$n/entra-ldap-nis-sync.service" "$n/entra-ldap-nis-sync.timer" "$root/usr/lib/systemd/system/"
install -m 644 "$n/entra-ldap-nis.default" "$root/etc/default/entra-ldap-nis"
echo /etc/default/entra-ldap-nis > "$root/DEBIAN/conffiles"
chmod 644 "$root/DEBIAN/conffiles"
docs entra-ldap-nis "$root"
install -m 644 "$n/README.Debian" "$root/usr/share/doc/entra-ldap-nis/README.Debian"
for f in postinst prerm postrm; do
	install -m 755 "$n/$f" "$root/DEBIAN/$f"
done
size=$(du -sk --exclude=DEBIAN "$root" | cut -f1)
cat > "$root/DEBIAN/control" <<EOF
Package: entra-ldap-nis
Version: $VERSION
Architecture: all
Maintainer: $maintainer
Installed-Size: $size
Depends: entra-ldap (= $VERSION), util-linux, coreutils, diffutils, mawk | awk, init-system-helpers
Recommends: rsync, openssh-client
Suggests: ypserv
Section: net
Priority: optional
Homepage: https://github.com/cureton/LDAP-gateway
Description: keep an NIS master's files up to date from entra-ldap
 entra-ldap-nis-sync exports the entra-ldap directory as passwd, group and
 shadow files and, when they differ from the ones in use, installs them and
 rebuilds the NIS maps, here or on an NIS master reached over SSH. A
 systemd timer runs it every 5 minutes once turned on.
 .
 The shadow file's password hashes are staged where only entra-ldap can
 read them, installed readable by root only and never shown in messages.
 A run that would drop many accounts at once is refused until confirmed.
EOF
dpkg-deb --root-owner-group -Zxz --build "$root" "$dist/entra-ldap-nis_${VERSION}_all.deb" >/dev/null
echo "$dist/entra-ldap-nis_${VERSION}_all.deb"
