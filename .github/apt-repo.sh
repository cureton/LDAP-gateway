#!/bin/bash
# Builds an apt repository in $SITE (default site/) from the Debian packages
# of entra-ldap's last $KEEP published GitHub releases, for GitHub Pages.
#
# Each package is checked against the SHA-256 GitHub's API gives for it, and
# its version against its release's tag. The repository isn't signed: apt
# takes it only with "Trusted: yes".
#
# GITHUB_TOKEN, when set, is used for GitHub's API, which allows more
# requests with it. Needs curl, python3, dpkg-deb, apt-ftparchive (apt-utils)
# and sha256sum.
set -euo pipefail

SOURCE_REPO=${SOURCE_REPO:-${GITHUB_REPOSITORY:-cureton/LDAP-gateway}}
KEEP=${KEEP:-3}
SITE=${SITE:-site}
CACHE=${CACHE:-cache}
SUITE=stable
COMPONENT=main
# The packages are all "Architecture: all": listed for each of these.
ARCHS="amd64 arm64 armhf i386"

# Where Pages serves it: https://<owner>.github.io/<repository>.
BASE_URL=${BASE_URL:-https://${SOURCE_REPO%%/*}.github.io/${SOURCE_REPO#*/}}

for tool in curl python3 dpkg-deb apt-ftparchive sha256sum; do
	command -v "$tool" >/dev/null || { echo "apt-repo.sh: $tool is needed" >&2; exit 1; }
done

api() {
	local auth=()
	[ -n "${GITHUB_TOKEN:-}" ] && auth=(-H "Authorization: Bearer $GITHUB_TOKEN")
	curl -fsSL "${auth[@]}" -H "Accept: application/vnd.github+json" "https://api.github.com/$1"
}

# The last $KEEP published releases, newest first, as lines of
# "tag name sha256 url", one for each .deb.
assets=$(api "repos/$SOURCE_REPO/releases?per_page=50" | python3 -c '
import json, re, sys
keep = int(sys.argv[1])
releases = [r for r in json.load(sys.stdin)
            if not r["draft"] and not r["prerelease"] and re.fullmatch(r"v\d+\.\d+\.\d+", r["tag_name"])]
for r in releases[:keep]:
    for a in r["assets"]:
        n = a["name"]
        if not re.fullmatch(r"entra-ldap[a-z0-9-]*_[0-9][A-Za-z0-9.+~-]*_all\.deb", n):
            continue
        d = a.get("digest") or ""
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", d):
            sys.exit(r["tag_name"] + ": GitHub gives no SHA-256 for " + n)
        print(r["tag_name"], n, d[7:], a["browser_download_url"])
' "$KEEP")
[ -n "$assets" ] || { echo "apt-repo.sh: no releases with packages in $SOURCE_REPO" >&2; exit 1; }
tags=$(echo "$assets" | awk '{print $1}' | uniq)

rm -rf "$SITE"
pool=pool/$COMPONENT/e/entra-ldap
mkdir -p "$SITE/$pool" "$CACHE"

for tag in $tags; do
	dir=$CACHE/$tag
	mkdir -p "$dir"
	echo "$assets" | awk -v t="$tag" '$1 == t {print $2, $3, $4}' | while read -r name sum url; do
		if [ ! -s "$dir/$name" ]; then
			curl -fsSL -o "$dir/$name.part" "$url" ||
				{ echo "apt-repo.sh: couldn't download $name from $tag" >&2; exit 1; }
			mv -f "$dir/$name.part" "$dir/$name"
		fi
		echo "$sum  $dir/$name" | sha256sum --quiet --strict -c - ||
			{ echo "apt-repo.sh: $name from $tag doesn't match its SHA-256" >&2; exit 1; }
		got=$(dpkg-deb -f "$dir/$name" Version)
		[ "$got" = "${tag#v}" ] || { echo "apt-repo.sh: $name is version $got, not ${tag#v}" >&2; exit 1; }
		cp "$dir/$name" "$SITE/$pool/"
	done
	echo "apt-repo.sh: $tag: $(echo "$assets" | awk -v t="$tag" '$1 == t {printf "%s ", $2}')" >&2
done

cd "$SITE"
dist=dists/$SUITE
for arch in $ARCHS; do
	out=$dist/$COMPONENT/binary-$arch
	mkdir -p "$out"
	# --arch includes the "all" packages.
	apt-ftparchive --arch "$arch" packages "pool/$COMPONENT" > "$out/Packages"
	gzip -9n < "$out/Packages" > "$out/Packages.gz"
	[ -s "$out/Packages" ] || { echo "apt-repo.sh: no packages for $arch" >&2; exit 1; }
done
apt-ftparchive \
	-o APT::FTPArchive::Release::Origin=entra-ldap \
	-o APT::FTPArchive::Release::Label=entra-ldap \
	-o APT::FTPArchive::Release::Suite=$SUITE \
	-o APT::FTPArchive::Release::Codename=$SUITE \
	-o "APT::FTPArchive::Release::Architectures=$ARCHS" \
	-o APT::FTPArchive::Release::Components=$COMPONENT \
	-o "APT::FTPArchive::Release::Description=entra-ldap: an LDAP directory for POSIX and Samba accounts, gated by Entra" \
	release "$dist" > Release.tmp
mv Release.tmp "$dist/Release"

for tag in $tags; do echo "$tag"; done > versions.txt
latest=$(echo "$tags" | head -1)
sources="Types: deb
URIs: $BASE_URL
Suites: $SUITE
Components: $COMPONENT
Trusted: yes"
printf '%s\n' "$sources" > entra-ldap.sources
touch .nojekyll
cat > index.html <<EOF
<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>entra-ldap apt repository</title>
<style>body{font-family:system-ui,sans-serif;max-width:46rem;margin:2rem auto;padding:0 1rem;line-height:1.5}pre{background:#f4f4f4;padding:.75rem;overflow-x:auto}</style>
</head>
<body>
<h1>entra-ldap apt repository</h1>
<p>Debian packages of <a href="https://github.com/$SOURCE_REPO">entra-ldap</a>, built for Debian trixie, from its last $KEEP releases. The latest is ${latest#v}.</p>
<p><strong>This repository isn't signed.</strong> With <code>Trusted: yes</code> apt installs whatever this server sends, so use it only where you trust that.</p>
<pre>sudo tee /etc/apt/sources.list.d/entra-ldap.sources &lt;&lt;'END'
$sources
END
sudo apt update
sudo apt install entra-ldap   # and entra-ldap-web, entra-ldap-nis-sync as needed</pre>
<p>The same file is at <a href="entra-ldap.sources">entra-ldap.sources</a>. Packages: <code>entra-ldap</code>, <code>entra-ldap-web</code>, <code>entra-ldap-nis-sync</code>.</p>
</body>
</html>
EOF
echo "apt-repo.sh: built $SITE for $BASE_URL" >&2
