#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT HUP INT TERM
mkdir -p "$root/DEBIAN" "$root/usr/lib/wsi-seclens" "$root/usr/bin" dist
cat > "$root/DEBIAN/control" <<'CONTROL'
Package: wsi-seclens
Version: 0.6.0
Architecture: all
Maintainer: Maloy Roy Orko
Depends: python3 (>= 3.12), python3-yaml, python3-reportlab
Description: Local owner-supplied evidence analysis CLI
CONTROL
cp core/*.py "$root/usr/lib/wsi-seclens/"
cat > "$root/usr/bin/wsi-seclens" <<'LAUNCHER'
#!/bin/sh
exec python3 -B /usr/lib/wsi-seclens/seclens_cli.py "$@"
LAUNCHER
chmod 755 "$root/usr/bin/wsi-seclens"
dpkg-deb --root-owner-group --build "$root" dist/wsi-seclens_0.6.0_all.deb
