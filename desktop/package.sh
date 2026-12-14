#!/usr/bin/env bash
# Run via make deb on Debian 13 after building native binaries.
set -euo pipefail
pkg=agkor-desktop
version=1.1.0
arch=$(dpkg --print-architecture)
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
chmod 755 "$root"
mkdir -p "$root/DEBIAN" "$root/usr/bin" dist
cat > "$root/DEBIAN/control" <<EOF
Package: $pkg
Version: $version
Section: utils
Priority: optional
Architecture: $arch
Maintainer: sezercoder-bot <239643264+sezercoder-bot@users.noreply.github.com>
Depends: libc6 (>= 2.38), libgcc-s1, libstdc++6 (>= 14), libqt6core6t64 (>= 6.8), libqt6gui6, libqt6widgets6, qt6-qpa-plugins
Recommends: qt6-wayland
Homepage: https://github.com/sezercoder-bot/agkor
Description: Review local sign-in event exports
EOF
install -Dm644 LICENSE "$root/usr/share/doc/$pkg/copyright"
install -Dm644 "desktop/$pkg.desktop" "$root/usr/share/applications/$pkg.desktop"
install -Dm644 "desktop/$pkg.svg" "$root/usr/share/icons/hicolor/scalable/apps/$pkg.svg"
install -Dm755 build/agkor-desktop "$root/usr/lib/$pkg/$pkg"
install -Dm755 build/agkor "$root/usr/lib/$pkg/agkor"
install -Dm644 build/events.jsonl "$root/usr/lib/$pkg/events.jsonl"
strip --strip-unneeded "$root/usr/lib/$pkg/$pkg" "$root/usr/lib/$pkg/agkor"
ln -s "../lib/$pkg/$pkg" "$root/usr/bin/$pkg"
python3 desktop/notices.py >> "$root/usr/share/doc/$pkg/copyright"
dpkg-deb --root-owner-group --build "$root" "dist/${pkg}_${version}_$arch.deb"
