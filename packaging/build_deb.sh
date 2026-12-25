#!/usr/bin/env bash
set -euo pipefail
umask 022

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="1.5.1"
PKG_NAME="sentinel-os-lite"
ARCH="amd64"
STAGE="$ROOT/build/deb_stage/${PKG_NAME}_${VERSION}_${ARCH}"
OUT_DEB="$ROOT/dist/${PKG_NAME}_${VERSION}_${ARCH}.deb"

rm -rf "$ROOT/build/deb_stage"
mkdir -p "$STAGE/DEBIAN" \
  "$STAGE/opt/sentinel-os-lite/bin" \
  "$STAGE/opt/sentinel-os-lite/lib" \
  "$STAGE/opt/sentinel-os-lite/server" \
  "$STAGE/opt/sentinel-os-lite/python" \
  "$STAGE/opt/sentinel-os-lite/scripts" \
  "$STAGE/opt/sentinel-os-lite/assets" \
  "$STAGE/usr/bin" \
  "$STAGE/usr/share/applications" \
  "$STAGE/usr/share/icons/hicolor/scalable/apps" \
  "$STAGE/usr/lib/systemd/system" \
  "$STAGE/var/lib/sentinel-os-lite" \
  "$STAGE/etc/sentinel-os-lite"

cp -a "$ROOT/build/cpp/sentinel-core-cli" "$STAGE/opt/sentinel-os-lite/bin/"
cp -a "$ROOT/build/cpp/libsentinel_core.so"* "$STAGE/opt/sentinel-os-lite/lib/"
cp -a "$ROOT/build/publish/server/." "$STAGE/opt/sentinel-os-lite/server/"
cp -a "$ROOT/src/python/sentinel_engine" "$STAGE/opt/sentinel-os-lite/python/"
find "$STAGE/opt/sentinel-os-lite/python" -name "__pycache__" -type d -exec rm -rf {} +

cp -a "$ROOT/scripts/sentinel-os" "$STAGE/opt/sentinel-os-lite/scripts/sentinel-os"
chmod 755 "$STAGE/opt/sentinel-os-lite/scripts/sentinel-os" "$STAGE/opt/sentinel-os-lite/bin/sentinel-core-cli"

cat > "$STAGE/usr/bin/sentinel-os" <<'EOF'
#!/usr/bin/env bash
export SENTINEL_ROOT="/opt/sentinel-os-lite"
exec /opt/sentinel-os-lite/scripts/sentinel-os "$@"
EOF
chmod 755 "$STAGE/usr/bin/sentinel-os"

cat > "$STAGE/usr/bin/sentinel-core-cli" <<'EOF'
#!/usr/bin/env bash
export LD_LIBRARY_PATH="/opt/sentinel-os-lite/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
exec /opt/sentinel-os-lite/bin/sentinel-core-cli "$@"
EOF
chmod 755 "$STAGE/usr/bin/sentinel-core-cli"

cp -a "$ROOT/packaging/assets/sentinel-os-lite.desktop" "$STAGE/usr/share/applications/"
cp -a "$ROOT/packaging/assets/sentinel-os-lite.svg" "$STAGE/usr/share/icons/hicolor/scalable/apps/"
cp -a "$ROOT/packaging/assets/sentinel-os-lite.svg" "$STAGE/opt/sentinel-os-lite/assets/"
cp -a "$ROOT/packaging/assets/sentinel-hw-probe.service" "$STAGE/usr/lib/systemd/system/"
cp -a "$ROOT/packaging/assets/sentinel-hw-probe.timer" "$STAGE/usr/lib/systemd/system/"
chmod 644 "$STAGE/usr/lib/systemd/system/sentinel-hw-probe.service" "$STAGE/usr/lib/systemd/system/sentinel-hw-probe.timer"
chmod 755 "$STAGE/var/lib/sentinel-os-lite"

cat > "$STAGE/etc/sentinel-os-lite/config.json" <<'EOF'
{
  "port": 8080,
  "bind_host": "127.0.0.1",
  "cpu_threshold_percent": 85.0,
  "mem_threshold_mb": 1024.0,
  "alert_cooldown_seconds": 30
}
EOF
chmod 644 "$STAGE/etc/sentinel-os-lite/config.json"

INSTALLED_KB=$(du -sk "$STAGE" | awk '{print $1}')

# Derive library dependencies from the binaries; needs a Debian/Ubuntu host (see build_deb_container.sh).
LIB_DEPS="libc6, libssl3"
if command -v dpkg-shlibdeps >/dev/null 2>&1 && dpkg-query -W libc6 >/dev/null 2>&1; then
  SHLIB_DIR="$(mktemp -d)"
  mkdir "$SHLIB_DIR/debian"
  printf 'Source: %s\n\nPackage: %s\nArchitecture: %s\n' "$PKG_NAME" "$PKG_NAME" "$ARCH" > "$SHLIB_DIR/debian/control"
  mapfile -t ELF_FILES < <(find "$STAGE/opt" -type f \( -name '*.so' -o -name '*.so.*' -o -name sentinel-core-cli -o -name SentinelOS.Server \) ! -name libcoreclrtraceptprovider.so)
  LIB_DEPS="$(cd "$SHLIB_DIR" && dpkg-shlibdeps -O --ignore-missing-info \
    -l"$STAGE/opt/sentinel-os-lite/lib" -l"$STAGE/opt/sentinel-os-lite/server" "${ELF_FILES[@]}" | sed -n 's/^shlibs:Depends=//p')"
  rm -rf "$SHLIB_DIR"
  [[ -n "$LIB_DEPS" ]] || { echo "[DEB] Could not determine library dependencies" >&2; exit 1; }
fi

cat > "$STAGE/DEBIAN/control" <<EOF
Package: ${PKG_NAME}
Version: ${VERSION}
Section: admin
Priority: optional
Architecture: ${ARCH}
Installed-Size: ${INSTALLED_KB}
Depends: python3 (>= 3.10), python3-pyqt6, ${LIB_DEPS}, libicu74 | libicu76 | libicu78 | libicu72
Recommends: pkexec
Maintainer: SentinelOS Team <security@sentinel-os.local>
Description: Real-Time Linux Process Security & File Integrity Monitor
 SentinelOS Lite combines a C++20 /proc and inotify native core, a Python 3
 detection and SQLite WAL forensic engine, and a .NET 10 OWASP-hardened
 real-time SOC web dashboard.
EOF

cat > "$STAGE/DEBIAN/conffiles" <<'EOF'
/etc/sentinel-os-lite/config.json
EOF

cat > "$STAGE/DEBIAN/postinst" <<'EOF'
#!/usr/bin/env bash
set -e
mkdir -p /var/lib/sentinel-os-lite
if [ -x /usr/bin/python3 ] && [ -f /opt/sentinel-os-lite/python/sentinel_engine/priv_hw_probe.py ]; then
  /usr/bin/python3 /opt/sentinel-os-lite/python/sentinel_engine/priv_hw_probe.py --output /var/lib/sentinel-os-lite/hardware_cache.json >/dev/null 2>&1 || true
fi
if command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload >/dev/null 2>&1 || true
  systemctl enable --now sentinel-hw-probe.timer >/dev/null 2>&1 || true
fi
if command -v ldconfig >/dev/null 2>&1; then
  ldconfig || true
fi
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database /usr/share/applications >/dev/null 2>&1 || true
fi
EOF
chmod 755 "$STAGE/DEBIAN/postinst"

cat > "$STAGE/DEBIAN/prerm" <<'EOF'
#!/usr/bin/env bash
set -e
if [ "${1:-}" = "remove" ] || [ "${1:-}" = "purge" ]; then
  if command -v systemctl >/dev/null 2>&1; then
    systemctl disable --now sentinel-hw-probe.timer >/dev/null 2>&1 || true
  fi
fi
exit 0
EOF
chmod 755 "$STAGE/DEBIAN/prerm"

mkdir -p "$ROOT/dist"
chmod -R go-w "$STAGE"
chmod 0755 "$STAGE/DEBIAN"
dpkg-deb --root-owner-group --build "$STAGE" "$OUT_DEB"
echo "[DEB] Built $OUT_DEB"
