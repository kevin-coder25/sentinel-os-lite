#!/usr/bin/env bash
set -euo pipefail
umask 022

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APPDIR="$ROOT/dist/SentinelOS-Lite.AppDir"
OUT_APPIMAGE="$ROOT/dist/SentinelOS-Lite-x86_64.AppImage"
OUT_RUN="$ROOT/dist/SentinelOS-Lite-x86_64.run"

rm -rf "$APPDIR"
mkdir -p "$APPDIR/usr/bin" \
  "$APPDIR/usr/lib" \
  "$APPDIR/usr/share/sentinel-os-lite/server" \
  "$APPDIR/usr/share/sentinel-os-lite/python" \
  "$APPDIR/usr/share/sentinel-os-lite/scripts" \
  "$APPDIR/usr/share/sentinel-os-lite/assets" \
  "$APPDIR/usr/share/applications" \
  "$APPDIR/usr/share/icons/hicolor/scalable/apps"

cp -a "$ROOT/build/cpp/sentinel-core-cli" "$APPDIR/usr/bin/"
cp -a "$ROOT/build/cpp/libsentinel_core.so"* "$APPDIR/usr/lib/"
cp -a "$ROOT/build/publish/server/." "$APPDIR/usr/share/sentinel-os-lite/server/"
cp -a "$ROOT/src/python/sentinel_engine" "$APPDIR/usr/share/sentinel-os-lite/python/"
find "$APPDIR/usr/share/sentinel-os-lite/python" -name "__pycache__" -type d -exec rm -rf {} +
cp -a "$ROOT/scripts/sentinel-os" "$APPDIR/usr/share/sentinel-os-lite/scripts/sentinel-os"
chmod 755 "$APPDIR/usr/share/sentinel-os-lite/scripts/sentinel-os" "$APPDIR/usr/bin/sentinel-core-cli"

cp -a "$ROOT/packaging/assets/sentinel-os-lite.desktop" "$APPDIR/sentinel-os-lite.desktop"
cp -a "$ROOT/packaging/assets/sentinel-os-lite.desktop" "$APPDIR/usr/share/applications/sentinel-os-lite.desktop"
cp -a "$ROOT/packaging/assets/sentinel-os-lite.svg" "$APPDIR/sentinel-os-lite.svg"
cp -a "$ROOT/packaging/assets/sentinel-os-lite.svg" "$APPDIR/usr/share/icons/hicolor/scalable/apps/sentinel-os-lite.svg"
cp -a "$ROOT/packaging/assets/sentinel-os-lite.svg" "$APPDIR/usr/share/sentinel-os-lite/assets/sentinel-os-lite.svg"
ln -sf "sentinel-os-lite.svg" "$APPDIR/.DirIcon"

cat > "$APPDIR/AppRun" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export SENTINEL_ROOT="$HERE"
export LD_LIBRARY_PATH="$HERE/usr/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
exec "$HERE/usr/share/sentinel-os-lite/scripts/sentinel-os" "$@"
EOF
chmod 755 "$APPDIR/AppRun"

if command -v appimagetool >/dev/null 2>&1; then
  ARCH=x86_64 appimagetool "$APPDIR" "$OUT_APPIMAGE"
  chmod 755 "$OUT_APPIMAGE"
  echo "[AppImage] Built $OUT_APPIMAGE (via appimagetool)"
elif command -v mksquashfs >/dev/null 2>&1; then
  RUNTIME_BIN="$ROOT/build/appimage_runtime"
  SQUASH_IMG="$ROOT/build/sentinel.squashfs"
  rm -f "$RUNTIME_BIN" "$SQUASH_IMG" "$OUT_APPIMAGE"
  /usr/bin/g++ -std=c++20 -O2 -Wall -Wextra -Werror \
    -fstack-protector-strong -D_FORTIFY_SOURCE=2 \
    -Wl,-z,relro,-z,now \
    "$ROOT/packaging/appimage_runtime.cpp" -o "$RUNTIME_BIN"
  strip --strip-unneeded "$RUNTIME_BIN" 2>/dev/null || true
  python3 -c '
from pathlib import Path
import sys
p = Path(sys.argv[1])
data = bytearray(p.read_bytes())
data[8:11] = b"AI\x02"
p.write_bytes(data)
' "$RUNTIME_BIN"
  mksquashfs "$APPDIR" "$SQUASH_IMG" -comp gzip -noappend -root-owned -no-xattrs -quiet
  cat "$RUNTIME_BIN" "$SQUASH_IMG" > "$OUT_APPIMAGE"
  chmod 755 "$OUT_APPIMAGE"
  rm -f "$RUNTIME_BIN" "$SQUASH_IMG"
  echo "[AppImage] Built Type-2 SquashFS $OUT_APPIMAGE"
else
  echo "[AppImage] Note: neither appimagetool nor mksquashfs available; AppDir staged at $APPDIR"
fi

# Always emit a zero-install single-file portable .run bundle containing the compressed AppDir
PAYLOAD_TAR="$ROOT/build/appdir_payload.tar.gz"
tar -C "$ROOT/dist" -czf "$PAYLOAD_TAR" "SentinelOS-Lite.AppDir"

cat > "$OUT_RUN" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
EXTRACT_DIR="$(mktemp -d "${TMPDIR:-/tmp}/sentinel-os-lite-run.XXXXXX")"
cleanup() {
  rm -rf "$EXTRACT_DIR"
}
trap cleanup EXIT INT TERM

ARCHIVE_LINE=$(awk '/^__ARCHIVE_BELOW__$/{print NR + 1; exit 0}' "$0")
tail -n +"$ARCHIVE_LINE" "$0" | tar -xz -C "$EXTRACT_DIR"
"$EXTRACT_DIR/SentinelOS-Lite.AppDir/AppRun" "$@"
exit $?
__ARCHIVE_BELOW__
EOF

cat "$PAYLOAD_TAR" >> "$OUT_RUN"
chmod 755 "$OUT_RUN"
rm -f "$PAYLOAD_TAR"
echo "[Portable .run] Built single-file executable $OUT_RUN"
