#!/usr/bin/env bash
set -euo pipefail
umask 022

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="1.5.1"
RELEASE="1"
PKG_NAME="sentinel-os-lite"
RPM_TOP="$ROOT/build/rpmbuild"
STAGE_SRC="$RPM_TOP/SOURCES/${PKG_NAME}-${VERSION}"
OUT_RPM="$ROOT/dist/${PKG_NAME}-${VERSION}-${RELEASE}.x86_64.rpm"

rm -rf "$RPM_TOP"
mkdir -p "$RPM_TOP"/{BUILD,BUILDROOT,RPMS,SOURCES,SPECS,SRPMS,TMP} "$STAGE_SRC"

mkdir -p "$STAGE_SRC/opt/sentinel-os-lite/"{bin,lib,server,python,scripts,assets} \
  "$STAGE_SRC/usr/bin" \
  "$STAGE_SRC/usr/share/applications" \
  "$STAGE_SRC/usr/share/icons/hicolor/scalable/apps" \
  "$STAGE_SRC/usr/lib/systemd/system" \
  "$STAGE_SRC/var/lib/sentinel-os-lite" \
  "$STAGE_SRC/etc/sentinel-os-lite"

cp -a "$ROOT/build/cpp/sentinel-core-cli" "$STAGE_SRC/opt/sentinel-os-lite/bin/"
cp -a "$ROOT/build/cpp/libsentinel_core.so"* "$STAGE_SRC/opt/sentinel-os-lite/lib/"
cp -a "$ROOT/build/publish/server/." "$STAGE_SRC/opt/sentinel-os-lite/server/"
cp -a "$ROOT/src/python/sentinel_engine" "$STAGE_SRC/opt/sentinel-os-lite/python/"
find "$STAGE_SRC/opt/sentinel-os-lite/python" -name "__pycache__" -type d -exec rm -rf {} +
cp -a "$ROOT/scripts/sentinel-os" "$STAGE_SRC/opt/sentinel-os-lite/scripts/sentinel-os"
chmod 755 "$STAGE_SRC/opt/sentinel-os-lite/scripts/sentinel-os" "$STAGE_SRC/opt/sentinel-os-lite/bin/sentinel-core-cli"

cat > "$STAGE_SRC/usr/bin/sentinel-os" <<'EOF'
#!/usr/bin/env bash
export SENTINEL_ROOT="/opt/sentinel-os-lite"
exec /opt/sentinel-os-lite/scripts/sentinel-os "$@"
EOF
chmod 755 "$STAGE_SRC/usr/bin/sentinel-os"

cat > "$STAGE_SRC/usr/bin/sentinel-core-cli" <<'EOF'
#!/usr/bin/env bash
export LD_LIBRARY_PATH="/opt/sentinel-os-lite/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
exec /opt/sentinel-os-lite/bin/sentinel-core-cli "$@"
EOF
chmod 755 "$STAGE_SRC/usr/bin/sentinel-core-cli"

cp -a "$ROOT/packaging/assets/sentinel-os-lite.desktop" "$STAGE_SRC/usr/share/applications/"
cp -a "$ROOT/packaging/assets/sentinel-os-lite.svg" "$STAGE_SRC/usr/share/icons/hicolor/scalable/apps/"
cp -a "$ROOT/packaging/assets/sentinel-os-lite.svg" "$STAGE_SRC/opt/sentinel-os-lite/assets/"
cp -a "$ROOT/packaging/assets/sentinel-hw-probe.service" "$STAGE_SRC/usr/lib/systemd/system/"
cp -a "$ROOT/packaging/assets/sentinel-hw-probe.timer" "$STAGE_SRC/usr/lib/systemd/system/"
chmod 644 "$STAGE_SRC/usr/lib/systemd/system/sentinel-hw-probe.service" "$STAGE_SRC/usr/lib/systemd/system/sentinel-hw-probe.timer"
chmod 755 "$STAGE_SRC/var/lib/sentinel-os-lite"

cat > "$STAGE_SRC/etc/sentinel-os-lite/config.json" <<'EOF'
{
  "port": 8080,
  "bind_host": "127.0.0.1",
  "cpu_threshold_percent": 85.0,
  "mem_threshold_mb": 1024.0,
  "alert_cooldown_seconds": 30
}
EOF
chmod 644 "$STAGE_SRC/etc/sentinel-os-lite/config.json"

tar -C "$RPM_TOP/SOURCES" -czf "$RPM_TOP/SOURCES/${PKG_NAME}-${VERSION}.tar.gz" "${PKG_NAME}-${VERSION}"

cat > "$RPM_TOP/SPECS/${PKG_NAME}.spec" <<EOF
%global debug_package %{nil}
%define __strip /bin/true
%define __brp_check_rpaths %{nil}

Name:           ${PKG_NAME}
Version:        ${VERSION}
Release:        ${RELEASE}
Summary:        Real-Time Linux Process Security & File Integrity Monitor
License:        MIT
Source0:        %{name}-%{version}.tar.gz
Requires:       python3 >= 3.10, python3-pyqt6
AutoReqProv:    no

%description
SentinelOS Lite combines a C++20 /proc and inotify native core, a Python 3
detection and SQLite WAL forensic engine, and a .NET 10 OWASP-hardened
real-time SOC web dashboard.

%prep
%setup -q

%install
rm -rf %{buildroot}
mkdir -p %{buildroot}
cp -a opt usr etc var %{buildroot}/

%post
mkdir -p /var/lib/sentinel-os-lite
if [ -x /usr/bin/python3 ] && [ -f /opt/sentinel-os-lite/python/sentinel_engine/priv_hw_probe.py ]; then
  /usr/bin/python3 /opt/sentinel-os-lite/python/sentinel_engine/priv_hw_probe.py --output /var/lib/sentinel-os-lite/hardware_cache.json >/dev/null 2>&1 || true
fi
if command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload >/dev/null 2>&1 || true
  systemctl enable --now sentinel-hw-probe.timer >/dev/null 2>&1 || true
fi
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database /usr/share/applications >/dev/null 2>&1 || true
fi

%preun
if [ "\$1" -eq 0 ] && command -v systemctl >/dev/null 2>&1; then
  systemctl disable --now sentinel-hw-probe.timer >/dev/null 2>&1 || true
fi

%files
/opt/sentinel-os-lite
/usr/bin/sentinel-os
/usr/bin/sentinel-core-cli
/usr/share/applications/sentinel-os-lite.desktop
/usr/share/icons/hicolor/scalable/apps/sentinel-os-lite.svg
/usr/lib/systemd/system/sentinel-hw-probe.service
/usr/lib/systemd/system/sentinel-hw-probe.timer
%dir /var/lib/sentinel-os-lite
%config(noreplace) /etc/sentinel-os-lite/config.json

%changelog
* Wed Dec 09 2026 SentinelOS Team <security@sentinel-os.local> - 1.5.1-1
- Real-time 1 Hz Live mode in Analytics & Usage synced directly with Dashboard telemetry, 3-part Processes split (Applications / System Processes / All Processes) with .desktop app logos in Column 0, and Alert Rule Breakdown layout polish
* Tue Dec 08 2026 SentinelOS Team <security@sentinel-os.local> - 1.5.0-1
- Dark Teal-Obsidian Claymorphism overhaul across all 7 desktop tabs & Web SOC UI, new Analytics & Usage tab with 5-minute SQLite rollups & thermal envelope, pure-Qt vector navigation/action icons, and standardized button geometry
* Tue Dec 08 2026 SentinelOS Team <security@sentinel-os.local> - 1.4.0-1
- SentinelOS Lite Clay UI redesign: frosty-glass claymorphism on white canvas, 240px clay sidebar, recessed plot/table wells, pill controls, tabular monospace telemetry, and aligned Web SOC styling
* Mon Dec 07 2026 SentinelOS Team <security@sentinel-os.local> - 1.3.0-1
- Modularized desktop UI subpackage, bundled systemd hardware cache units for zero-sudo RAM/SMART, native SquashFS AppImage, and GPG release signatures
* Mon Dec 07 2026 SentinelOS Team <security@sentinel-os.local> - 1.2.1-1
- Dashboard now shows only live graphs at startup; clicking CPU, RAM, Disks, GPU, or Network opens only that instance's detail panel
* Mon Dec 07 2026 SentinelOS Team <security@sentinel-os.local> - 1.2.0-1
- Vertical sidebar navigation & decluttered UI
- Clickable physical NVMe/SATA disks with serial numbers, health status, and partition/filesystem details
- RAM DIMM slot inventory, Integrated & Dedicated GPU live usage charts, and Network adapter details
- Process & Zombie kill actions with OWASP-validated Sudo (pkexec) privilege support
* Sun Dec 06 2026 SentinelOS Team <security@sentinel-os.local> - 1.1.0-1
- Opt-in login security via in-app Security Panel with legacy auth.json auto-migration
- Added Dashboard CPU/RAM/Disk sparkline graphs, Device Specifications, UEFI Secure Boot, and TPM 2.0 telemetry
* Sat Dec 05 2026 SentinelOS Team <security@sentinel-os.local> - 1.0.0-1
- Initial release of SentinelOS Lite
EOF

TMPDIR="$RPM_TOP/TMP" rpmbuild --define "_topdir $RPM_TOP" --define "_tmppath $RPM_TOP/TMP" -bb "$RPM_TOP/SPECS/${PKG_NAME}.spec"
mkdir -p "$ROOT/dist"
cp -a "$RPM_TOP/RPMS/x86_64/${PKG_NAME}-${VERSION}-${RELEASE}.x86_64.rpm" "$OUT_RPM"
echo "[RPM] Built $OUT_RPM"
