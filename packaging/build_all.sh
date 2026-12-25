#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo "[1/6] Building C++20 native core..."
rm -rf "$ROOT/build/cpp"
mkdir -p "$ROOT/build/cpp"
cmake -S "$ROOT/src/cpp" -B "$ROOT/build/cpp" -DCMAKE_BUILD_TYPE=Release -DCMAKE_CXX_COMPILER=/usr/bin/g++
cmake --build "$ROOT/build/cpp" -j

echo "[2/6] Publishing C# (.NET 10) self-contained server..."
# Default to the SDK's own RID (e.g. fedora.45-x64, linux-x64); override with SENTINEL_RID.
RID="${SENTINEL_RID:-$(dotnet --info | awk '$1 == "RID:" {print $2; exit}')}"
(
export HOME="$ROOT/build/dotnet_home"
export XDG_DATA_HOME="$HOME/.local/share"
export DOTNET_CLI_HOME="$HOME"
export DOTNET_CLI_TELEMETRY_OPTOUT=1
mkdir -p "$XDG_DATA_HOME"
rm -rf "$ROOT/build/publish/server"
mkdir -p "$ROOT/build/publish/server"
CSPROJ="$ROOT/src/csharp/SentinelOS.Server/SentinelOS.Server.csproj"
NUGET_CONFIG="$ROOT/src/csharp/NuGet.Config"
dotnet build "$CSPROJ" -c Release --configfile "$NUGET_CONFIG"
dotnet publish "$CSPROJ" -c Release -r "$RID" --self-contained true \
  -p:DebugType=none -p:DebugSymbols=false \
  --configfile "$NUGET_CONFIG" -o "$ROOT/build/publish/server"
)

echo "[3/6] Validating Freedesktop .desktop entry..."
desktop-file-validate "$ROOT/packaging/assets/sentinel-os-lite.desktop"

echo "[4/6] Building .deb, .rpm, AppImage, AppDir, and single-file portable .run..."
rm -f "$ROOT/dist"/sentinel-os-lite_*.deb \
      "$ROOT/dist"/sentinel-os-lite-*.rpm \
      "$ROOT/dist"/*.AppImage \
      "$ROOT/dist"/*.sig \
      "$ROOT/dist"/SHA256SUMS.asc \
      "$ROOT/dist"/SENTINELOS-RELEASE-KEY.asc \
      "$ROOT/dist"/verify_release.sh
# A .deb must be built against Debian/Ubuntu libraries; elsewhere use a container.
if dpkg-query -W libc6 >/dev/null 2>&1; then
  bash "$ROOT/packaging/build_deb.sh"
elif command -v podman >/dev/null 2>&1 || command -v docker >/dev/null 2>&1; then
  bash "$ROOT/packaging/build_deb_container.sh"
else
  echo "[DEB] Skipped: needs Debian/Ubuntu, or podman/docker"
fi
bash "$ROOT/packaging/build_rpm.sh"
bash "$ROOT/packaging/build_appimage.sh"

echo "[5/6] Generating SHA256SUMS..."
(
  cd "$ROOT/dist"
  shopt -s nullglob
  sha256sum *.deb *.rpm *.AppImage *.run 2>/dev/null > SHA256SUMS
)
cat "$ROOT/dist/SHA256SUMS"

echo "[6/6] Signing release artifacts with GPG..."
bash "$ROOT/packaging/sign_release.sh"
echo "[DONE] Packaging & cryptographic signing complete in $ROOT/dist"
