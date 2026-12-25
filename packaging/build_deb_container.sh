#!/usr/bin/env bash
# Build the .deb inside an Ubuntu container so it links against Debian/Ubuntu libraries.
# Only git-tracked files are sent in, so build/gpg (the private signing key) never enters it.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE="${SENTINEL_DEB_IMAGE:-docker.io/library/ubuntu:24.04}"
ENGINE="$(command -v podman || command -v docker)" || { echo "[DEB] podman or docker is required" >&2; exit 1; }
OUT="$ROOT/build/deb_container"

rm -rf "$OUT"
mkdir -p "$OUT" "$ROOT/dist"

git -C "$ROOT" ls-files -z | tar -C "$ROOT" --null -T - -cf - |
  "$ENGINE" run --rm -i -v "$OUT:/out:Z" "$IMAGE" bash -euo pipefail -c '
    mkdir /src && tar -xf - -C /src && cd /src
    export DEBIAN_FRONTEND=noninteractive DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1
    apt-get update -qq
    apt-get install -y -qq --no-install-recommends \
      g++ cmake make libssl-dev dotnet-sdk-10.0 dpkg-dev ca-certificates >/dev/null
    cmake -S src/cpp -B build/cpp -DCMAKE_BUILD_TYPE=Release
    cmake --build build/cpp -j"$(nproc)"
    ./build/cpp/test_sentinel_core
    RID="$(dotnet --info | awk "\$1 == \"RID:\" {print \$2; exit}")"
    dotnet publish src/csharp/SentinelOS.Server -c Release -r "$RID" --self-contained true \
      -p:DebugType=none -p:DebugSymbols=false \
      --configfile src/csharp/NuGet.Config -o build/publish/server
    bash packaging/build_deb.sh
    cp dist/*.deb /out/
  '

cp "$OUT"/*.deb "$ROOT/dist/"
echo "[DEB] Built in $IMAGE:"
ls -1 "$OUT"/*.deb
