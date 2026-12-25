#!/usr/bin/env bash
set -euo pipefail
umask 077

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST="$ROOT/dist"
GPG_DIR="$ROOT/build/gpg"
KEY_UID="SentinelOS Release Signing <security@sentinel-os.local>"

if ! command -v gpg >/dev/null 2>&1; then
  echo "[Sign] Error: gpg is required to sign release artifacts." >&2
  exit 1
fi

mkdir -p "$GPG_DIR"
chmod 700 "$GPG_DIR"
export GNUPGHOME="$GPG_DIR"

if ! gpg --list-secret-keys "$KEY_UID" >/dev/null 2>&1; then
  echo "[Sign] Generating offline RSA-4096 release signing key..."
  cat > "$GPG_DIR/keygen.batch" <<EOF
%no-protection
Key-Type: RSA
Key-Length: 4096
Subkey-Type: RSA
Subkey-Length: 4096
Name-Real: SentinelOS Release Signing
Name-Email: security@sentinel-os.local
Expire-Date: 2y
%commit
EOF
  gpg --batch --pinentry-mode loopback --gen-key "$GPG_DIR/keygen.batch" >/dev/null 2>&1
  rm -f "$GPG_DIR/keygen.batch"
fi

rm -f "$DIST"/*.sig "$DIST/SHA256SUMS.asc" "$DIST/SENTINELOS-RELEASE-KEY.asc"

umask 022
gpg --batch --yes --armor --export "$KEY_UID" > "$DIST/SENTINELOS-RELEASE-KEY.asc"

if command -v rpmsign >/dev/null 2>&1; then
  for r in "$DIST"/*.rpm; do
    [[ -f "$r" ]] || continue
    rpmsign --define "_gpg_name $KEY_UID" --addsign "$r" >/dev/null 2>&1 || true
  done
fi

if [[ -f "$DIST/SHA256SUMS" ]]; then
  gpg --batch --yes --clearsign -u "$KEY_UID" --output "$DIST/SHA256SUMS.asc" "$DIST/SHA256SUMS"
fi

for f in "$DIST"/*.deb "$DIST"/*.rpm "$DIST"/*.AppImage "$DIST"/*.run; do
  [[ -f "$f" ]] || continue
  gpg --batch --yes --detach-sign --armor -u "$KEY_UID" --output "${f}.sig" "$f"
done

cp -a "$ROOT/packaging/verify_release.sh" "$DIST/verify_release.sh"
chmod 755 "$DIST/verify_release.sh"
echo "[Sign] Signed release artifacts and exported public key to $DIST/SENTINELOS-RELEASE-KEY.asc"
