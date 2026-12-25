#!/usr/bin/env bash
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
KEY_FILE="$DIR/SENTINELOS-RELEASE-KEY.asc"

if [[ ! -f "$KEY_FILE" ]]; then
  echo "[Verify] Missing public key: $KEY_FILE" >&2
  exit 1
fi

TMP_GPG="$(mktemp -d "${TMPDIR:-/tmp}/sentinel-gpg-verify.XXXXXX")"
trap 'rm -rf "$TMP_GPG"' EXIT
chmod 700 "$TMP_GPG"
export GNUPGHOME="$TMP_GPG"

gpg --batch --quiet --import "$KEY_FILE"
gpg --batch --quiet --output "$TMP_GPG/SHA256SUMS.verified" --decrypt "$DIR/SHA256SUMS.asc"
echo "[OK] SHA256SUMS.asc signature valid"

sig_count=0
for sig in "$DIR"/*.sig; do
  [[ -f "$sig" ]] || continue
  target="${sig%.sig}"
  gpg --batch --quiet --verify "$sig" "$target"
  echo "[OK] Detached GPG signature valid: $(basename "$target")"
  sig_count=$((sig_count + 1))
done

if [[ "$sig_count" -eq 0 ]]; then
  echo "[Verify] Error: No detached .sig files found in $DIR" >&2
  exit 1
fi

(
  cd "$DIR"
  sha256sum -c "$TMP_GPG/SHA256SUMS.verified"
)
echo "[OK] All release signatures and SHA-256 checksums verified."
