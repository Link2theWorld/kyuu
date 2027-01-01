#!/bin/sh
# KYUU Release SBOM, Checksums & Sigstore Cosign Signing Script
# SPDX-License-Identifier: LicenseRef-MINTNC-1.0
#
# Generates a deterministic CycloneDX 1.5 JSON SBOM from go.mod, writes SHA256SUMS,
# and signs release blobs using `cosign sign-blob` (keyless OIDC by default, or
# key-based when COSIGN_KEY / --key is supplied).

set -eu

VERSION="v1.0.1"
DIST_DIR="dist"
GOMOD_PATH="go.mod"
COSIGN_BIN="${COSIGN_BIN:-cosign}"
KEY_REF="${COSIGN_KEY:-}"
SKIP_SIGN=0

usage() {
  cat <<'EOF'
Usage: release-sign-sbom.sh [options]

Options:
  --version <ver>     Release version tag (default: v1.0.1)
  --dist-dir <dir>    Directory containing compiled release artifacts (default: dist)
  --gomod <path>      Path to go.mod for CycloneDX 1.5 SBOM generation (default: go.mod)
  --key <ref>         Optional cosign key reference (e.g. cosign.key or env://COSIGN_PRIVATE_KEY)
  --skip-sign         Generate CycloneDX SBOM and SHA256SUMS without invoking cosign
  -h, --help          Show this usage text
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --version)
      [ "$#" -ge 2 ] || { echo "release-sign-sbom: --version requires a value" >&2; exit 2; }
      VERSION="$2"
      shift 2
      ;;
    --dist-dir)
      [ "$#" -ge 2 ] || { echo "release-sign-sbom: --dist-dir requires a value" >&2; exit 2; }
      DIST_DIR="$2"
      shift 2
      ;;
    --gomod)
      [ "$#" -ge 2 ] || { echo "release-sign-sbom: --gomod requires a value" >&2; exit 2; }
      GOMOD_PATH="$2"
      shift 2
      ;;
    --key)
      [ "$#" -ge 2 ] || { echo "release-sign-sbom: --key requires a value" >&2; exit 2; }
      KEY_REF="$2"
      shift 2
      ;;
    --skip-sign)
      SKIP_SIGN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "release-sign-sbom: unknown flag: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

mkdir -p "${DIST_DIR}"

SBOM_FILE="${DIST_DIR}/kyuu_${VERSION}_sbom.cdx.json"
CHECKSUMS_FILE="${DIST_DIR}/SHA256SUMS"

# 1. Generate deterministic CycloneDX 1.5 JSON SBOM.
go run ./internal/ci/cmd/kyuu-ci sbom \
  --gomod "${GOMOD_PATH}" \
  --version "${VERSION}" \
  --tool-version "${VERSION}" \
  --license LicenseRef-MINTNC-1.0 \
  --out "${SBOM_FILE}"

# 2. Include the licenses and attribution in the signed checksum manifest.
cp LICENSE NOTICE LICENSES/Apache-2.0.txt "${DIST_DIR}/"
built_from() {
  CGO_ENABLED=0 GOOS="$1" go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}} {{.Dir}}{{end}}{{end}}' ./cmd/kyuu
}
LINUX_MODULES="$(built_from linux)"
MACOS_MODULES="$(built_from darwin)"
{
  echo "The libraries that KYUU is built from, and their licenses. Source code: https:// and the name of the library."
  # Homebrew keeps the license of Go one directory up.
  for f in "$(go env GOROOT)/LICENSE" "$(go env GOROOT)/../LICENSE"; do
    [ ! -f "$f" ] || { printf '\n==== Go standard library\n\n'; cat "$f"; break; }
  done
  printf '%s\n%s\n' "${LINUX_MODULES}" "${MACOS_MODULES}" | LC_ALL=C sort -u | while read -r name version dir; do
    found=0
    for f in "$dir"/LICENSE* "$dir"/LICENCE* "$dir"/COPYING* "$dir"/NOTICE*; do
      [ -f "$f" ] || continue
      found=1
      printf '\n==== %s %s\n\n' "$name" "$version"
      cat "$f"
    done
    [ "$found" -eq 1 ] || { echo "release-sign-sbom: no license found for $name" >&2; exit 1; }
  done
} > "${DIST_DIR}/THIRD-PARTY-LICENSES.txt"
sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    openssl dgst -sha256 "$1" | awk '{print $NF}'
  fi
}

rm -f "${CHECKSUMS_FILE}"
(
  cd "${DIST_DIR}"
  for f in $(ls -1 | LC_ALL=C sort); do
    case "$f" in
      SHA256SUMS|*.sig|*.pem|*.sigstore.json)
        continue
        ;;
    esac
    if [ -f "$f" ]; then
      digest="$(sha256_file "$f")"
      printf '%s  %s\n' "${digest}" "$f" >> "SHA256SUMS"
    fi
  done
)

if [ "${SKIP_SIGN}" -eq 1 ]; then
  echo "SBOM: ${SBOM_FILE}"
  echo "Checksums: ${CHECKSUMS_FILE}"
  exit 0
fi

if ! command -v "${COSIGN_BIN}" >/dev/null 2>&1; then
  echo "release-sign-sbom: ${COSIGN_BIN} not found in PATH" >&2
  exit 1
fi

# 3. Sign SHA256SUMS and CycloneDX SBOM with cosign sign-blob (key-based or keyless OIDC).
#    The bundle holds the signature and the certificate; cosign v3 writes no other file.
sign_blob() {
  target="$1"
  if [ -n "${KEY_REF}" ]; then
    "${COSIGN_BIN}" sign-blob --yes \
      --key "${KEY_REF}" \
      --bundle "${target}.sigstore.json" \
      "${target}"
  else
    "${COSIGN_BIN}" sign-blob --yes \
      --bundle "${target}.sigstore.json" \
      "${target}"
  fi
}

sign_blob "${SBOM_FILE}"
sign_blob "${CHECKSUMS_FILE}"

echo "Signed SBOM and SHA256SUMS in ${DIST_DIR}"
