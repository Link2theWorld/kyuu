#!/bin/sh
# Makes the Mac app of a published release, has Apple check it, and with --upload adds it to that release.
#   desktop/macos/release.sh v0.13.1 [--upload]
# Run it at the tag, on a Mac that has the Developer ID certificate. The program inside the app is the one of the release.
# KYUU_NOTARY_PROFILE names the keychain profile that a person made with xcrun notarytool store-credentials.
set -eu
cd "$(dirname "$0")/../.."

tag="${1:?usage: desktop/macos/release.sh <tag> [--upload]}"
upload="${2:-}"
repo="Link2theWorld/kyuu"
profile="${KYUU_NOTARY_PROFILE:-kyuu-release}"
identity="${KYUU_SIGN_IDENTITY:-$(security find-identity -v -p codesigning | sed -n 's/.*"\(Developer ID Application: .*\)"$/\1/p' | head -n 1)}"

stop() { echo "$1" >&2; exit 1; }
[ -z "$upload" ] || [ "$upload" = "--upload" ] || stop "Unknown option: $upload"
[ "$(git rev-parse HEAD)" = "$(git rev-parse "refs/tags/$tag^{commit}")" ] || stop "Check out $tag first."
[ -z "$(git status --porcelain --untracked-files=no)" ] || stop "Files differ from $tag."
[ "v$(sed -n 's/^var version = "\(.*\)"$/\1/p' cmd/kyuu/main.go)" = "$tag" ] || stop "cmd/kyuu/main.go has another version than $tag."
[ -n "$identity" ] || stop "No Developer ID Application certificate in the keychain."
xcrun notarytool history --keychain-profile "$profile" >/dev/null 2>&1 ||
  stop "No notary profile \"$profile\". Make it once: xcrun notarytool store-credentials $profile"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
gh release download "$tag" --repo "$repo" --dir "$work" --pattern "kyuu_${tag}_darwin_*" --pattern SHA256SUMS
for arch in arm64 amd64; do
  (cd "$work" && grep " [*]\{0,1\}kyuu_${tag}_darwin_${arch}\$" SHA256SUMS | shasum -a 256 -c -)
done
lipo -create "$work/kyuu_${tag}_darwin_arm64" "$work/kyuu_${tag}_darwin_amd64" -output "$work/kyuu"

KYUU_BIN="$work/kyuu" KYUU_SIGN_IDENTITY="$identity" KYUU_NOTARY_PROFILE="$profile" desktop/macos/build.sh

dmg="dist/KYUU-${tag#v}-mac.dmg"
if [ "$upload" = "--upload" ]; then
  gh release upload "$tag" "$dmg" "$dmg.sha256" --repo "$repo"
else
  echo "Ready: $dmg. Add it to the release with --upload."
fi
