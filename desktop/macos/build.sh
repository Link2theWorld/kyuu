#!/bin/sh
# Builds dist/KYUU.app (arm64 and x86_64) and dist/KYUU-<version>-mac.dmg for the Mac.
# It needs the command line tools of Xcode, and Go.
# KYUU_BIN=<file> puts in that kyuu program, such as one of a release, instead of a new build.
# KYUU_SIGN_IDENTITY=<Developer ID Application name> signs with the hardened runtime and a secure timestamp,
# and signs the dmg. KYUU_NOTARY_PROFILE=<keychain profile name> also notarizes and staples both, where
# KYUU_NOTARY_PROFILE is made once by the user with: xcrun notarytool store-credentials
# No password or Apple ID is taken here; codesign finds the key by name and notarytool uses the profile.
set -eu
cd "$(dirname "$0")/../.."

version="$(sed -n 's/^var version = "\(.*\)"$/\1/p' cmd/kyuu/main.go)"
app="dist/KYUU.app"
dmg="dist/KYUU-${version}-mac.dmg"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

identity="${KYUU_SIGN_IDENTITY:-}"
profile="${KYUU_NOTARY_PROFILE:-}"
if [ -n "$profile" ] && [ -z "$identity" ]; then
  echo "KYUU_NOTARY_PROFILE needs KYUU_SIGN_IDENTITY." >&2
  exit 1
fi

rm -rf "$app"
rm -f "$dmg" "$dmg.sha256"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Helpers" "$app/Contents/Resources" "$work/KYUU.iconset"
if [ -n "${KYUU_BIN:-}" ]; then
  cp "$KYUU_BIN" "$app/Contents/Helpers/kyuu"
else
  for arch in arm64 amd64; do
    CGO_ENABLED=0 GOOS=darwin GOARCH="$arch" go build -trimpath -ldflags="-s -w" -o "$work/kyuu-$arch" ./cmd/kyuu
  done
  lipo -create "$work/kyuu-arm64" "$work/kyuu-amd64" -output "$app/Contents/Helpers/kyuu"
fi
chmod 755 "$app/Contents/Helpers/kyuu"

for arch in arm64 x86_64; do
  swiftc -O -target "$arch-apple-macos13.0" desktop/macos/main.swift -o "$work/KYUU-$arch"
done
lipo -create "$work/KYUU-arm64" "$work/KYUU-x86_64" -output "$app/Contents/MacOS/KYUU"

swiftc desktop/macos/icon.swift -o "$work/icon"
for size in 16 32 128 256 512; do
  "$work/icon" docs/brand/kyuu-mark.png "$size" "$work/KYUU.iconset/icon_${size}x${size}.png"
  "$work/icon" docs/brand/kyuu-mark.png "$((size * 2))" "$work/KYUU.iconset/icon_${size}x${size}@2x.png"
done
iconutil -c icns "$work/KYUU.iconset" -o "$app/Contents/Resources/KYUU.icns"

cat > "$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleIdentifier</key><string>io.github.link2theworld.kyuu</string>
  <key>CFBundleName</key><string>KYUU</string>
  <key>CFBundleExecutable</key><string>KYUU</string>
  <key>CFBundleIconFile</key><string>KYUU</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>${version}</string>
  <key>CFBundleVersion</key><string>${version}</string>
  <key>CFBundleDevelopmentRegion</key><string>en</string>
  <key>CFBundleLocalizations</key><array><string>en</string><string>zh-Hans</string><string>ko</string><string>ja</string></array>
  <key>LSMinimumSystemVersion</key><string>13.0</string>
  <key>LSMultipleInstancesProhibited</key><true/>
  <key>LSApplicationCategoryType</key><string>public.app-category.utilities</string>
  <key>NSHighResolutionCapable</key><true/>
  <key>NSAppTransportSecurity</key><dict><key>NSAllowsLocalNetworking</key><true/></dict>
</dict>
</plist>
PLIST

# The hardened runtime needs no entitlements here. App Sandbox is left off because the app starts a shell and
# the kyuu helper, listens on a local port and reaches the servers of the user. All code in the bundle is signed
# with the same identity, so library validation stays on, and WebKit runs JavaScript in its own process.
# An identity of "-" tests the order without a certificate, which cannot carry a timestamp.
sign_one() {
  if [ "$1" = "-" ]; then
    codesign --force --options runtime --sign - "$2"
  else
    codesign --force --options runtime --timestamp --sign "$1" "$2"
  fi
}

if [ -z "$identity" ]; then
  codesign --force --sign - "$app/Contents/Helpers/kyuu"
  codesign --force --sign - "$app"
else
  sign_one "$identity" "$app/Contents/Helpers/kyuu"
  sign_one "$identity" "$app"
  codesign --verify --strict --deep "$app"
fi

# The app gets a ticket of its own, so it opens on a computer that is offline.
if [ -n "$profile" ]; then
  ditto -c -k --keepParent "$app" "$work/KYUU.zip"
  xcrun notarytool submit "$work/KYUU.zip" --keychain-profile "$profile" --wait
  xcrun stapler staple "$app"
  xcrun stapler validate "$app"
fi

mkdir -p "$work/dmg"
ditto "$app" "$work/dmg/KYUU.app"
ln -s /Applications "$work/dmg/Applications"
hdiutil create -volname "KYUU" -srcfolder "$work/dmg" -ov -format UDZO "$dmg" >/dev/null

if [ -n "$identity" ]; then
  if [ "$identity" = "-" ]; then
    codesign --force --sign - "$dmg"
  else
    codesign --force --timestamp --sign "$identity" "$dmg"
  fi
fi

if [ -n "$profile" ]; then
  xcrun notarytool submit "$dmg" --keychain-profile "$profile" --wait
  xcrun stapler staple "$dmg"
  xcrun stapler validate "$dmg"
fi

if [ -n "$identity" ]; then
  codesign --verify --strict "$dmg"
fi
# macOS lets the app of somebody else open only when Apple has checked it.
if [ -n "$profile" ]; then
  spctl --assess --type execute "$app"
fi

(cd dist && shasum -a 256 "KYUU-${version}-mac.dmg" > "KYUU-${version}-mac.dmg.sha256")
cat "$dmg.sha256"
echo "$app $version"
