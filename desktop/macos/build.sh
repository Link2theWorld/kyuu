#!/bin/sh
# Builds dist/KYUU.app for this Mac. It needs the command line tools of Xcode, and Go.
# KYUU_BIN=<file> puts in that kyuu program, such as one of a release, instead of a new build.
set -eu
cd "$(dirname "$0")/../.."

version="$(sed -n 's/^var version = "\(.*\)"$/\1/p' cmd/kyuu/main.go)"
app="dist/KYUU.app"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

mkdir -p "$app/Contents/MacOS" "$app/Contents/Helpers" "$app/Contents/Resources" "$work/KYUU.iconset"
if [ -n "${KYUU_BIN:-}" ]; then
  cp "$KYUU_BIN" "$app/Contents/Helpers/kyuu"
else
  CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "$app/Contents/Helpers/kyuu" ./cmd/kyuu
fi
chmod 755 "$app/Contents/Helpers/kyuu"

swiftc -O -target "$(uname -m)-apple-macos13.0" desktop/macos/main.swift -o "$app/Contents/MacOS/KYUU"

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

codesign --force --sign - "$app/Contents/Helpers/kyuu"
codesign --force --sign - "$app"
echo "$app $version"
