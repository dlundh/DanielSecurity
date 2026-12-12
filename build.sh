#!/bin/bash
# Builds DanielSecurity.app into ./build
#   ./build.sh            build only
#   ./build.sh --install  build, copy to /Applications, and relaunch
set -euo pipefail
cd "$(dirname "$0")"

swift build -c release
BIN="$(swift build -c release --show-bin-path)/DanielSecurity"
APP="build/DanielSecurity.app"

# App icon (generated once from Resources/AppIcon.png)
if [ -f Resources/AppIcon.png ] && [ ! -f Resources/AppIcon.icns ]; then
  ICONSET="$(mktemp -d)/AppIcon.iconset"
  mkdir -p "$ICONSET"
  for s in 16 32 128 256 512; do
    sips -z $s $s Resources/AppIcon.png --out "$ICONSET/icon_${s}x${s}.png" >/dev/null
    d=$((s * 2))
    sips -z $d $d Resources/AppIcon.png --out "$ICONSET/icon_${s}x${s}@2x.png" >/dev/null
  done
  iconutil -c icns "$ICONSET" -o Resources/AppIcon.icns
fi

rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$BIN" "$APP/Contents/MacOS/DanielSecurity"
cp Resources/Info.plist "$APP/Contents/Info.plist"
[ -f Resources/AppIcon.icns ] && cp Resources/AppIcon.icns "$APP/Contents/Resources/"

# A stable signing identity keeps macOS folder permissions and the keychain item trusted across rebuilds.
IDENTITY="$(security find-identity -v -p codesigning 2>/dev/null \
  | awk -F'"' '/Apple Development|Developer ID Application/ {print $2; exit}')"
if [ -n "$IDENTITY" ]; then
  codesign --force --options runtime --sign "$IDENTITY" "$APP"
  echo "Signed with: $IDENTITY"
else
  codesign --force --sign - "$APP"
  echo "warning: ad-hoc signed; macOS may ask for folder access again after rebuilds"
fi
echo "Built $APP"

if [ "${1:-}" = "--install" ]; then
  pkill -x DanielSecurity 2>/dev/null || true
  rm -rf /Applications/DanielSecurity.app
  cp -R "$APP" /Applications/
  open /Applications/DanielSecurity.app
  echo "Installed to /Applications and launched"
fi
