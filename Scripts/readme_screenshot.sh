#!/bin/bash
# Renders docs/screenshot.png from made-up demo data (Scripts/demo) using the app's real views.
# No real projects, accounts or findings are shown.
set -e
cd "$(dirname "$0")/.."
./build.sh >/dev/null
DEMO=$(mktemp -d)
cp -R Scripts/demo/. "$DEMO"/
DANIELSECURITY_HOME="$DEMO" build/DanielSecurity.app/Contents/MacOS/DanielSecurity --render docs/screenshot.png WeatherNow
rm -rf "$DEMO"
