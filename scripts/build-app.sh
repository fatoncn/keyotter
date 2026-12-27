#!/bin/bash
# Builds dist/NanoKey.app: the agent in Contents/MacOS, the CLI in Contents/Helpers.
# The two cannot share a directory: NanoKey and nanokey are one name on case-insensitive volumes.
set -euo pipefail
cd "$(dirname "$0")/.."

version=0.2.0
swift build -c release
bin="$(swift build -c release --show-bin-path)"

app=dist/NanoKey.app
agent="$app/Contents/MacOS/NanoKey"
cli="$app/Contents/Helpers/nanokey"
rm -rf "$app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Helpers"
install -m 755 "$bin/NanoKeyApp" "$agent"
install -m 755 "$bin/nanokey" "$cli"

cat > "$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleName</key><string>NanoKey</string>
    <key>CFBundleIdentifier</key><string>com.fatoncn.nanokey</string>
    <key>CFBundleExecutable</key><string>NanoKey</string>
    <key>CFBundlePackageType</key><string>APPL</string>
    <key>CFBundleShortVersionString</key><string>${version}</string>
    <key>CFBundleVersion</key><string>${version}</string>
    <key>LSMinimumSystemVersion</key><string>14.0</string>
    <key>LSUIElement</key><true/>
    <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
PLIST
plutil -lint "$app/Contents/Info.plist" >/dev/null

# Signing without entitlements also drops the get-task-allow that development builds carry.
codesign --force --options runtime --identifier com.fatoncn.nanokey.cli -s - "$cli"
codesign --force --options runtime --identifier com.fatoncn.nanokey -s - "$agent"
codesign --force --options runtime -s - "$app"
codesign --verify --deep --strict "$app"

for binary in "$agent" "$cli"; do
    details="$(codesign -dv --entitlements - "$binary" 2>&1)"
    if [[ "$details" != *runtime* || "$details" == *get-task-allow* ]]; then
        echo "Unexpected signature on $binary" >&2
        exit 1
    fi
done
echo "Built $app (v${version})"
