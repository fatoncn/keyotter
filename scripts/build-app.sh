#!/bin/bash
# Builds dist/NanoKey.app: the agent in Contents/MacOS, the CLI in Contents/Helpers.
# The two cannot share a directory: NanoKey and nanokey are one name on case-insensitive volumes.
# With --universal it also packages the zip and checksum that a GitHub Release carries.
set -euo pipefail
cd "$(dirname "$0")/.."

universal=false
for arg in "$@"; do
    case "$arg" in
        --universal) universal=true ;;
        *)
            echo "Usage: $0 [--universal]" >&2
            exit 1
            ;;
    esac
done

# VERSION is the single source; NANOKEY_VERSION overrides it for test builds.
if [[ -z "${NANOKEY_VERSION+x}" && "$(awk 'END { print NR }' VERSION)" -ne 1 ]]; then
    echo "Invalid VERSION: expected a single line" >&2
    exit 1
fi
raw_version="${NANOKEY_VERSION-$(cat VERSION)}"
version="${raw_version#v}"
# The pattern also rejects line breaks, so a multi-line value cannot get through.
if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z]+(\.[0-9A-Za-z]+)*)?$ ]]; then
    echo "Invalid version: $raw_version" >&2
    exit 1
fi
# The bundle version keys accept numbers only; a pre-release keeps its full name in its own key.
base_version="${version%%-*}"
display_version_entry=""
if [[ "$version" == *-* ]]; then
    display_version_entry=$'\n    <key>NanoKeyDisplayVersion</key><string>'"${version}"'</string>'
fi

build=(swift build -c release)
if $universal; then build+=(--arch arm64 --arch x86_64); fi
"${build[@]}"
bin="$("${build[@]}" --show-bin-path)"

app=dist/NanoKey.app
agent="$app/Contents/MacOS/NanoKey"
cli="$app/Contents/Helpers/nanokey"
rm -rf "$app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Helpers" "$app/Contents/Resources"
install -m 755 "$bin/NanoKeyApp" "$agent"
install -m 755 "$bin/nanokey" "$cli"
swift scripts/generate-icon.swift --icns "$app/Contents/Resources/AppIcon.icns"

if $universal; then
    for binary in "$agent" "$cli"; do
        archs="$(lipo -archs "$binary")"
        if [[ "$archs" != *arm64* || "$archs" != *x86_64* ]]; then
            echo "Expected arm64 and x86_64 in $binary, got: $archs" >&2
            exit 1
        fi
    done
fi

cat > "$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleName</key><string>NanoKey</string>
    <key>CFBundleDisplayName</key><string>NanoKey</string>
    <key>CFBundleIdentifier</key><string>com.fatoncn.nanokey</string>
    <key>CFBundleExecutable</key><string>NanoKey</string>
    <key>CFBundleIconFile</key><string>AppIcon</string>
    <key>CFBundlePackageType</key><string>APPL</string>
    <key>CFBundleShortVersionString</key><string>${base_version}</string>
    <key>CFBundleVersion</key><string>${base_version}</string>${display_version_entry}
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
    for arch in $(lipo -archs "$binary"); do
        details="$(codesign -dv --entitlements - -a "$arch" "$binary" 2>&1)"
        # Only the flags count: the output also contains the path, which may include "runtime".
        if ! grep -Eq '^CodeDirectory .*flags=.*\([^)]*runtime' <<<"$details" || [[ "$details" == *get-task-allow* ]]; then
            echo "Unexpected signature on $binary ($arch)" >&2
            exit 1
        fi
    done
done
echo "Built $app (v${version})"

if $universal; then
    zip_name="NanoKey-v${version}-macos-universal.zip"
    rm -f "dist/${zip_name}" "dist/${zip_name}.sha256"
    ditto -c -k --sequesterRsrc --keepParent "$app" "dist/${zip_name}"
    (cd dist && shasum -a 256 "$zip_name" > "${zip_name}.sha256")
    echo "Packaged dist/${zip_name} and dist/${zip_name}.sha256"
fi
