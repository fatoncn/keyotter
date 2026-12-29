#!/bin/bash
# Builds dist/KeyOtter.app: the agent in Contents/MacOS, the CLI in Contents/Helpers.
# The two cannot share a directory: KeyOtter and keyotter are one name on case-insensitive volumes.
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

# VERSION is the single source; KEYOTTER_VERSION overrides it for test builds.
if [[ -z "${KEYOTTER_VERSION+x}" && "$(awk 'END { print NR }' VERSION)" -ne 1 ]]; then
    echo "Invalid VERSION: expected a single line" >&2
    exit 1
fi
raw_version="${KEYOTTER_VERSION-$(cat VERSION)}"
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
    display_version_entry=$'\n    <key>KeyOtterDisplayVersion</key><string>'"${version}"'</string>'
fi

build=(swift build -c release)
if $universal; then build+=(--arch arm64 --arch x86_64); fi
"${build[@]}"
bin="$("${build[@]}" --show-bin-path)"

app=dist/KeyOtter.app
agent="$app/Contents/MacOS/KeyOtter"
cli="$app/Contents/Helpers/keyotter"
rm -rf "$app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Helpers" "$app/Contents/Resources"
install -m 755 "$bin/KeyOtterApp" "$agent"
install -m 755 "$bin/keyotter" "$cli"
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
    <key>CFBundleName</key><string>KeyOtter</string>
    <key>CFBundleDisplayName</key><string>KeyOtter</string>
    <key>CFBundleIdentifier</key><string>com.fatoncn.keyotter</string>
    <key>CFBundleExecutable</key><string>KeyOtter</string>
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
codesign --force --options runtime --identifier com.fatoncn.keyotter.cli -s - "$cli"
codesign --force --options runtime --identifier com.fatoncn.keyotter -s - "$agent"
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
    zip_name="KeyOtter-v${version}-macos-universal.zip"
    pkg_name="KeyOtter-v${version}-macos-universal.pkg"
    rm -f "dist/${zip_name}" "dist/${zip_name}.sha256" "dist/${pkg_name}"
    ditto -c -k --sequesterRsrc --keepParent "$app" "dist/${zip_name}"
    (cd dist && shasum -a 256 "$zip_name" > "${zip_name}.sha256")

    pkg_work="$(mktemp -d)"
    trap 'rm -rf "$pkg_work"' EXIT

    mkdir -p "$pkg_work/root" "$pkg_work/scripts"
    ditto "$app" "$pkg_work/root/KeyOtter.app"

    pkgbuild --analyze --root "$pkg_work/root" "$pkg_work/components.plist" >/dev/null
    plutil -replace 0.BundleIsRelocatable -bool NO "$pkg_work/components.plist"
    plutil -replace 0.BundleHasStrictIdentifier -bool YES "$pkg_work/components.plist"
    plutil -replace 0.BundleIsVersionChecked -bool YES "$pkg_work/components.plist"
    plutil -replace 0.BundleOverwriteAction -string upgrade "$pkg_work/components.plist"

    cat > "$pkg_work/scripts/preinstall" <<'PREINSTALL'
#!/bin/sh
set -u
log() { echo "KeyOtter preinstall: $*"; }
[ "${3:-/}" = "/" ] || { log "not the running system, skip"; exit 0; }
user=$(/usr/bin/stat -f '%Su' /dev/console 2>/dev/null) || user=
case "$user" in ''|root|loginwindow|_*) log "no desktop user"; exit 0 ;; esac
uid=$(/usr/bin/id -u "$user" 2>/dev/null) || uid=
case "$uid" in ''|*[!0-9]*) log "no uid"; exit 0 ;; esac
[ "$uid" -ge 500 ] || { log "system account"; exit 0; }

# NanoKey is the name before v1.0.0. It has to be gone before KeyOtter can take over its data directory.
pids=""
for name in KeyOtter NanoKey; do
    bin="/Applications/$name.app/Contents/MacOS/$name"
    for p in $(/usr/bin/pgrep -x -u "$uid" "$name" 2>/dev/null || true); do
        comm=$(/bin/ps -ww -o comm= -p "$p" 2>/dev/null || true)
        if [ "$comm" = "$bin" ]; then
            /bin/kill -TERM "$p" 2>/dev/null || true
            pids="$pids $p"
        fi
    done
done

if [ -n "$pids" ]; then
    i=0
    while [ "$i" -lt 50 ]; do
        alive=0
        for p in $pids; do
            if /bin/kill -0 "$p" 2>/dev/null; then
                alive=1
                break
            fi
        done
        [ "$alive" -eq 0 ] && break
        /bin/sleep 0.1
        i=$((i + 1))
    done
fi
exit 0
PREINSTALL
    chmod 755 "$pkg_work/scripts/preinstall"

    cat > "$pkg_work/scripts/postinstall" <<'POSTINSTALL'
#!/bin/sh
set -u
APP="/Applications/KeyOtter.app"
log() { echo "KeyOtter postinstall: $*"; }
[ "${3:-/}" = "/" ] || { log "not the running system, skip"; exit 0; }
user=$(/usr/bin/stat -f '%Su' /dev/console 2>/dev/null) || user=
case "$user" in ''|root|loginwindow|_*) log "no desktop user"; exit 0 ;; esac
uid=$(/usr/bin/id -u "$user" 2>/dev/null) || uid=
case "$uid" in ''|*[!0-9]*) log "no uid"; exit 0 ;; esac
[ "$uid" -ge 500 ] || { log "system account"; exit 0; }
home=$(/usr/bin/dscl -plist /Search -read "/Users/$user" NFSHomeDirectory 2>/dev/null |
    /usr/bin/plutil -extract 'dsAttrTypeStandard:NFSHomeDirectory.0' raw -o - - 2>/dev/null) || home=
case "$home" in /*) ;; *) log "no home"; exit 0 ;; esac
[ -d "$home" ] && [ "$(/usr/bin/stat -f '%u' "$home")" = "$uid" ] || { log "home missing or not owned by user"; exit 0; }
/usr/sbin/chown -R "$uid" "$APP" || log "chown failed"
# Everything under the user's home runs as the user to prevent symlink privilege escalation.
/usr/bin/sudo -u "$user" -H /bin/sh -c '
    target=$1; link=$2/.local/bin/keyotter; old=$2/.local/bin/nanokey
    # The link that NanoKey, the name before v1.0.0, installed. Anything else of that name stays.
    # The x keeps line breaks at the end, which $() would drop, so that only that very target counts.
    raw=$(/usr/bin/readlink -n "$old" 2>/dev/null && printf x) || raw=
    if [ -L "$old" ] && [ "$raw" = /Applications/NanoKey.app/Contents/Helpers/nanokeyx ]; then
        /bin/rm -f "$old" && echo "removed the old link $old"
    fi
    /bin/mkdir -p "$2/.local/bin" || exit 0
    if [ -L "$link" ]; then
        case "$(/usr/bin/readlink "$link")" in
            "$target") exit 0 ;;
            */KeyOtter.app/Contents/Helpers/keyotter) /bin/ln -sfn "$target" "$link" ;;
            *) echo "$link points elsewhere, left alone" ;;
        esac
    elif [ -e "$link" ]; then echo "$link exists, left alone"
    else /bin/ln -s "$target" "$link"; fi
' sh "$APP/Contents/Helpers/keyotter" "$home" || log "link failed"
running=""
for name in KeyOtter NanoKey; do
    bin="/Applications/$name.app/Contents/MacOS/$name"
    for p in $(/usr/bin/pgrep -x -u "$uid" "$name" 2>/dev/null || true); do
        comm=$(/bin/ps -ww -o comm= -p "$p" 2>/dev/null || true)
        [ "$comm" = "$bin" ] && running=$name
    done
done
if [ -n "$running" ]; then
    log "previous $running instance is still running; skipped open -g (quit it, then launch KeyOtter manually)"
else
    /bin/launchctl asuser "$uid" /usr/bin/sudo -u "$user" -H /usr/bin/open -g "$APP" || log "open failed"
fi
exit 0
POSTINSTALL
    chmod 755 "$pkg_work/scripts/postinstall"

    pkgbuild \
        --root "$pkg_work/root" \
        --component-plist "$pkg_work/components.plist" \
        --scripts "$pkg_work/scripts" \
        --identifier com.fatoncn.keyotter \
        --version "$base_version" \
        --install-location /Applications \
        "$pkg_work/raw-component.pkg" >/dev/null

    # Strip AppleDouble (._*) entries caused by macOS com.apple.provenance from Bom and Payload,
    # and sync PackageInfo's numberOfFiles to the cleaned entry count.
    pkgutil --expand "$pkg_work/raw-component.pkg" "$pkg_work/expanded"
    lsbom "$pkg_work/expanded/Bom" | grep -v '/\._' > "$pkg_work/bom.list"
    mkbom -i "$pkg_work/bom.list" "$pkg_work/expanded/Bom.new"
    mv "$pkg_work/expanded/Bom.new" "$pkg_work/expanded/Bom"
    (cd "$pkg_work/root" && find . ! -name '._*' | LC_ALL=C sort | cpio -o --format odc --owner 0:0 2>/dev/null | gzip -c) > "$pkg_work/expanded/Payload"
    file_count="$(awk 'END { print NR }' "$pkg_work/bom.list")"
    sed -i '' -E "s/numberOfFiles=\"[0-9]+\"/numberOfFiles=\"${file_count}\"/" "$pkg_work/expanded/PackageInfo"
    pkgutil --flatten "$pkg_work/expanded" "$pkg_work/KeyOtter-component.pkg"

    cat > "$pkg_work/distribution.xml" <<DIST
<?xml version="1.0" encoding="utf-8"?>
<installer-gui-script minSpecVersion="2">
    <title>KeyOtter v${version}</title>
    <options customize="never" require-scripts="false" rootVolumeOnly="true" hostArchitectures="arm64,x86_64"/>
    <domains enable_anywhere="false" enable_currentUserHome="false" enable_localSystem="true"/>
    <volume-check>
        <allowed-os-versions>
            <os-version min="14.0"/>
        </allowed-os-versions>
    </volume-check>
    <choices-outline>
        <line choice="default">
            <line choice="com.fatoncn.keyotter"/>
        </line>
    </choices-outline>
    <choice id="default"/>
    <choice id="com.fatoncn.keyotter" visible="false">
        <pkg-ref id="com.fatoncn.keyotter"/>
    </choice>
    <pkg-ref id="com.fatoncn.keyotter" version="${base_version}" onConclusion="none">KeyOtter-component.pkg</pkg-ref>
</installer-gui-script>
DIST

    productbuild \
        --distribution "$pkg_work/distribution.xml" \
        --package-path "$pkg_work" \
        "dist/${pkg_name}" >/dev/null

    if pkgutil --payload-files "dist/${pkg_name}" | grep -q '/\._'; then
        echo "Unexpected AppleDouble (._*) entries found in dist/${pkg_name}" >&2
        exit 1
    fi
    pkgutil --expand-full "dist/${pkg_name}" "$pkg_work/verify"
    codesign --verify --deep --strict --all-architectures "$pkg_work/verify/KeyOtter-component.pkg/Payload/KeyOtter.app"

    echo "Packaged dist/${zip_name}, dist/${zip_name}.sha256, and dist/${pkg_name}"
fi
