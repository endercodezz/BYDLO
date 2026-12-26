#!/usr/bin/env bash
# Build the macOS installer package from a macOS release archive (#576).
# Runs in .github/workflows/offline.yml. Never executes anything from the archive.
#
#   scripts/macos/package.sh <bydlo-<version>-macos-<arch>.tar.gz> <output directory>
#
# BYDLO.app goes to /Applications. The helper, the component archives, licenses and sources go to
# /Library/Application Support/BYDLO: only root can change it, as the helper requires (ADR-0004).
#
# The release file is a ZIP with the package, a guide and a script: macOS blocks the unsigned
# package itself, so help inside it would come too late (#984).
set -euo pipefail
umask 022

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo=$(cd "$here/../.." && pwd)
archive=$1
mkdir -p "$2"
output=$(cd "$2" && pwd)

name=$(basename "$archive" .tar.gz)
[[ $name =~ ^bydlo-([0-9]+\.[0-9]+\.[0-9]+)(-[0-9A-Za-z.]+)?-macos-(aarch64|x86_64)$ ]] ||
    { echo "unexpected archive name: $name" >&2; exit 1; }
version=${BASH_REMATCH[1]}
full_version=$version${BASH_REMATCH[2]:-}
case "${BASH_REMATCH[3]}" in
    aarch64) host=arm64 ;;
    x86_64) host=x86_64 ;;
esac

mkdir -p "$repo/.tmp"
work=$(mktemp -d "$repo/.tmp/macos-package-XXXXXX")
trap 'rm -rf "$work"' EXIT
mkdir "$work/archive" "$work/packages" "$work/resources"
tar -xzf "$archive" -C "$work/archive"

root="$work/root"
contents="$root/Applications/BYDLO.app/Contents"
support="$root/Library/Application Support/BYDLO"
mkdir -p "$contents/MacOS" "$contents/Resources" "$support"
install -m 755 "$work/archive/bydlo" "$contents/MacOS/bydlo"
install -m 644 "$repo/ui/assets/bydlo.icns" "$contents/Resources/bydlo.icns"
sed -e "s/@VERSION@/$version/g" -e "s/@FULL_VERSION@/$full_version/g" "$here/Info.plist" > "$contents/Info.plist"
plutil -lint "$contents/Info.plist"
install -m 755 "$work/archive/bydlo-helper" "$support/bydlo-helper"
cp -R "$work/archive/components" "$work/archive/licenses" "$work/archive/sources" "$support/"
install -m 644 "$work/archive/LICENSE" "$work/archive/THIRD_PARTY_NOTICES.md" "$support/"
xattr -cr "$root"

# Ad-hoc signatures: Apple Silicon refuses unsigned code, and a bundle whose resources are
# not sealed is reported as damaged. This is not a developer certificate (docs/VERIFY.md).
codesign --force --sign - --identifier org.bydlo.helper "$support/bydlo-helper"
codesign --force --sign - "$root/Applications/BYDLO.app"
codesign --verify --strict "$root/Applications/BYDLO.app" "$support/bydlo-helper"

# Always install into /Applications, even when another copy of the bundle exists elsewhere.
pkgbuild --analyze --root "$root" "$work/components.plist"
/usr/libexec/PlistBuddy -c 'Set :0:BundleIsRelocatable false' \
    -c 'Set :0:BundleIsVersionChecked false' "$work/components.plist"
chmod 755 "$here"/app/preinstall "$here"/service/postinstall
pkgbuild --root "$root" --component-plist "$work/components.plist" --scripts "$here/app" \
    --identifier org.bydlo.app --version "$version" --ownership recommended "$work/packages/app.pkg"
pkgbuild --nopayload --scripts "$here/service" \
    --identifier org.bydlo.helper-service --version "$version" "$work/packages/service.pkg"

cp -R "$here/resources/." "$work/resources/"
cp "$work/archive/LICENSE" "$work/resources/LICENSE.txt"
sed -e "s/@HOST@/$host/" "$here/distribution.xml" > "$work/distribution.xml"
productbuild --distribution "$work/distribution.xml" --package-path "$work/packages" \
    --resources "$work/resources" "$work/$name.pkg"

# Read the result back without installing it.
pkgutil --expand-full "$work/$name.pkg" "$work/expanded"
payload="$work/expanded/app.pkg/Payload"
codesign --verify --strict "$payload/Applications/BYDLO.app"
cmp "$work/archive/components/components.lock.json" \
    "$payload/Library/Application Support/BYDLO/components/components.lock.json"
if [[ "$name" == *-aarch64 ]]; then
    for file in components/openvpn-macos-aarch64.tar.gz sources/{openvpn,openssl}-source.tar.gz licenses/{openvpn,openssl}.txt; do
        cmp "$work/archive/$file" "$payload/Library/Application Support/BYDLO/$file"
    done
fi
test -x "$payload/Library/Application Support/BYDLO/bydlo-helper"
test -x "$work/expanded/service.pkg/Scripts/postinstall"

bundle="$work/BYDLO-$full_version"
mkdir "$bundle"
cp "$work/$name.pkg" "$bundle/"
install -m 644 "$here/guide/START-HERE.html" "$bundle/"
install -m 755 "$here/guide/open-bydlo.sh" "$bundle/"
ditto -c -k --norsrc --noextattr --noacl --keepParent "$bundle" "$output/$name.zip"

# Read the ZIP back and try the script on a marked copy. A stub stands in for "open", so the
# installer never starts.
mkdir "$work/unpacked" "$work/stub"
ditto -x -k "$output/$name.zip" "$work/unpacked"
unpacked="$work/unpacked/BYDLO-$full_version"
cmp "$work/$name.pkg" "$unpacked/$name.pkg"
test -f "$unpacked/START-HERE.html"
xattr -w com.apple.quarantine '0081;00000000;Safari;' "$unpacked/$name.pkg"
printf '#!/bin/bash\nprintf "%%s" "$1" > "%s"\n' "$work/opened" > "$work/stub/open"
chmod 755 "$work/stub/open"
PATH="$work/stub:$PATH" bash "$unpacked/open-bydlo.sh"
[[ $(cat "$work/opened") == "$name.pkg" ]]
if xattr -p com.apple.quarantine "$unpacked/$name.pkg" 2>/dev/null; then
    echo "open-bydlo.sh left the quarantine mark" >&2
    exit 1
fi
ls -l "$output/$name.zip"
