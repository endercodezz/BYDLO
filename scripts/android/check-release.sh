#!/usr/bin/env bash
# Static checks of a release APK. Never installs or runs it.
# Usage: scripts/android/check-release.sh APK signed|unsigned
set -euo pipefail
apk=$1
tools="$ANDROID_HOME/build-tools/36.0.0"
dump=.tmp/release-badging
"$tools/aapt" dump badging "$apk" > "$dump"
grep -q "^package: name='org.bydlo.android' " "$dump"
grep -q "^application-label:'BYDLO'" "$dump"
grep -q "^native-code: 'arm64-v8a'\$" "$dump"
grep -q "uses-permission: name='android.permission.INTERNET'" "$dump"
if grep -q 'application-debuggable' "$dump"; then echo "debuggable APK" >&2; exit 1; fi
"$tools/aapt" dump xmltree "$apk" AndroidManifest.xml > .tmp/release-manifest
grep -q 'android:dataExtractionRules' .tmp/release-manifest
unzip -t "$apk" lib/arm64-v8a/libbydlo_android.so lib/arm64-v8a/libbydlo-engines.so
"$tools/zipalign" -c -P 16 4 "$apk"
case "$2" in
  signed)
    "$tools/apksigner" verify --print-certs "$apk" | tee .tmp/release-certificate
    if grep -q 'CN=Android Debug' .tmp/release-certificate; then exit 1; fi ;;
  unsigned)
    if "$tools/apksigner" verify "$apk" > /dev/null 2>&1; then echo "unexpected signature" >&2; exit 1; fi ;;
  *) exit 1 ;;
esac
