#!/usr/bin/env bash
# Inspect a built NixOS package: files, links and libraries. Starts nothing from it.
set -euo pipefail
out=$1
bundle="$out/libexec/bydlo"

test "$(readlink -f "$out/bin/bydlo")" = "$bundle/bydlo"
test -x "$bundle/bydlo"
test -x "$bundle/bydlo-helper"
test ! -e "$out/bin/bydlo-helper"
test -n "$(ls "$bundle/components")"
test -f "$out/share/applications/bydlo.desktop"
test -f "$out/share/doc/bydlo/THIRD_PARTY_NOTICES.md"

# The helper starts OpenVPN from this path (ADR-0013).
openvpn=$(cat "$bundle/openvpn-path")
[[ $openvpn == /nix/store/*/bin/openvpn ]]
test -x "$openvpn"

for program in bydlo bydlo-helper; do
    libraries=$(ldd "$bundle/$program")
    echo "$libraries"
    if grep -q 'not found' <<< "$libraries"; then exit 1; fi
done
