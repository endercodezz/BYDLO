#!/bin/sh
# Install a package in a disposable container, check it and remove it again (#576).
# Runs only in GitHub Actions: no systemd, no engine start, the safety lock stays on.
#
#   docker run ... sh check-package.sh <directory with the package>
set -eu
export BYDLO_SAFE_DEV=1
# shellcheck disable=SC1091
. /etc/os-release
case "$ID" in
    debian | ubuntu)
        export DEBIAN_FRONTEND=noninteractive
        apt-get update -qq
        apt-get install -y -qq --no-install-recommends "$1"/*.deb
        remove="apt-get purge -y -qq bydlo"
        ;;
    fedora)
        dnf install -y -q --nogpgcheck --setopt=install_weak_deps=False openvpn "$1"/*.rpm
        remove="dnf remove -y -q bydlo"
        ;;
    opensuse*)
        zypper --non-interactive --quiet --no-gpg-checks install --no-recommends "$1"/*.rpm
        remove="zypper --non-interactive --quiet remove bydlo"
        ;;
    arch)
        pacman -Syu --noconfirm --quiet namcap openvpn
        # namcap exits with 0 and prints errors as "E:".
        if namcap "$1/aur/PKGBUILD" | grep ' E: '; then exit 1; fi
        pacman -U --noconfirm "$1"/*.pkg.tar.zst
        remove="pacman -R --noconfirm bydlo-bin"
        ;;
    *) echo "unknown distribution: $ID" >&2; exit 1 ;;
esac

case "$ID" in
    arch | fedora)
        binary="$(readlink -e /usr/sbin)/openvpn"
        test -f "$binary"
        test -x "$binary"
        test "$binary" = "$(readlink -e "$(command -v openvpn)")"
        while :; do
            test "$(stat -c %u "$binary")" = 0
            test "$((0$(stat -c %a "$binary") & 022))" = 0
            [ "$binary" != / ] || break
            binary=$(dirname "$binary")
        done
        ;;
esac

for program in bydlo bydlo-helper; do
    path=$(readlink -f "/usr/bin/$program")
    test "$path" = "/usr/lib/bydlo/$program"
    test "$(stat -c '%u:%a' "$path")" = 0:755
    if ldd "$path" | grep 'not found'; then exit 1; fi
done
test "$(stat -c '%u:%a' /usr/lib/bydlo)" = 0:755
test -s /usr/lib/bydlo/components/components.lock.json
test -s /usr/share/applications/bydlo.desktop
# The helper starts, and the safety lock refuses the operation with code 2.
code=0
bydlo-helper uninstall || code=$?
test "$code" = 2
# The package never registers the service by itself.
test ! -e /etc/systemd/system/bydlo-helper.service

$remove
test ! -e /usr/lib/bydlo
test ! -e /usr/bin/bydlo
echo "package check passed: $PRETTY_NAME"
