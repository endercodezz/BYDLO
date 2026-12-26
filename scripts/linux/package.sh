#!/usr/bin/env bash
# Build .deb, .rpm, Arch and AppImage packages from a Linux release archive (#576).
# Runs in .github/workflows/offline.yml. Never executes anything from the archive.
#
#   scripts/linux/package.sh <bydlo-<version>-linux-<arch>.tar.gz> <output directory>
#
# Needs dpkg-dev, rpm, squashfs-tools, curl and docker (makepkg runs in a container without network).
set -euo pipefail
umask 022

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo=$(cd "$here/../.." && pwd)
archive=$(realpath "$1")
mkdir -p "$2"
output=$(cd "$2" && pwd)

# AppImage type2-runtime 20251108: static, with its own FUSE client.
runtime_release=20251108
makepkg_image=archlinux@sha256:77c25013573c376b92eb96021aa0e2920d7430c0cb81c44dcfe98838d4b05b4a

name=$(basename "$archive" .tar.gz)
[[ $name =~ ^bydlo-([0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?)-linux-(x86_64|aarch64)$ ]] ||
    { echo "unexpected archive name: $name" >&2; exit 1; }
version=${BASH_REMATCH[1]}
arch=${BASH_REMATCH[3]}
# dpkg and rpm sort "~" before the release: 0.9.0~beta.1 < 0.9.0.
package_version=${version/-/\~}
case "$arch" in
    x86_64)
        deb_arch=amd64
        runtime_sha256=2fca8b443c92510f1483a883f60061ad09b46b978b2631c807cd873a47ec260d
        ;;
    aarch64)
        deb_arch=arm64
        runtime_sha256=00cbdfcf917cc6c0ff6d3347d59e0ca1f7f45a6df1a428a0d6d8a78664d87444
        ;;
esac

mkdir -p "$repo/.tmp"
work=$(mktemp -d "$repo/.tmp/linux-packages-XXXXXX")
trap 'rm -rf "$work"' EXIT
mkdir "$work/archive"
tar -xzf "$archive" -C "$work/archive" --no-same-permissions

# The files of the archive under /usr. Both programs look for components/ next to their
# real executable, so the links in /usr/bin are enough.
root="$work/root"
payload() {
    local root=$1 app="$1/usr/lib/bydlo" doc="$1/usr/share/doc/bydlo"
    install -Dm755 "$work/archive/bydlo" "$app/bydlo"
    install -Dm644 "$here/bydlo.desktop" "$root/usr/share/applications/bydlo.desktop"
    install -Dm644 "$repo/ui/assets/bydlo.svg" "$root/usr/share/icons/hicolor/scalable/apps/bydlo.svg"
    install -Dm644 "$repo/ui/assets/bydlo-256.png" "$root/usr/share/icons/hicolor/256x256/apps/bydlo.png"
    install -Dm644 "$work/archive/LICENSE" "$doc/copyright"
    install -Dm644 "$work/archive/THIRD_PARTY_NOTICES.md" "$doc/THIRD_PARTY_NOTICES.md"
    cp -R "$work/archive/components" "$app/components"
    cp -R "$work/archive/licenses" "$work/archive/sources" "$doc/"
}
payload "$root"
install -Dm755 "$work/archive/bydlo-helper" "$root/usr/lib/bydlo/bydlo-helper"
mkdir -p "$root/usr/bin"
ln -s ../lib/bydlo/bydlo "$root/usr/bin/bydlo"
ln -s ../lib/bydlo/bydlo-helper "$root/usr/bin/bydlo-helper"

build_deb() {
    local deb="$work/deb" linked
    cp -a "$root" "$deb"
    mkdir -p "$deb/DEBIAN" "$work/shlibs/debian"
    # Linked libraries with the versions this build really needs, including glibc.
    printf 'Source: bydlo\n\nPackage: bydlo\nArchitecture: any\n' > "$work/shlibs/debian/control"
    linked=$(cd "$work/shlibs" && dpkg-shlibdeps -O "$root/usr/lib/bydlo/bydlo" "$root/usr/lib/bydlo/bydlo-helper")
    linked=${linked#shlibs:Depends=}
    [[ $linked == *libc6* ]]
    # The other libraries are loaded with dlopen by the window system code.
    cat > "$deb/DEBIAN/control" <<EOF
Package: bydlo
Version: $package_version
Architecture: $deb_arch
Maintainer: BYDLO contributors <https://github.com/endercodezz/BYDLO/issues>
Installed-Size: $(du -sk "$root" | cut -f1)
Depends: $linked, libxkbcommon0, libxkbcommon-x11-0, libwayland-client0, libx11-6, libxcb1, libxcursor1, libxi6, libxrandr2
Recommends: nftables
Section: net
Priority: optional
Homepage: https://github.com/endercodezz/BYDLO
Description: One app, every protocol: VPN and proxy client
 BYDLO manages sing-box, Xray-core, AmneziaWG, OpenVPN and Zapret through one
 simple interface. The engines are included and verified before they start.
 .
 Whole-device mode needs the helper service, which is installed on request:
 sudo bydlo-helper install --owner "\$(id -u)"
EOF
    { printf '#!/bin/sh\nset -e\n[ "$1" = configure ] || exit 0\n'; cat "$here/helper-upgrade.sh"; } > "$deb/DEBIAN/postinst"
    { printf '#!/bin/sh\nset -e\n[ "$1" = remove ] || exit 0\n'; cat "$here/helper-remove.sh"; } > "$deb/DEBIAN/prerm"
    chmod 755 "$deb/DEBIAN/postinst" "$deb/DEBIAN/prerm"
    dpkg-deb --root-owner-group -Zxz --build "$deb" "$output/$name.deb"
}

build_rpm() {
    local top="$work/rpm" spec="$work/bydlo.spec" library
    {
        cat <<EOF
%global debug_package %{nil}
%global __os_install_post %{nil}
%global _build_id_links none
Name: bydlo
Version: $package_version
Release: 1
Summary: One app, every protocol: VPN and proxy client
License: GPL-3.0-or-later
URL: https://github.com/endercodezz/BYDLO
Recommends: nftables
EOF
        # Library names instead of package names: Fedora and openSUSE name the packages differently.
        for library in libxkbcommon.so.0 libxkbcommon-x11.so.0 libwayland-client.so.0 libX11.so.6 \
            libxcb.so.1 libXcursor.so.1 libXi.so.6 libXrandr.so.2; do
            echo "Requires: $library()(64bit)"
        done
        cat <<EOF

%description
BYDLO manages sing-box, Xray-core, AmneziaWG, OpenVPN and Zapret through one
simple interface. The engines are included and verified before they start.
Whole-device mode needs the helper service, which is installed on request:
sudo bydlo-helper install --owner "\$(id -u)"

%install
cp -a "$root/." "%{buildroot}/"

%posttrans
EOF
        cat "$here/helper-upgrade.sh"
        printf '\n%%preun\n[ "$1" = 0 ] || exit 0\n'
        cat "$here/helper-remove.sh"
        cat <<'EOF'

%files
%defattr(-,root,root,-)
/usr/bin/bydlo
/usr/bin/bydlo-helper
/usr/lib/bydlo
/usr/share/applications/bydlo.desktop
/usr/share/doc/bydlo
/usr/share/icons/hicolor/scalable/apps/bydlo.svg
/usr/share/icons/hicolor/256x256/apps/bydlo.png
EOF
    } > "$spec"
    rpmbuild -bb --quiet --target "$arch" --define "_topdir $top" "$spec"
    local built=("$top/RPMS/$arch"/*.rpm)
    [[ ${#built[@]} == 1 ]]
    mv "${built[0]}" "$output/$name.rpm"
}

# Repackages the .deb, as the AUR package does, so it has to be built first.
build_arch() {
    local dir="$work/arch" digest
    mkdir "$dir"
    cp "$output/$name.deb" "$dir/"
    digest=$(sha256sum "$output/$name.deb" | cut -d' ' -f1)
    sed -e "s/@VERSION@/$version/" -e "s/@SHA256@/$digest/" -e "s/@ARCH@/$arch/g" \
        "$here/PKGBUILD" > "$dir/PKGBUILD"
    {
        echo 'post_upgrade() {'
        cat "$here/helper-upgrade.sh"
        printf '}\n\npre_remove() {\n'
        cat "$here/helper-remove.sh"
        echo '}'
    } > "$dir/bydlo.install"
    mkdir -p "$output/aur"
    cp "$dir/PKGBUILD" "$dir/bydlo.install" "$output/aur/"
    docker run --rm --network none --user "$(id -u):$(id -g)" --env HOME=/tmp \
        --volume "$dir:/build" --workdir /build "$makepkg_image" makepkg --nodeps
    local built=("$dir"/*.pkg.tar.zst)
    [[ ${#built[@]} == 1 ]]
    mv "${built[0]}" "$output/$name.pkg.tar.zst"
}

# The image is mounted by the user, so a root service must not run from it: on request the
# application copies the helper to /opt/bydlo-helper (crates/bydlo-runtime/src/helper_setup.sh).
build_appimage() {
    local dir="$work/AppDir" runtime="$work/runtime"
    payload "$dir"
    install -m755 "$work/archive/bydlo-helper" "$dir/usr/lib/bydlo/bydlo-helper"
    install -m644 "$here/AppImage-runtime-LICENSE.txt" "$dir/usr/share/doc/bydlo/licenses/AppImage-runtime.txt"
    ln -s usr/lib/bydlo/bydlo "$dir/AppRun"
    cp "$here/bydlo.desktop" "$dir/bydlo.desktop"
    cp "$repo/ui/assets/bydlo-256.png" "$dir/bydlo.png"
    ln -s bydlo.png "$dir/.DirIcon"
    curl -fsSL --proto '=https' --proto-redir '=https' -o "$runtime" \
        "https://github.com/AppImage/type2-runtime/releases/download/$runtime_release/runtime-$arch"
    echo "$runtime_sha256  $runtime" | sha256sum --check --quiet
    mksquashfs "$dir" "$work/image.squashfs" -root-owned -noappend -no-xattrs -comp zstd -quiet -no-progress
    cat "$runtime" "$work/image.squashfs" > "$output/$name.AppImage"
    chmod 755 "$output/$name.AppImage"
}

build_deb
build_rpm
# Arch Linux and the image of makepkg exist only for x86_64.
if [[ $arch == x86_64 ]]; then build_arch; fi
build_appimage
ls -l "$output/$name".*
