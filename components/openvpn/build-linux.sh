#!/bin/bash
# Called only by CI, after source scripts/env.sh. No engine execution.
# The compiler, libc headers and archive tools come from an image pinned by digest, so runner
# updates do not change the result. The image has no network during the build.
set -euo pipefail
image=buildpack-deps:bookworm@sha256:7b33840603e93b1a5ce7bcca1ea536e8bfcc2c2916f176a361641678fb125e4a
lock=components/components.lock.json

if [[ ${1:-} != --inside ]]; then
    out=$PWD/.tmp/inputs
    mkdir -p "$out"
    build=$(mktemp -d "$PWD/.tmp/openvpn.XXXXXX")
    fetch() {
        local url sum
        url=$(jq -er "$1.source" "$lock")
        sum=$(jq -er "$1.source_sha256" "$lock")
        curl -fsSL --retry 3 "$url" -o "$build/$2.tar.gz"
        echo "$sum  $build/$2.tar.gz" | sha256sum -c -
    }
    fetch .openvpn vpn
    fetch .openvpn.openssl ssl
    fetch '.openvpn["libcap-ng"]' cap
    cp "$0" "$build/build.sh"
    docker run --rm --network none --user "$(id -u):$(id -g)" \
        --volume "$build:/build" --workdir /build "$image" bash build.sh --inside
    name=openvpn-linux-$(uname -m).tar.gz
    sha256sum "$build/openvpn" "$build/$name"
    size=$(stat -c %s "$build/$name")
    sum=$(sha256sum "$build/$name" | cut -d ' ' -f 1)
    echo "size $size sha256 $sum"
    cp "$build/$name" "$out/"
    cp "$build/ssl.tar.gz" "$out/openssl-source.tar.gz"
    cp "$build/cap.tar.gz" "$out/libcap-ng-source.tar.gz"
    jq -e --arg target "linux-$(uname -m)" --arg sum "$sum" --argjson size "$size" \
        '.openvpn.assets[$target] | .sha256 == $sum and .size == $size' "$lock" >/dev/null || {
        echo "OpenVPN package differs from the lock file" >&2
        exit 1
    }
    exit 0
fi

export SOURCE_DATE_EPOCH=1700000000 LC_ALL=C TZ=UTC HOME=/build
export CFLAGS="-O2 -fPIE -fstack-protector-strong -D_FORTIFY_SOURCE=2 -ffile-prefix-map=/build=."
for name in vpn ssl cap; do
    mkdir "$name"
    tar -xf "$name.tar.gz" --strip-components=1 -C "$name"
done
(
    cd ssl
    ./Configure "linux-$(uname -m)" no-shared no-module no-dso no-tests no-autoload-config \
        --prefix=/var/empty
    make -j4 build_libs
) >ssl.log 2>&1 || { tail -60 ssl.log; exit 1; }
(
    # OpenVPN needs it on Linux to drop privileges. BYDLO never asks for that.
    cd cap
    ./configure --disable-shared --enable-static --without-python3
    make -C src libcap-ng.la
) >cap.log 2>&1 || { tail -60 cap.log; exit 1; }
(
    cd vpn
    export OPENSSL_CFLAGS=-I/build/ssl/include
    export OPENSSL_LIBS="/build/ssl/libssl.a /build/ssl/libcrypto.a"
    export LIBCAPNG_CFLAGS=-I/build/cap/src
    export LIBCAPNG_LIBS=/build/cap/src/.libs/libcap-ng.a
    export LDFLAGS="-pie -Wl,-z,relro,-z,now"
    ./configure --disable-plugins --disable-plugin-auth-pam --disable-plugin-down-root \
        --disable-lzo --disable-lz4 --disable-dco --disable-dns-updown-by-default \
        --disable-debug --disable-port-share --disable-ntlm
    make -j4 -C src/compat
    make -j4 -C src/openvpn
) >vpn.log 2>&1 || { tail -60 vpn.log; exit 1; }
cp vpn/src/openvpn/openvpn openvpn
strip openvpn
# Only glibc comes from the system.
readelf -d openvpn | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p' | tee deps
test -s deps
if grep -vE '^(libc\.so\.6|ld-linux-(x86-64|aarch64)\.so\.[0-9]+)$' deps; then
    echo "unexpected library" >&2
    exit 1
fi
cat vpn/COPYING vpn/COPYRIGHT.GPL >LICENSE.txt
cp ssl/LICENSE.txt LICENSE-OpenSSL
cp cap/COPYING.LIB LICENSE-libcap-ng
chmod 755 openvpn
chmod 644 LICENSE*
tar --format=ustar --owner=0 --group=0 --numeric-owner --mtime=@0 -cf - \
    openvpn LICENSE.txt LICENSE-OpenSSL LICENSE-libcap-ng | gzip -n -9 >"openvpn-linux-$(uname -m).tar.gz"
