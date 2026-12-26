# Сторонние компоненты

BYDLO распространяется по лицензии GPL-3.0-or-later.

## BYDLO 0.9 (ветка `main`, в разработке)

### Библиотеки

Полный список библиотек Rust с версиями — в [Cargo.lock](Cargo.lock). Лицензии проверяет `cargo deny`: разрешены только
совместимые с GPL-3.0-or-later ([`deny.toml`](deny.toml)). Основные:

| Библиотека | Назначение | Лицензия |
|---|---|---|
| [Slint](https://github.com/slint-ui/slint) | интерфейс | GPL-3.0-only |
| tray-icon, ksni | трей | MIT OR Apache-2.0, Unlicense |
| arboard, rfd | буфер обмена, выбор файла | MIT OR Apache-2.0, MIT |
| clipboard-win, error-code | буфер обмена в Windows | Boost Software License 1.0 |
| [qrcode](https://github.com/kennytm/qrcode-rust) | QR-код профиля | MIT OR Apache-2.0 |
| [prost, prost-derive](https://github.com/tokio-rs/prost) | счётчики Xray | Apache-2.0 |
| [netlink-packet-route, netlink-packet-core, netlink-sys](https://github.com/rust-netlink) | маршруты в Linux | MIT |
| [zbus](https://github.com/dbus2/zbus) | systemd-resolved | MIT |

### Движки

Движки — отдельные программы, код которых BYDLO не меняет. Архивы и их SHA-256 закреплены
в [components.lock.json](components/components.lock.json).

| Движок и исходный код | Лицензия |
|---|---|
| [sing-box 1.14.9](https://github.com/SagerNet/sing-box/tree/v1.14.9) | [GPL-3.0-or-later](https://github.com/SagerNet/sing-box/blob/v1.14.9/LICENSE) |
| [Xray-core 26.11.9](https://github.com/XTLS/Xray-core/tree/v26.11.9) | [MPL-2.0](https://github.com/XTLS/Xray-core/blob/v26.11.9/LICENSE) |
| [zapret2 1.0.7](https://github.com/bol-van/zapret2/tree/v1.0.7) | [MIT](https://github.com/bol-van/zapret2/blob/v1.0.7/docs/LICENSE.txt) |
| `tpws` из [zapret 72.13](https://github.com/bol-van/zapret/tree/v72.13) для macOS, официальный файл без изменений; содержит [epoll-shim](https://github.com/jiixyj/epoll-shim) | [MIT](https://github.com/bol-van/zapret/blob/v72.13/docs/LICENSE.txt); epoll-shim — [MIT](https://github.com/jiixyj/epoll-shim/blob/master/LICENSE) |
| [WinDivert](https://github.com/basil00/WinDivert) в составе zapret2 для Windows | [LGPL-3.0 или GPL-2.0](https://github.com/basil00/WinDivert/blob/master/LICENSE) на выбор |
| [OpenVPN 2.7.10](https://github.com/OpenVPN/openvpn/tree/v2.7.10), официальный MSI `OpenVPN-2.7.10-I001` для Windows: `openvpn.exe`, `tapctl.exe`, OpenSSL 3, pkcs11-helper, драйвер [ovpn-dco-win](https://github.com/OpenVPN/ovpn-dco-win) | [GPL-2.0](https://github.com/OpenVPN/openvpn/blob/v2.7.10/COPYING) с исключением для OpenSSL; OpenSSL — Apache-2.0; лицензии из MSI (`LICENSE.txt`) |
| [amneziawg-go 3.1.20261116](https://github.com/amnezia-vpn/amneziawg-go/tree/v3.1.20261116), воспроизводимо собран BYDLO для Windows, Linux и macOS Apple Silicon ([ADR-0011](docs/ARCHITECTURE.md#adr-0011-amneziawg-и-wireguard)) | [MIT](https://github.com/amnezia-vpn/amneziawg-go/blob/v3.1.20261116/LICENSE) |
| [Wintun 0.14.1](https://www.wintun.net/) в составе amneziawg-go для Windows, `wintun.dll` без изменений | [Prebuilt Binaries License](https://git.zx2c4.com/wintun/tree/prebuilt-binaries-license.txt), текст в архиве как `LICENSE-Wintun` |
| [AppImage type2-runtime 20251108](https://github.com/AppImage/type2-runtime/tree/20251108), только в файле `.AppImage`, без изменений; статически содержит libfuse, squashfuse, musl, zstd и zlib | [MIT](https://github.com/AppImage/type2-runtime/blob/20251108/LICENSE); libfuse — LGPL-2.1; тексты и ссылки — в `licenses/AppImage-runtime.txt` внутри образа |
| [Стратегии Flowseal 2.0.0](https://github.com/Flowseal/zapret-discord-youtube/tree/2.0.0) | [MIT](https://github.com/Flowseal/zapret-discord-youtube/blob/2.0.0/LICENSE.txt) |

Архив релиза содержит исходники движков в `sources/` и тексты лицензий в `licenses/`. В установщиках и пакетах они тоже
есть: в Linux — в `/usr/share/doc/bydlo`, в macOS — в `/Library/Application Support/BYDLO`.

- **OpenVPN на Windows.** Файлы взяты без изменений из подписанного MSI OpenVPN Inc., установщик не запускается.
  Исходники `openvpn-2.7.10.tar.gz` лежат в `sources/`, исходники остальных частей MSI перечислены
  в [openvpn-build](https://github.com/OpenVPN/openvpn-build).
- **OpenVPN на Linux и macOS Apple Silicon.** OpenVPN 2.7.10 с [OpenSSL 3.5.10](https://github.com/openssl/openssl/tree/openssl-3.5.10)
  (Apache-2.0) собран BYDLO из закреплённых исходников ([Linux](components/openvpn/build-linux.sh),
  [macOS](components/openvpn/build.sh)). В Linux в него входит и [libcap-ng 0.8.5](https://people.redhat.com/sgrubb/libcap-ng/)
  (LGPL-2.1-or-later). Исходники лежат в `sources/`. В NixOS используется OpenVPN из nixpkgs.
- **Xray на Windows** содержит [Wintun](https://www.wintun.net/) с его лицензией.

### Движки на Android

APK содержит `libbydlo-engines.so` ([ADR-0016](docs/ARCHITECTURE.md#adr-0016-одна-библиотека-движков-на-android)): sing-box, Xray-core и amneziawg-go
тех же версий и с теми же лицензиями, собранные в одну библиотеку. OpenVPN работает через
[sing-openvpn](https://github.com/SagerNet/sing-openvpn) (GPL-3.0-or-later) из состава sing-box. Все Go-зависимости перечислены
в [go.mod](components/android-engines/go.mod). Порядок запуска AmneziaWG повторяет `libwg-go` из
[wireguard-android](https://github.com/WireGuard/wireguard-android) и
[amneziawg-android](https://github.com/amnezia-vpn/amneziawg-android) (Apache-2.0, © 2017–2022 Jason A. Donenfeld,
WireGuard LLC; изменения Amnezia). Оттуда же взят патч рантайма [Go](https://github.com/golang/go) (BSD-3-Clause),
который учитывает время сна устройства.

В ту же библиотеку входит [ByeDPI 0.17.3](https://github.com/hufrea/byedpi/tree/v0.17.3)
([MIT](https://github.com/hufrea/byedpi/blob/v0.17.3/LICENSE), © 2024 hufrea), исходники без изменений
([ADR-0020](docs/ARCHITECTURE.md#adr-0020-byedpi-на-android)).

### TgWsProxy

Модуль `bydlo_runtime::tg_ws` — перенос на Rust
[Flowseal/tg-ws-proxy v1.12.0](https://github.com/Flowseal/tg-ws-proxy/tree/3fc8b9ee984fc36f52d59b2323735dc8d681864d).
Текст его лицензии:

~~~text
MIT License

Copyright (c) 2026 Flowseal

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
~~~

## BYDLO 0.4

Компоненты 0.4.x и их лицензии перечислены в
[`THIRD_PARTY_NOTICES.md` ветки `legacy/0.4`](https://github.com/endercodezz/BYDLO/blob/legacy/0.4/THIRD_PARTY_NOTICES.md).
Этот файл входит в каждый релиз 0.4.
