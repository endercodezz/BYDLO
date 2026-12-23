# Сторонние компоненты

BYDLO распространяется по лицензии GPL-3.0-or-later.

## BYDLO 0.9 (ветка `main`, в разработке)

Версии библиотек Rust закреплены в [Cargo.lock](Cargo.lock).
Каждая новая зависимость добавляется с обоснованием в PR и проверяется `cargo deny`
(см. [`deny.toml`](deny.toml): разрешены только лицензии, совместимые с GPL-3.0-or-later).

Для графического интерфейса выбран [Slint](https://github.com/slint-ui/slint)
по GPL-3.0-only. В составе графической сборки используется GPLv3.
Трей реализован через tray-icon (MIT OR Apache-2.0) и ksni (Unlicense),
буфер обмена через arboard (MIT OR Apache-2.0), выбор файла через rfd (MIT).
QR-код профиля строит [qrcode](https://github.com/kennytm/qrcode-rust) (MIT OR Apache-2.0).
Для разбора ответов StatsService Xray используются [prost и prost-derive](https://github.com/tokio-rs/prost) (Apache-2.0).
Helper на Linux управляет маршрутами и правилами через [netlink-packet-route, netlink-packet-core
и netlink-sys](https://github.com/rust-netlink) (MIT), а настройками systemd-resolved —
через [zbus](https://github.com/dbus2/zbus) (MIT).
В Windows clipboard-win и error-code используют Boost Software License 1.0.

Движки и инструменты, которыми будет управлять 0.9, — отдельные upstream-программы, которые BYDLO не переписывает
([ADR-0013](docs/adr/0013-bundled-engines.md)): [sing-box](https://github.com/SagerNet/sing-box),
[Xray-core](https://github.com/XTLS/Xray-core), [amneziawg-go](https://github.com/amnezia-vpn/amneziawg-go),
[OpenVPN](https://github.com/OpenVPN/openvpn), [zapret2](https://github.com/bol-van/zapret2) со стратегиями
[Flowseal](https://github.com/Flowseal/zapret-discord-youtube).
Для необязательных компонентов версии, ссылки на архивы и SHA-256 зафиксированы
в [components.lock.json](components/components.lock.json).

| Движок и исходный код | Лицензия |
|---|---|
| [sing-box 1.14.9](https://github.com/SagerNet/sing-box/tree/v1.14.9) | [GPL-3.0-or-later](https://github.com/SagerNet/sing-box/blob/v1.14.9/LICENSE) |
| [Xray-core 26.11.9](https://github.com/XTLS/Xray-core/tree/v26.11.9) | [MPL-2.0](https://github.com/XTLS/Xray-core/blob/v26.11.9/LICENSE) |
| [zapret2 1.0.7](https://github.com/bol-van/zapret2/tree/v1.0.7) | [MIT](https://github.com/bol-van/zapret2/blob/v1.0.7/docs/LICENSE.txt) |
| [WinDivert](https://github.com/basil00/WinDivert) в составе zapret2 для Windows | [LGPL-3.0 или GPL-2.0](https://github.com/basil00/WinDivert/blob/master/LICENSE) на выбор |
| [OpenVPN 2.7.10](https://github.com/OpenVPN/openvpn/tree/v2.7.10), официальный MSI `OpenVPN-2.7.10-I001` для Windows: `openvpn.exe`, `tapctl.exe`, OpenSSL 3, pkcs11-helper, драйвер [ovpn-dco-win](https://github.com/OpenVPN/ovpn-dco-win) | [GPL-2.0](https://github.com/OpenVPN/openvpn/blob/v2.7.10/COPYING) с исключением для OpenSSL; OpenSSL — Apache-2.0; лицензии из MSI (`LICENSE.txt`) |
| [amneziawg-go 3.1.20261116](https://github.com/amnezia-vpn/amneziawg-go/tree/v3.1.20261116), собран BYDLO воспроизводимо для Windows, Linux и macOS Apple Silicon ([ADR-0011](docs/adr/0011-amneziawg.md)) | [MIT](https://github.com/amnezia-vpn/amneziawg-go/blob/v3.1.20261116/LICENSE) |
| [Wintun 0.14.1](https://www.wintun.net/) в составе amneziawg-go для Windows, `wintun.dll` без изменений | [Prebuilt Binaries License](https://git.zx2c4.com/wintun/tree/prebuilt-binaries-license.txt), текст в архиве как `LICENSE-Wintun` |
| [AppImage type2-runtime 20251108](https://github.com/AppImage/type2-runtime/tree/20251108), только в файле `.AppImage`, без изменений; статически содержит libfuse, squashfuse, musl, zstd и zlib | [MIT](https://github.com/AppImage/type2-runtime/blob/20251108/LICENSE); libfuse — LGPL-2.1; тексты и ссылки — в `licenses/AppImage-runtime.txt` внутри образа |
| [Стратегии Flowseal 2.0.0](https://github.com/Flowseal/zapret-discord-youtube/tree/2.0.0) | [MIT](https://github.com/Flowseal/zapret-discord-youtube/blob/2.0.0/LICENSE.txt) |

Архив релиза содержит все движки платформы ([ADR-0013](docs/adr/0013-bundled-engines.md)), их исходники в `sources/`
и тексты лицензий в `licenses/`. Установщики и пакеты собираются из этого архива и содержат то же самое:
в Linux — в `/usr/share/doc/bydlo`, в macOS — в `/Library/Application Support/BYDLO`.
На macOS Apple Silicon в комплект входит OpenVPN 2.7.10 с [OpenSSL 3.5.10](https://github.com/openssl/openssl/tree/openssl-3.5.10) (Apache-2.0). Сборка из закреплённых исходников описана в [build.sh](components/openvpn/build.sh). Архив и `.pkg` содержат исходники обоих проектов в `sources/` и тексты лицензий в `licenses/`.

На Windows OpenVPN распространяется по GPL-2.0: BYDLO не изменяет его файлы и берёт их из подписанного
MSI OpenVPN Inc. без запуска установщика. Предложение исходного кода выполняется по
[ADR-0013](docs/adr/0013-bundled-engines.md): исходный архив `openvpn-2.7.10.tar.gz` с SHA-256
из [components.lock.json](components/components.lock.json) кладётся в `sources/` архива релиза Windows,
ссылка на него указана в таблице выше. Для MSI исходники компонентов перечислены в
[openvpn-build](https://github.com/OpenVPN/openvpn-build).
В комплекте Xray для Windows также есть [Wintun](https://www.wintun.net/) и его лицензия.

### Движки на Android

APK содержит `libbydlo-engines.so` ([ADR-0016](docs/adr/0016-android-go-engines.md)): sing-box, Xray-core и amneziawg-go
тех же версий и с теми же лицензиями, собранные в одну библиотеку. OpenVPN работает через
[sing-openvpn](https://github.com/SagerNet/sing-openvpn) (GPL-3.0-or-later) из состава sing-box. Все Go-зависимости перечислены
в [go.mod](components/android-engines/go.mod). Порядок запуска AmneziaWG повторяет `libwg-go` из
[wireguard-android](https://github.com/WireGuard/wireguard-android) и
[amneziawg-android](https://github.com/amnezia-vpn/amneziawg-android) (Apache-2.0, © 2017–2022 Jason A. Donenfeld,
WireGuard LLC; изменения Amnezia). Оттуда же взят патч рантайма [Go](https://github.com/golang/go) (BSD-3-Clause),
который учитывает время сна устройства.

### TgWsProxy

Модуль `bydlo_runtime::tg_ws` содержит порт движка
[Flowseal/tg-ws-proxy v1.12.0](https://github.com/Flowseal/tg-ws-proxy/tree/3fc8b9ee984fc36f52d59b2323735dc8d681864d).
Исходный текст лицензии приведён ниже.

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

Полный перечень компонентов 0.4.x, тексты лицензий и состав релизного комплекта — в
[`THIRD_PARTY_NOTICES.md` ветки `legacy/0.4`](https://github.com/endercodezz/BYDLO/blob/legacy/0.4/THIRD_PARTY_NOTICES.md).
Он же поставляется вместе с каждым релизом 0.4.
