<p align="center"><a href="README.md">Русский</a> · <a href="README.en.md">English</a></p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="ui/assets/tray-white.png">
    <img src="ui/assets/tray-black.png" width="96" alt="BYDLO logo">
  </picture>
</p>

<h1 align="center">BYDLO</h1>
<p align="center"><b>B</b>ypass <b>Y</b>our <b>D</b>igital <b>L</b>imitations <b>O</b>nline<br>
<i>One app. Every protocol.</i></p>

BYDLO is a free, open-source client for VPNs, proxies and tools that get around internet blocks. One window controls established
engines (sing-box, Xray-core, AmneziaWG and OpenVPN), the DPI bypass tool
[Zapret](https://github.com/bol-van/zapret2) with [Flowseal](https://github.com/Flowseal/zapret-discord-youtube)
strategies on Windows and Linux, `tpws` on macOS, [ByeDPI](https://github.com/hufrea/byedpi) on Android, and [tg-ws-proxy](https://github.com/Flowseal/tg-ws-proxy), which carries Telegram traffic over WebSockets.

<p align="center">
  <img src="docs/images/en/desktop-6.png" width="265" alt="VPN tab in the dark theme with an active simulated connection and two fictional profiles">
  <img src="docs/images/en/desktop-7.png" width="265" alt="Tools tab in the light theme with TgWsProxy and simulated Zapret">
  <img src="docs/images/en/desktop-8.png" width="265" alt="Settings tab in the light theme with language, theme and accent options">
</p>

<p align="center"><sub>BYDLO 0.9, in development. Screenshots taken in Mock Mode with simulated connections and fictional profiles.</sub></p>

## Project status

> **BYDLO 0.9, a new version in Rust, is being developed on `main`. It is not ready to use.**
> The working release is **0.4.4**. [Download it](https://github.com/endercodezz/BYDLO/releases)
> or browse its source and documentation on [`legacy/0.4`](https://github.com/endercodezz/BYDLO/tree/legacy/0.4) (in Russian).

Version 0.9 is written from scratch and deliberately does less:

- **Three tabs:** VPN, Tools and Settings.
- **Privacy:** no telemetry, no background requests by default, a log of every external request, and encrypted keys
  and passwords.
- **Engines included:** BYDLO downloads nothing extra and checks each engine’s SHA-256 before its first launch
  ([ADR-0013](docs/ARCHITECTURE.md#adr-0013-движки-в-комплекте), in Russian).
- **Windows, Linux, macOS and Android** ([what works where](docs/COMPATIBILITY.md), in Russian).

The main features are in place. What remains is filling the gaps on individual platforms and manual testing. A public `0.9.0-beta` comes next, then `0.9.0` after a week
without critical issues. See the [roadmap](docs/ROADMAP.md) (in Russian).

### For 0.4 users

Until 0.9.0 ships, 0.4.x receives critical fixes only. Installers, `.deb` packages, AppImages and Arch packages are on the
[releases page](https://github.com/endercodezz/BYDLO/releases). With Nix, run
`nix run "github:endercodezz/BYDLO?ref=legacy/0.4"`.

## Installation

There are no ready-made 0.9 builds yet, though the NixOS package can already be built from source. A release will contain
these files, plus archives for manual extraction on desktop.

| System | File |
|---|---|
| Windows | `bydlo-<version>-windows-<arch>-setup.exe` |
| Debian 13, Ubuntu 24.04 and later | `bydlo-<version>-linux-<arch>.deb` |
| Fedora, openSUSE | `bydlo-<version>-linux-<arch>.rpm` |
| Arch Linux | `bydlo-<version>-linux-x86_64.pkg.tar.zst` |
| Other Linux distributions | `bydlo-<version>-linux-<arch>.AppImage` |
| NixOS | `nix run github:endercodezz/BYDLO` · [module](docs/NIXOS.md) (in Russian) |
| macOS, Apple Silicon | `bydlo-<version>-macos-aarch64.zip` with the `.pkg` and a guide |
| Android 8.0 and later, arm64 | `bydlo-<version>-android-arm64-v8a.apk` |

`<arch>` is `x86_64` for Intel and AMD processors or `aarch64` for ARM64. Zapret is not available on Windows ARM64.

On a computer, Whole device mode, WireGuard, AmneziaWG, OpenVPN and the DPI bypass require the BYDLO Helper service, and so does
the system proxy on macOS. The Windows and macOS installers set it up, Linux packages need
[one command](docs/DESKTOP.md#установка-helper-на-linux), the AppImage has a button in Settings, and NixOS has
a [module](docs/NIXOS.md#модуль-nixos) (both guides are in Russian).

The Windows and macOS builds have no developer signature, so the system will warn you about an unknown publisher.
[VERIFY.md](docs/VERIFY.md) (in Russian) explains how to check a file and open the app.
The macOS download includes a guide in English and a script.

## Building from source

```bash
source scripts/env.sh   # PowerShell: . ./scripts/env.ps1
./scripts/check.sh      # formatting, clippy and tests; engines are not started
```

See [BUILD.md](docs/BUILD.md) (in Russian) for details.

## Documentation

All documents are in Russian unless noted.

- [Interface and settings](docs/DESKTOP.md) · [Import and data storage](docs/IMPORT-AND-DATA.md)
- [Compatibility](docs/COMPATIBILITY.md) · [Verifying files](docs/VERIFY.md) · [NixOS](docs/NIXOS.md)
- [Building](docs/BUILD.md) · [Testing](docs/TESTING.md) · [Engines](docs/COMPONENTS.md)
- [Roadmap](docs/ROADMAP.md) · [Scope of 0.9](docs/ARCHITECTURE.md#adr-0006-состав-090) · [Architecture decisions](docs/ARCHITECTURE.md)
- [Contributing](CONTRIBUTING.en.md) (in English) · [Branches and review](docs/GIT-WORKFLOW.md) · [Rules for AI agents](AGENTS.md) (in English)
- [Release history](https://github.com/endercodezz/BYDLO/releases) · [Third-party components and licenses](THIRD_PARTY_NOTICES.md)

## Support the project

You can support BYDLO by sending **Tether (USDT)** on the **TRON (TRC-20)** network to either address:

- `TJQ3sBdoZFnT1Zvsgb4DwtibqU2uuHZSdh`
- `THJR1m7gu37LWtz5VqrSjU4jd9xFZ9mCgF`

## Acknowledgments

BYDLO builds on the work of
[Flowseal/zapret-discord-youtube](https://github.com/Flowseal/zapret-discord-youtube),
[bol-van/zapret2](https://github.com/bol-van/zapret2),
[bol-van/zapret](https://github.com/bol-van/zapret),
[Flowseal/tg-ws-proxy](https://github.com/Flowseal/tg-ws-proxy),
[SagerNet/sing-box](https://github.com/SagerNet/sing-box),
[XTLS/Xray-core](https://github.com/XTLS/Xray-core),
[WireGuard](https://www.wireguard.com),
[AmneziaWG](https://github.com/amnezia-vpn),
[OpenVPN](https://github.com/OpenVPN/openvpn)
and the other projects listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) (in Russian). Thank you all.

Special thanks to [@yawaflua](https://github.com/yawaflua) for the Gitea server and runners that hosted our repository,
issues and CI while GitHub had the project account temporarily suspended.

## Contributors

Thank you to everyone who helps the project ❤️

[![Contributors](https://contrib.rocks/image?repo=endercodezz/BYDLO&max=100&columns=12)](https://github.com/endercodezz/BYDLO/graphs/contributors)

## License

BYDLO — Bypass Your Digital Limitations Online<br>
Copyright (C) 2026 endercodezz and BYDLO contributors

BYDLO is available under the [GNU General Public License v3.0 or later](LICENSE).
Third-party components have [their own licenses](THIRD_PARTY_NOTICES.md) (in Russian).

Follow the laws of your country and connect only to networks and servers you are authorized to use.
