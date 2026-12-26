<p align="center"><a href="README.md">Русский</a> · <a href="README.en.md">English</a></p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="ui/assets/tray-white.png">
    <img src="ui/assets/tray-black.png" width="96" alt="Логотип BYDLO">
  </picture>
</p>

<h1 align="center">BYDLO</h1>
<p align="center"><b>B</b>ypass <b>Y</b>our <b>D</b>igital <b>L</b>imitations <b>O</b>nline<br>
<i>Одно приложение. Все протоколы.</i></p>

BYDLO — бесплатный клиент с открытым исходным кодом для VPN, прокси и обхода блокировок. В одном окне он управляет
готовыми движками — sing-box, Xray-core, AmneziaWG и OpenVPN, — а также
[Zapret](https://github.com/bol-van/zapret2) со стратегиями
[Flowseal](https://github.com/Flowseal/zapret-discord-youtube) (в Windows и Linux), `tpws` (в macOS),
[ByeDPI](https://github.com/hufrea/byedpi) (в Android) и
[tg-ws-proxy](https://github.com/Flowseal/tg-ws-proxy) для Telegram.

<p align="center">
  <img src="docs/images/desktop-6.png" width="265" alt="Вкладка VPN в тёмной теме: имитация подключения активна, в списке два вымышленных профиля">
  <img src="docs/images/desktop-7.png" width="265" alt="Вкладка «Инструменты» в светлой теме: TgWsProxy и имитация Zapret">
  <img src="docs/images/desktop-8.png" width="265" alt="Вкладка «Настройки» в светлой теме: язык, тема и акцент">
</p>

<p align="center"><sub>BYDLO 0.9 в разработке. Снимки сделаны в Mock-режиме: подключение имитируется, профили вымышлены.</sub></p>

## Состояние проекта

> **BYDLO 0.9 — новая версия на Rust — разрабатывается в `main`. Пользоваться ею пока нельзя.**
> Рабочая версия — **0.4.4**: [скачать](https://github.com/endercodezz/BYDLO/releases).
> Её исходники и документация — в ветке [`legacy/0.4`](https://github.com/endercodezz/BYDLO/tree/legacy/0.4).

Версия 0.9 написана заново, функций в ней намеренно меньше:

- **Три вкладки:** VPN, «Инструменты» и «Настройки».
- **Приватность:** нет телеметрии и фоновых запросов по умолчанию, все внешние запросы видны в журнале, а ключи
  и пароли зашифрованы.
- **Движки в комплекте:** BYDLO ничего не докачивает и сверяет SHA-256 каждого движка перед первым запуском
  ([ADR-0013](docs/ARCHITECTURE.md#adr-0013-движки-в-комплекте)).
- **Windows, Linux, macOS и Android** ([что где работает](docs/COMPATIBILITY.md)).

Основные функции готовы. Осталось доделать недостающее на отдельных платформах и проверить всё вручную. Затем
выйдет публичная `0.9.0-beta`, а после недели без критических ошибок — `0.9.0`. Подробнее —
в [дорожной карте](docs/ROADMAP.md).

### Пользователям 0.4

До выхода 0.9.0 версия 0.4.x получает только критические исправления. Установщики, `.deb`, AppImage и пакеты Arch —
на [странице релизов](https://github.com/endercodezz/BYDLO/releases), для Nix:
`nix run "github:endercodezz/BYDLO?ref=legacy/0.4"`.

## Установка

Готовых сборок 0.9 ещё нет, только в NixOS пакет уже можно собрать из исходников. В релизе будут такие файлы,
а для десктопа — ещё и архивы для ручной распаковки:

| Система | Файл |
|---|---|
| Windows | `bydlo-<версия>-windows-<архитектура>-setup.exe` |
| Debian 13, Ubuntu 24.04 и новее | `bydlo-<версия>-linux-<архитектура>.deb` |
| Fedora, openSUSE | `bydlo-<версия>-linux-<архитектура>.rpm` |
| Arch Linux | `bydlo-<версия>-linux-x86_64.pkg.tar.zst` |
| Другие дистрибутивы Linux | `bydlo-<версия>-linux-<архитектура>.AppImage` |
| NixOS | `nix run github:endercodezz/BYDLO` · [модуль](docs/NIXOS.md) |
| macOS, Apple Silicon | `bydlo-<версия>-macos-aarch64.zip`, внутри `.pkg` и инструкция |
| Android 8.0 и новее, arm64 | `bydlo-<версия>-android-arm64-v8a.apk` |

Архитектура — `x86_64` для процессоров Intel и AMD, `aarch64` для ARM64. На Windows ARM64 нет Zapret.

На компьютере для режима «Всё устройство», WireGuard, AmneziaWG, OpenVPN и обхода DPI нужна служба BYDLO Helper,
а в macOS — ещё и для системного прокси. В Windows и macOS её ставит установщик, в Linux —
[одна команда](docs/DESKTOP.md#установка-helper-на-linux), в AppImage — кнопка в настройках, в NixOS —
[модуль](docs/NIXOS.md#модуль-nixos).

У сборок для Windows и macOS нет подписи разработчика, поэтому система предупредит о неизвестном издателе.
Как проверить файл и открыть приложение — в [VERIFY.md](docs/VERIFY.md). Для macOS инструкция и скрипт лежат
в скачанном файле.

## Сборка из исходников

```bash
source scripts/env.sh   # PowerShell: . ./scripts/env.ps1
./scripts/check.sh      # форматирование, clippy и тесты; движки не запускаются
```

Подробнее — в [BUILD.md](docs/BUILD.md).

## Документация

- [Интерфейс и настройки](docs/DESKTOP.md) · [Импорт и хранение данных](docs/IMPORT-AND-DATA.md)
- [Совместимость](docs/COMPATIBILITY.md) · [Проверка файлов](docs/VERIFY.md) · [NixOS](docs/NIXOS.md)
- [Сборка](docs/BUILD.md) · [Тестирование](docs/TESTING.md) · [Движки](docs/COMPONENTS.md)
- [Дорожная карта](docs/ROADMAP.md) · [Состав 0.9](docs/ARCHITECTURE.md#adr-0006-состав-090) · [Архитектура и решения](docs/ARCHITECTURE.md)
- [Как помочь проекту](CONTRIBUTING.md) · [Ветки и ревью](docs/GIT-WORKFLOW.md) · [Правила для ИИ-агентов](AGENTS.md) (на английском)
- [История выпусков](https://github.com/endercodezz/BYDLO/releases) · [Сторонние компоненты и лицензии](THIRD_PARTY_NOTICES.md)

## Поддержать нас

Разработку BYDLO можно поддержать переводом **Tether (USDT)** в сети **TRON (TRC-20)** на любой из адресов:

- `TJQ3sBdoZFnT1Zvsgb4DwtibqU2uuHZSdh`
- `THJR1m7gu37LWtz5VqrSjU4jd9xFZ9mCgF`

## Благодарности

BYDLO использует работу этих проектов:
[Flowseal/zapret-discord-youtube](https://github.com/Flowseal/zapret-discord-youtube),
[bol-van/zapret2](https://github.com/bol-van/zapret2),
[bol-van/zapret](https://github.com/bol-van/zapret),
[Flowseal/tg-ws-proxy](https://github.com/Flowseal/tg-ws-proxy),
[SagerNet/sing-box](https://github.com/SagerNet/sing-box),
[XTLS/Xray-core](https://github.com/XTLS/Xray-core),
[WireGuard](https://www.wireguard.com),
[AmneziaWG](https://github.com/amnezia-vpn),
[OpenVPN](https://github.com/OpenVPN/openvpn)
и других, перечисленных в [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Спасибо их авторам.

Отдельное спасибо [@yawaflua](https://github.com/yawaflua) за сервер Gitea и раннеры: там работали репозиторий, issues
и CI, пока GitHub временно блокировал аккаунт проекта.

## Контрибьюторы

Спасибо всем, кто помогает проекту ❤️

[![Контрибьюторы](https://contrib.rocks/image?repo=endercodezz/BYDLO&max=100&columns=12)](https://github.com/endercodezz/BYDLO/graphs/contributors)

## Лицензия

BYDLO — Bypass Your Digital Limitations Online<br>
Copyright (C) 2026 endercodezz и участники проекта BYDLO

BYDLO распространяется по лицензии [GNU GPL версии 3.0 или более поздней](LICENSE).
У сторонних компонентов [свои лицензии](THIRD_PARTY_NOTICES.md).

Соблюдайте законы своей страны и подключайтесь только к тем сетям и серверам, которыми вы вправе пользоваться.
