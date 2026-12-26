# Сборка BYDLO

Сборка версии 0.9 из ветки `main`. Для 0.4.x смотрите
[`docs/BUILD.md` в ветке `legacy/0.4`](https://github.com/endercodezz/BYDLO/blob/legacy/0.4/docs/BUILD.md).

## Требования

- Git и [rustup](https://rustup.rs). Версия Rust закреплена в `rust-toolchain.toml`, rustup установит её сам.
- Bash (в Windows — Git Bash) или PowerShell.
- В Ubuntu 24.04 — пакеты для сборки и запуска интерфейса:

  ```bash
  sudo apt update
  sudo apt install build-essential pkg-config libfontconfig1-dev libxkbcommon-dev libxkbcommon-x11-0
  ```

  `libxkbcommon-x11-0` нужен для запуска окна, даже с `--mock`: `libxkbcommon-dev` его не заменяет.

## Сборка и проверка

```bash
source scripts/env.sh        # PowerShell: . ./scripts/env.ps1
./scripts/check.sh           # PowerShell: ./scripts/check.ps1
cargo run -p bydlo -- --mock
```

`scripts/env.*` действуют только в текущей оболочке. Кэш Cargo, временные файлы и данные приложения попадают в `.tmp/`,
результаты сборки — в `target/`. `BYDLO_SAFE_DEV=1` запрещает настоящие движки и привилегированные операции.

`scripts/check.*` запускает `cargo fmt --check`, `cargo clippy -D warnings` и `cargo test`, а `check.sh` — ещё и проверку
хуков для агентов. `--mock` открывает [приложение с имитацией подключений](DESKTOP.md#проверка-в-mock).

Настоящие движки запускает только мейнтейнер, на машине, где потеря связи не страшна: без `scripts/env.*`, `--mock`,
`BYDLO_MOCK` и `BYDLO_SAFE_DEV`. Порядок — в [TESTING.md](TESTING.md#ручной-чек-лист-релиза).

`Cargo.lock` хранится в репозитории, CI собирает с `--locked`. Новую зависимость нужно обосновать в PR.

## NixOS

`nix build .#bydlo-source` собирает пакет из исходников, `nix build` берёт [готовый релиз](#пакет-nixos), если он указан.
`nix flake check` проверяет оба. В `nix develop` есть нужный Rust и библиотеки, включены
`BYDLO_SAFE_DEV` и `BYDLO_MOCK`. Оверлей `bydlo.overlays.default` добавляет пакет как `pkgs.bydlo`.
Модуль и установка описаны в [NIXOS.md](NIXOS.md).

## Android

Проект — `apps/bydlo-android`, нужен Android 8.0 (API 26) или новее.

| Вариант | Приложение | Назначение |
|---|---|---|
| `debug` | `org.bydlo.preview` | Mock-режим, без доступа к сети |
| `device` | `org.bydlo.preview` | Настоящие подключения для [ручной проверки](TESTING.md#android-vpn-через-sing-box-677) |
| `release` | `org.bydlo.android` | Релиз, только `arm64-v8a` |

В `debug` и `device` — библиотеки для `arm64-v8a` и `x86_64` и отладочная подпись. CI собирает все три варианта,
сохраняет `device` как артефакт `bydlo-android-device` и ни один не запускает.

### Подготовка

- JDK 17 или 21, Gradle 9.1.0.
- Android SDK: платформа 36, Build Tools 36.0.0, NDK 28.2.13676358.
- Переменные `ANDROID_HOME` и `JAVA_HOME`.
- Цели Rust `aarch64-linux-android` и `x86_64-linux-android`.

### Тестовая сборка

```bash
source scripts/env.sh
export GRADLE_USER_HOME="$PWD/.tmp/gradle-home"
gradle -p apps/bydlo-android assembleDebug
```

```powershell
. ./scripts/env.ps1
$env:GRADLE_USER_HOME = "$PWD/.tmp/gradle-home"
gradle -p apps/bydlo-android assembleDebug
```

APK появится в `apps/bydlo-android/build/outputs/apk/debug/`. Вариант `device` собирает `assembleDevice`.
Первая сборка скачивает зависимости с Google Maven, Maven Central, crates.io и из релизов Skia.

Тесты интерфейса работают на компьютере без SDK и эмулятора: `cargo test --locked -p bydlo-android --lib`.

### Движки

Библиотека движков собирается отдельно, в Linux и с тем же NDK ([ADR-0016](ARCHITECTURE.md#adr-0016-одна-библиотека-движков-на-android)):

```bash
python3 components/android-engines/build.py .tmp/android-engines
export BYDLO_ANDROID_ENGINES="$PWD/.tmp/android-engines/jniLibs"
```

Скрипт сам скачает нужную версию Go и исходники ByeDPI. Без `BYDLO_ANDROID_ENGINES` соберётся тестовый APK без движков, а `assembleRelease`
остановится с ошибкой.

### Релизный APK

`versionCode` вычисляется из версии: `0.9.0-beta.1` — 90001, `0.9.0` — 90099. Без ключа APK остаётся неподписанным:
именно такой файл CI собирает и проверяет в PR.

Подписывает APK только [workflow релиза](../.github/workflows/offline.yml). Ключ мейнтейнер создаёт на своём компьютере:

```bash
keytool -genkeypair -storetype PKCS12 -keystore bydlo-release.p12 -alias bydlo \
  -keyalg RSA -keysize 4096 -validity 10000
```

и добавляет в секреты GitHub Actions:

| Секрет | Значение |
|---|---|
| `BYDLO_ANDROID_KEYSTORE` | файл `bydlo-release.p12` в Base64 |
| `BYDLO_ANDROID_KEYSTORE_PASSWORD` | пароль хранилища |
| `BYDLO_ANDROID_KEY_ALIAS` | `bydlo` |

Без секретов релиз останавливается. **Храните копию ключа и пароль вне GitHub.** С другим ключом Android не обновит
установленное приложение: его придётся удалить вместе с профилями.

## Значки

Исходный знак — [bydlo.svg](../ui/assets/bydlo.svg), готовые файлы лежат рядом. После изменения SVG обновите их
в окружении разработки:

```bash
python -m pip install --target .tmp/brand-deps resvg-py==0.5.0
PYTHONPATH=.tmp/brand-deps python scripts/icons.py
```

`bydlo-256.png` используется в окне и на панели задач Windows и Linux, `bydlo.ico` встраивается в EXE, `bydlo.icns` —
в приложение для macOS. Чёрный вариант `tray-black.png` macOS в трее перекрашивает сама.

## CI

[`rust.yml`](../.github/workflows/rust.yml) запускается на каждый PR и push в `main`:

| Проверка | Что делает |
|---|---|
| `Rust (ubuntu-latest)`, `Rust (windows-latest)` | `fmt`, `clippy`, тесты и самопроверка хуков; в Linux — ещё и ссылки в документации |
| `Rust (macOS cross-check)` | `clippy` для macOS на Linux, без тестов |
| `Android (Mock APK)` | `clippy` для целей Android, сборка движков и всех APK без запуска |
| `cargo deny` | уязвимости, лицензии и источники зависимостей по [`deny.toml`](../deny.toml) |

Тесты на настоящем Mac идут ночью и вручную (`gh workflow run rust.yml`): очередь раннеров macOS слишком долгая для PR.
Фильтров по путям нет, поэтому проверки отчитываются и в PR с одной документацией.

Остальные workflow:

| Workflow | Назначение |
|---|---|
| [`e2e.yml`](../.github/workflows/e2e.yml) | [подключения через настоящие движки](TESTING.md#проверки-подключений-в-ci-581-adr-0008) |
| [`fuzz.yml`](../.github/workflows/fuzz.yml) | [фаззинг импорта](TESTING.md#фаззинг-импорта-760) |
| [`nix.yml`](../.github/workflows/nix.yml) | пакет Nix на x86_64 и aarch64 |
| [`components.yml`](../.github/workflows/components.yml) | доступность архивов движков |
| [`amneziawg-go.yml`](../.github/workflows/amneziawg-go.yml), [`openvpn.yml`](../.github/workflows/openvpn.yml), [`android-engines.yml`](../.github/workflows/android-engines.yml) | сборка движков из исходников |
| [`offline.yml`](../.github/workflows/offline.yml) | [релиз](#релизы) |

Сторонние действия закреплены полными SHA коммитов. Обновления Cargo и GitHub Actions раз в неделю предлагает Dependabot.

### Слияние и обязательные проверки

Ruleset ветки `main` требует `Rust (ubuntu-latest)`, `Rust (windows-latest)`, `Rust (macOS cross-check)` и `cargo deny`.
Те же проверки на ARM64 (`ubuntu-24.04-arm`, `windows-11-arm`) идут в каждом PR, но слияние не блокируют.
Если переименовать задачи в `rust.yml`, обновите и этот список в настройках репозитория. Правила слияния —
в [GIT-WORKFLOW.md](GIT-WORKFLOW.md).

## Релизы

Релиз запускает тег `v0.9.0-beta.N` или `v0.9.0` на коммите из `main`. Workflow
[Desktop archives](../.github/workflows/offline.yml):

1. проверяет тег и доступность архивов движков;
2. собирает AmneziaWG, OpenVPN с OpenSSL (Linux и Apple Silicon) и сверяет SHA-256 с
   [lock-файлом](../components/components.lock.json);
3. собирает архив для каждой платформы, из него — установщики и пакеты, а отдельно — APK;
4. ставит пакеты Linux в контейнеры Debian, Ubuntu, Fedora, openSUSE и Arch, проверяет файлы и удаляет их; собирает
   из архива пакет NixOS;
5. считает `SHA256SUMS`, публикует аттестацию сборки (Sigstore) и создаёт черновик релиза.

Мейнтейнер проверяет черновик и публикует его вручную. Ручной запуск workflow сохраняет только артефакты GitHub Actions.

| Платформа | Файлы |
|---|---|
| Windows x64 и ARM64 | `bydlo-<версия>-windows-{x86_64,aarch64}.tar.gz`, `…-setup.exe` |
| Linux x86_64 и ARM64 | `bydlo-<версия>-linux-{x86_64,aarch64}.tar.gz`, `.deb`, `.rpm`, `.AppImage`, только для x86_64 — `.pkg.tar.zst` |
| macOS Apple Silicon | `bydlo-<версия>-macos-aarch64.tar.gz`, `.zip` с установщиком `.pkg` |
| Android | `bydlo-<версия>-android-arm64-v8a.apk` |

В архиве — приложение, helper, [движки](COMPONENTS.md) в `components/`, их исходники в `sources/` и лицензии. Распаковка
службу не устанавливает. Файлы для Windows, Linux и macOS не подписаны, о проверке и предупреждениях системы —
в [VERIFY.md](VERIFY.md).

### Установщик Windows

[`scripts/bydlo.iss`](../scripts/bydlo.iss) собирает установщик Inno Setup из распакованного архива.

- BYDLO ставится в `Program Files\BYDLO` с правами администратора: из каталога, доступного пользователю на запись,
  helper не работает.
- Задача «Установить службу BYDLO Helper» включена по умолчанию. Владельцем службы становится пользователь, который
  запустил установщик, а не администратор, чей пароль запросил UAC. Без службы работает режим «Прокси».
- При обновлении старая служба удаляется и ставится новая. При удалении программы служба откатывает свои изменения сети.
- Данные пользователя не удаляются.

### Пакеты Linux

[`scripts/linux/package.sh`](../scripts/linux/package.sh) собирает `.deb`, `.rpm`, пакет Arch и AppImage.

- Программы и движки лежат в `/usr/lib/bydlo`, ссылки — в `/usr/bin`, лицензии и исходники — в `/usr/share/doc/bydlo`.
- Пакет не включает службу, потому что не знает её владельца. [Включите её командой](DESKTOP.md#установка-helper-на-linux).
  При обновлении пакета служба перезапускается, при удалении снимается. Службу из другого каталога пакет не трогает.
- Пакеты собираются на Ubuntu 24.04 (glibc 2.39), поэтому для более старых систем не подходят.
- Пакет Arch делает [`PKGBUILD`](../scripts/linux/PKGBUILD) из `.deb` того же релиза. Готовый `PKGBUILD` для AUR лежит
  в артефакте `aur`, публикуют его вручную.
- AppImage ставит службу [по кнопке](DESKTOP.md#служба-helper-из-appimage) в `/opt/bydlo-helper`
  ([ADR-0004](ARCHITECTURE.md#linux)).

Репозитория apt для 0.9 нет.

### Пакет NixOS

[`nix/release.nix`](../nix/release.nix) берёт архив Linux x86_64 из релиза и только исправляет пути к библиотекам. Версию
и SHA-256 задаёт [`nix/release.json`](../nix/release.json). Сразу после публикации релиза обновите его в `main` через PR:

```json
{
  "version": "0.9.0-beta.1",
  "sha256": "<строка для bydlo-0.9.0-beta.1-linux-x86_64.tar.gz из SHA256SUMS>"
}
```

С `null` пакет собирается из исходников.

### Установщик macOS

[`scripts/macos/package.sh`](../scripts/macos/package.sh) собирает `.pkg` из распакованного архива.

- `BYDLO.app` ставится в `/Applications`, helper, движки и лицензии — в `/Library/Application Support/BYDLO`. Приложение
  берёт движки оттуда, поэтому скопировать на другой Mac один `BYDLO.app` нельзя.
- Пункт «Служба BYDLO Helper» включён по умолчанию. Владельцем службы становится пользователь, который вошёл в систему.
- Перед заменой файлов прежняя служба удаляется и возвращает системный прокси. Если это не удалось, установка
  останавливается.
- Подпись только ad-hoc, её требует Apple Silicon.
- В релиз идёт `.zip`: `.pkg`, инструкция `START-HERE.html` и скрипт `open-bydlo.sh` из
  [`scripts/macos/guide`](../scripts/macos/guide). Те же два файла есть в архиве `.tar.gz`. При сборке CI помечает копию
  `.pkg` карантином и проверяет, что скрипт его снимает; установщик при этом не запускается.
- Как удалить BYDLO — в [DESKTOP.md](DESKTOP.md#установка-helper-на-macos).
