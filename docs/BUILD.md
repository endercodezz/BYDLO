# Сборка BYDLO

Здесь описана сборка 0.9 из ветки `main`. Сборка и релизы 0.4.x — в
[`docs/BUILD.md` ветки `legacy/0.4`](https://github.com/endercodezz/BYDLO/blob/legacy/0.4/docs/BUILD.md).

## Android · тестовая сборка

Проект `apps/bydlo-android` собирает отдельное приложение `org.bydlo.preview` для
Android 8.0 и новее (API 26). В одном отладочном APK находятся библиотеки для
`arm64-v8a` и `x86_64`. Есть два тестовых варианта, оба с отладочной подписью:

- `debug` — Mock Mode: общий экран Slint и имитация подключения через `MockEngine`. Приложение само включает
  `BYDLO_SAFE_DEV` и `BYDLO_MOCK`, разрешения на доступ к сети нет.
- `device` — настоящие подключения через `VpnService` и sing-box для ручной проверки мейнтейнером по
  [TESTING.md](TESTING.md#android-vpn-через-sing-box-677). Нужна библиотека движков. CI собирает этот вариант
  и сохраняет APK как артефакт `bydlo-android-device`, но никогда не запускает.

В обеих тестовых сборках доступны [импорт профилей и перенос в файле `.bydlo`](IMPORT-AND-DATA.md#перенос-между-устройствами-файл-bydlo-700).
Профили сохраняются в закрытом каталоге приложения, ключ хранилища секретов защищён Android Keystore.
В Mock-режиме данные тоже сохраняются.

Третий вариант, `release`, описан в разделе [«Релизный APK»](#релизный-apk).

Движки собираются отдельно, на Linux с тем же NDK ([ADR-0016](adr/0016-android-go-engines.md)):

```bash
python3 components/android-engines/build.py .tmp/android-engines
export BYDLO_ANDROID_ENGINES="$PWD/.tmp/android-engines/jniLibs"
```

Скрипт сам скачивает закреплённый Go. Если `BYDLO_ANDROID_ENGINES` задан, Gradle кладёт библиотеку в APK.
Без неё APK собирается, но движков в нём нет. В Mock Mode библиотека не загружается.

Понадобятся JDK 17 или 21, Gradle 9.1.0, Android SDK с платформой 36,
Build Tools 36.0.0 и NDK 28.2.13676358. Укажите корень SDK в `ANDROID_HOME`,
корень JDK в `JAVA_HOME`. В SDK Manager выберите нужные версии компонентов.
В rustup для версии из `rust-toolchain.toml` нужны цели
`aarch64-linux-android` и `x86_64-linux-android`.

Из корня репозитория в Bash выполните

```bash
source scripts/env.sh
export BYDLO_MOCK=1
export GRADLE_USER_HOME="$PWD/.tmp/gradle-home"
gradle -p apps/bydlo-android assembleDebug
```

В PowerShell выполните

```powershell
. ./scripts/env.ps1
$env:BYDLO_MOCK = '1'
$env:GRADLE_USER_HOME = "$PWD/.tmp/gradle-home"
gradle -p apps/bydlo-android assembleDebug
```

Gradle вызывает Cargo для обеих архитектур и кладёт APK в
`apps/bydlo-android/build/outputs/apk/debug/`. Вариант `device` собирает задача `assembleDevice`. Для первой сборки нужен доступ
к репозиториям Gradle, Google Maven, Maven Central, crates.io и релизам Skia.
Тест интерфейса на компьютере запускается в том же окружении командой
`cargo test --locked -p bydlo-android --lib`. Он не требует SDK или эмулятора.

### Релизный APK

Вариант `release` — приложение `org.bydlo.android` только для `arm64-v8a`, без отладки и Mock Mode, с Rust
в профиле `release`. Оно устанавливается рядом с тестовой сборкой. Задача `assembleRelease` требует библиотеку
движков. Без ключа APK получается неподписанным, отладочная подпись не подставляется. В PR CI собирает
и проверяет именно такой файл.

`versionCode` считается из версии: `0.9.0-beta.1` — 90001, `0.9.0` — 90099.

Подписывает APK только [workflow релиза](../.github/workflows/offline.yml) по тегу. Ключ создаёт мейнтейнер
на своём компьютере:

```bash
keytool -genkeypair -storetype PKCS12 -keystore bydlo-release.p12 -alias bydlo \
  -keyalg RSA -keysize 4096 -validity 10000
```

Затем в настройках репозитория добавляются секреты GitHub Actions:

| Секрет | Значение |
|---|---|
| `BYDLO_ANDROID_KEYSTORE` | файл `bydlo-release.p12` в base64 |
| `BYDLO_ANDROID_KEYSTORE_PASSWORD` | пароль хранилища |
| `BYDLO_ANDROID_KEY_ALIAS` | `bydlo` |

Без секретов релиз по тегу останавливается с ошибкой. Храните копию ключа и пароль вне GitHub: с другим ключом
Android не обновит установленное приложение, и пользователям придётся его удалить вместе с профилями.

## Требования

- [rustup](https://rustup.rs). Версия Rust закреплена в `rust-toolchain.toml`; rustup установит её сам
  при первой команде `cargo`.
- Git. Bash (на Windows — Git Bash) для скриптов `*.sh` или PowerShell для скриптов `*.ps1`.

### Ubuntu 24.04

Установите пакеты для сборки и запуска интерфейса:

```bash
sudo apt update
sudo apt install build-essential pkg-config libfontconfig1-dev libxkbcommon-dev libxkbcommon-x11-0
```

Команда `pkg-config --modversion fontconfig xkbcommon` проверяет библиотеки для сборки.
При запуске окна, в том числе с `--mock`, Slint загружает `libxkbcommon-x11.so.0`
из пакета `libxkbcommon-x11-0`. Одного `libxkbcommon-dev` для этого недостаточно.

## Значки приложения

Единственный исходник знака — [bydlo.svg](../ui/assets/bydlo.svg). Готовые значки
хранятся рядом с ним. Обычная сборка не требует Python. Для обновления значков
после изменения SVG выполните из корня проекта в окружении разработки:

```bash
python -m pip install --target .tmp/brand-deps resvg-py==0.5.0
PYTHONPATH=.tmp/brand-deps python scripts/icons.py
```

Для окна и панелей Windows и Linux используется контрастный `bydlo-256.png`.
В интерфейсе и README цвет знака зависит от темы. В трее macOS система сама
окрашивает маску `tray-black.png`. Сборка на Windows встраивает `bydlo.ico`
в EXE через компилятор ресурсов Windows SDK. Для упаковки приложения на macOS
подготовлен `bydlo.icns`.

## Сборка и проверка

```bash
source scripts/env.sh        # PowerShell: . ./scripts/env.ps1
./scripts/check.sh           # PowerShell: ./scripts/check.ps1
```

`scripts/env.*` действуют только на текущую оболочку: временные файлы, кэш cargo (`CARGO_HOME`) и данные
приложения (`BYDLO_DATA_DIR`) лежат в `.tmp/`, а `BYDLO_SAFE_DEV=1` запрещает реальные движки и привилегированные
операции. `check.*` выполняет:

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

(`check.sh` дополнительно запускает самопроверку хуков агентов.) Сборочные файлы — в `target/`.

Структура workspace описана в [ADR-0001](adr/0001-rust-workspace.md).
`cargo run -p bydlo -- --mock` открывает [интерфейс Slint](DESKTOP.md) с двумя демонстрационными профилями. Политика безопасности `bydlo_runtime::safety`
отказывает в запуске реальных движков и привилегированных операциях при `BYDLO_SAFE_DEV=1` и в Mock-режиме
(`--mock`, `BYDLO_MOCK=1`).

## Обычный запуск с реальными движками

Только для мейнтейнера и только на машине, где потеря связи не страшна: без `scripts/env.*`, без `--mock`,
без `BYDLO_MOCK` и `BYDLO_SAFE_DEV`. Порядок проверки — в
[TESTING.md](TESTING.md#ручной-чек-лист-релиза). Нейросетевые агенты этот сценарий не выполняют (см. `AGENTS.md`).

## NixOS

Flake в корне собирает пакет: `nix build` (или `nix build .#bydlo`), проверка — `nix flake check`.
В `nix develop` доступны закреплённый Rust и библиотеки Slint, включены `BYDLO_SAFE_DEV` и `BYDLO_MOCK`.
Для доступа к пакету как `pkgs.bydlo` добавьте `bydlo.overlays.default` в список `nixpkgs.overlays`.
Модуль, DNS и обновление описаны в [NIXOS.md](NIXOS.md). В CI [`nix.yml`](../.github/workflows/nix.yml)
собирает пакет и проверяет расположение и SHA-256 архивов на обеих архитектурах без запуска helper и движков.

## CI

`.github/workflows/rust.yml` на каждый PR и push в `main`:

- `Rust (ubuntu-latest)`, `Rust (windows-latest)` — самопроверка хуков, `fmt`, `clippy`, тесты;
  кэш сборки — `Swatinem/rust-cache`;
- `Rust (macOS cross-check)` — `clippy` для `aarch64-apple-darwin` на Linux, без запуска тестов. macOS-раннеры
  GitHub часто стоят в очереди, поэтому PR их не ждёт. `ring` собирается clang в собственном режиме без
  системных заголовков; вместо SDK Apple подставляется одна заглушка `TargetConditionals.h`;
- `Rust (macos-latest)` с тестами — только ночью и вручную (`gh workflow run rust.yml`): очередь macOS-раннеров
  бывает долгой, поэтому ни PR, ни push в `main` её не ждут;
- `cargo deny` — уязвимости (RustSec), лицензии, запрещённые крейты и источники по [`deny.toml`](../deny.toml).

Фильтров по путям нет, поэтому проверки отчитываются и в PR только с документацией. Сторонние действия закреплены
полными SHA коммитов; комментарий рядом указывает тег. Dependabot еженедельно предлагает обновления Cargo
и GitHub Actions. Установщики собираются только в workflow релиза (#576).

### Слияние и обязательные проверки

PR сливают вручную или через GitHub auto-merge (см. [GIT-WORKFLOW.md](GIT-WORKFLOW.md)).
В ruleset `main` правило **Require status checks to pass** с источником GitHub Actions требует проверки
`Rust (ubuntu-latest)`, `Rust (windows-latest)`, `Rust (macOS cross-check)` и `cargo deny`. Если переименовать задачи
в `rust.yml`, обновите и этот список. Настройка репозитория **Automatically delete head branches** удаляет
рабочие ветки после merge.

## Воспроизводимость

`Cargo.lock` и `rust-toolchain.toml` хранятся в репозитории, CI собирает с `--locked`. Новая зависимость
добавляется только с обоснованием в PR и проходит `cargo deny`.

## Релизы

Релизы — теги на `main`: `v0.9.0-beta.N`, затем `v0.9.0` ([ADR-0007](adr/0007-git-and-review.md)).
[Desktop archives](../.github/workflows/offline.yml) проверяет формат тега и принадлежность коммита
истории основной ветки. Перед сборкой [Component URLs](../.github/workflows/components.yml)
отправляет HEAD-запрос на каждый URL загрузки из `components.lock.json` и `components/amneziawg-go/pins.json`
и останавливает релиз, если файл не опубликован или его размер не совпадает с lock-файлом. Тот же workflow
запускается раз в неделю и в PR, которые меняют lock-файл; локально — `python3 scripts/check-component-urls.py`.

Компоненты с полем `build` не публикуются отдельно. Их URL задаёт имя архива. CI проверяет
исходные материалы и сверяет результат сборки с SHA-256 в lock-файле.

- Задача `amneziawg` собирает архивы из закреплённых исходников и Wintun для Windows
  (`components/amneziawg-go/build.py --check`). [Обновление компонента](COMPONENTS.md#обновление-amneziawg-на-десктопе)
  требует повторной проверки воспроизводимости.
- На Apple Silicon [скрипт сборки](../components/openvpn/build.sh) собирает OpenVPN и OpenSSL
  перед упаковкой macOS. На Linux OpenVPN поставляет дистрибутив.

Для Windows, Linux и macOS собирается по одному архиву на архитектуре раннера
([ADR-0013](adr/0013-bundled-engines.md)), а из него — установщики и пакеты той же платформы:

| Платформа | Файлы рядом с архивом |
|---|---|
| Windows x64 | `bydlo-<версия>-windows-x86_64-setup.exe` |
| Linux x86_64 | `bydlo-<версия>-linux-x86_64` с расширениями `.deb`, `.rpm`, `.pkg.tar.zst` и `.AppImage` |
| macOS Apple Silicon | `bydlo-<версия>-macos-aarch64.pkg` |
| Android, отдельно от архивов | `bydlo-<версия>-android-arm64-v8a.apk` ([подпись](#релизный-apk)) |

Файл `SHA256SUMS` содержит суммы всех архивов, установщиков, пакетов и APK. После проверки CI создаёт черновик
релиза с этими файлами и суммами. Мейнтейнер проверяет его и публикует вручную.
Тот же job публикует аттестацию сборки (Sigstore, `actions/attest-build-provenance`) для каждого архива,
установщика, пакета и `SHA256SUMS`; права `id-token: write` и `attestations: write` есть только у него. Описание черновика
содержит команды проверки:

```bash
gh attestation verify bydlo-<версия>-linux-x86_64.tar.gz --repo endercodezz/BYDLO
sha256sum --check --ignore-missing SHA256SUMS
```

Сборки для десктопа не подписаны (нет Authenticode и Apple Developer ID). Что видит пользователь при первом запуске
и как проверить архив — в [VERIFY.md](VERIFY.md).
Ручной запуск workflow сохраняет только артефакты GitHub Actions.

Файлы `bydlo-<версия>-<ОС>-<архитектура>.tar.gz` содержат приложение, helper и [компоненты](COMPONENTS.md) платформы
в `components/`, их исходники в `sources/`, лицензии и уведомления.
Распаковка не устанавливает службу. Отдельного варианта без движков нет.

### Установщик Windows

[`scripts/bydlo.iss`](../scripts/bydlo.iss) — сценарий Inno Setup, который на Windows-раннере собирает установщик
из распакованного архива: те же файлы, без загрузок при установке.

- Установка для всех пользователей в `Program Files\BYDLO` с правами администратора: helper отказывается
  работать из каталога, доступного пользователю на запись.
- Ярлык в меню «Пуск», по выбору — на рабочем столе. Язык мастера — русский или английский.
- Задача «Установить службу BYDLO Helper» (включена по умолчанию) вызывает
  `bydlo-helper install --owner <SID>`. SID берётся у пользователя, запустившего установщик, а не у учётной
  записи администратора, которую мог подставить UAC. Если служба не установилась, BYDLO работает в режиме
  «Прокси».
- Обновление поверх прежней версии сначала удаляет службу, затем ставит новую; старые архивы компонентов
  удаляются. Удаление программы вызывает `bydlo-helper uninstall` — служба останавливается и откатывает
  свои сетевые изменения.
- Данные пользователя (`%LOCALAPPDATA%`, хранилище секретов) установщик не трогает и при удалении не стирает.

### Пакеты Linux

[`scripts/linux/package.sh`](../scripts/linux/package.sh) собирает четыре пакета из распакованного архива.

- **`.deb`, `.rpm` и пакет Arch.** Программы и `components/` лежат в `/usr/lib/bydlo`, ссылки `bydlo`
  и `bydlo-helper` — в `/usr/bin`, лицензии и исходники движков — в `/usr/share/doc/bydlo`.
  Каталог принадлежит root, поэтому helper из него запускается.
- **Службу helper пакет сам не включает:** её владелец (UID) известен только пользователю. Команда —
  `sudo bydlo-helper install --owner "$(id -u)"`. При обновлении пакета работающая служба перезапускается, при удалении
  снимается. Службу, установленную из другого каталога (например, `/opt/bydlo`), пакет не трогает.
- **Зависимости.** Версию glibc для `.deb` определяет `dpkg-shlibdeps`, для `.rpm` — `rpmbuild`. Сборка идёт
  на `ubuntu-24.04` (glibc 2.39), поэтому системы старше Ubuntu 24.04 и Debian 13 пакет не примут.
- **Arch.** [`PKGBUILD`](../scripts/linux/PKGBUILD) перекладывает файлы из `.deb` того же релиза.
  `makepkg` работает в контейнере без сети. Заполненный `PKGBUILD` для AUR сохраняется в артефакте `aur`
  и публикуется в AUR вручную.
- **AppImage** содержит те же файлы, что и пакеты. Службу helper приложение ставит по кнопке: копирует её
  в `/opt/bydlo-helper` через `pkexec` ([ADR-0004](adr/0004-privileges.md#дополнение-appimage-690)).
  Runtime закреплён по SHA-256. Автозапуск записывает путь к самому файлу `.AppImage`.

Задача `linux-packages` ставит пакеты в одноразовые контейнеры Debian, Ubuntu, Fedora, openSUSE и Arch, проверяет
зависимости, права и загрузку программ и удаляет их. Движки и служба при этом не запускаются.
Пакеты и репозитории не подписаны, отдельного apt-репозитория для 0.9 нет. Пакет Nix описан в [NIXOS.md](NIXOS.md).

### Установщик macOS

[`scripts/macos/package.sh`](../scripts/macos/package.sh) собирает `.pkg` из распакованного архива.

- `BYDLO.app` устанавливается в `/Applications`. Helper, `components/`, лицензии и исходники — в
  `/Library/Application Support/BYDLO`, который принадлежит root. Приложение берёт движки оттуда же, поэтому
  перенос одного `BYDLO.app` на другой Mac не работает.
- Пункт «Служба BYDLO Helper» (включён по умолчанию) вызывает `bydlo-helper install --owner <UID>` для пользователя,
  который вошёл в систему. Если служба не установилась, BYDLO работает в режиме «Прокси».
- Перед заменой файлов прежняя служба удаляется и возвращает системный прокси. Если это не удалось, установка
  останавливается.
- Подпись только ad-hoc: её требует Apple Silicon. Сертификата Developer ID и нотаризации нет.
- Удаление описано в [DESKTOP.md](DESKTOP.md#установка-helper-на-macos).
