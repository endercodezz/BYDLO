# Движки и компоненты

Движки входят в релиз BYDLO, отдельно скачивать их не нужно ([ADR-0013](ARCHITECTURE.md#adr-0013-движки-в-комплекте)). В NixOS
OpenVPN берётся из `pkgs.openvpn`.

| Платформа | Компоненты |
|---|---|
| Windows | sing-box, Xray, AmneziaWG, OpenVPN; на x64 также zapret2 и стратегии Flowseal |
| Linux | sing-box, Xray, AmneziaWG, OpenVPN с OpenSSL, zapret2 |
| macOS | sing-box, Xray; на Apple Silicon также AmneziaWG, OpenVPN с OpenSSL и tpws |
| Android | sing-box (в том числе для OpenVPN), Xray и AmneziaWG одной библиотекой ([ADR-0016](ARCHITECTURE.md#adr-0016-одна-библиотека-движков-на-android)) |

Версии и лицензии видны в «Настройки → Компоненты», из командной строки — `bydlo component sing-box`
или `bydlo component xray`. Обновляются движки только вместе с BYDLO.

[Свой файл sing-box или Xray](DESKTOP.md#свои-файлы-движков) можно выбрать для режима «Прокси».

## Проверка и распаковка

Архивы движков лежат в каталоге `components/`: рядом с приложением, а в macOS после установки `.pkg` —
в `/Library/Application Support/BYDLO`.

Перед первым запуском BYDLO или helper сверяет размер и SHA-256 архива с [каталогом](../components/components.lock.json),
встроенным в программу, и распаковывает его. Подменить движок, исправив каталог на диске, нельзя. Если файл движка
пропал, архив проверяется и распаковывается снова.

- «Встроенный компонент не совпадает с контрольной суммой» — архив повреждён или подменён. Переустановите BYDLO.
- «Нет в этой сборке» — архива нет, например в сборке разработчика.

## Для разработчиков

`components::Package::bundled` в `bydlo-runtime` возвращает распакованный движок. Файлы извлекаются по точным именам
в `components/<движок>/<SHA-256>/` каталога данных, готовый каталог появляется одним переименованием.

В режиме «Прокси» приложение проверяет версию движка, передаёт конфигурацию через stdin и ждёт ответа локального SOCKS5.
Состояние `Running` не означает, что есть доступ в интернет. Процессы останавливаются вместе с потомками: через Job Object
в Windows и группу процессов в Unix.

### Сборка архива релиза

`scripts/release.py` скачивает архивы движков и исходники по URL и SHA-256 из lock-файла, затем пример `offline`
собирает из них архив:

```bash
cargo run --locked --release -p bydlo-runtime --example offline -- <приложение> .tmp/inputs artifacts
```

Существующий файл он не перезаписывает и движки не запускает. Весь процесс — в [BUILD.md](BUILD.md#релизы).

### Обновление AmneziaWG на десктопе

Архивы воспроизводимо собирает [build.py](../components/amneziawg-go/build.py), а workflow
[amneziawg-go](../.github/workflows/amneziawg-go.yml) сверяет их с lock-файлом.

1. Укажите в [pins.json](../components/amneziawg-go/pins.json) коммит upstream, SHA-256 исходников и версию Go.
2. Проверьте в исходниках имя модуля и переменную `ipc.socketDirectory`. Для macOS сборка задаёт в ней
   `/private/var/run/bydlo-awg`, чтобы не занять сокет другого AmneziaWG.
3. Проверьте обработку
   [`WG_TUN_NAME_FILE`](https://github.com/amnezia-vpn/amneziawg-go/blob/08fe3d33bbb116be09a6183d02609311b8b0c9e8/tun/tun_darwin.go)
   и [путь UAPI](https://github.com/amnezia-vpn/amneziawg-go/blob/08fe3d33bbb116be09a6183d02609311b8b0c9e8/ipc/uapi_unix.go).
4. Перенесите из лога сборки в lock-файл имена, размеры и SHA-256 архивов, версию и данные исходников.
5. Убедитесь, что повторный запуск с `--check` проходит, затем проверьте `Desktop archives`.
6. Обновите [`THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md).

### Обновление ByeDPI на Android

1. Укажите в [pins.json](../components/android-engines/pins.json) версию, коммит и SHA-256 исходников.
2. Сравните `Makefile` и `main.c` с [build.py](../components/android-engines/build.py) и
   [bydlo.c](../components/android-engines/byedpi/bydlo.c): список файлов, вызов `run` и глобальное состояние.
3. Дождитесь `Android engines` и `e2e ByeDPI (Linux)`, затем обновите [`THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md).
