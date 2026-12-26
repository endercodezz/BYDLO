# BYDLO на NixOS

Flake в корне репозитория содержит пакет BYDLO 0.9 с helper для `x86_64-linux` и `aarch64-linux` и модуль NixOS.

- **x86_64** — готовый архив из релиза, ничего не компилируется. До публикации первой beta архива нет, поэтому пока
  пакет собирается из исходников.
- **aarch64** — сборка из исходников: архива для этой архитектуры в релизах нет.

Собрать из исходников на любой архитектуре — пакет `bydlo-source`. Он соответствует текущему `main`, а не релизу.

Пакет 0.4 — в ветке `legacy/0.4`, его модуль называется так же: `programs.bydlo`.

## Проверка обратного пути

Строгая проверка в брандмауэре может отбрасывать ответы VPN-сервера. Для режима «Всё устройство»
проверьте значение `networking.firewall.checkReversePath` в конфигурации NixOS. Совместимое значение
`"loose"` проверяет наличие маршрута к источнику без требования совпадения интерфейса. Это изменение
системной политики для всей машины. Модуль не применяет его автоматически. Если нужна строгая
проверка, используйте режим «Прокси» для совместимых профилей.

Правило брандмауэра действует отдельно от параметра ядра `rp_filter`. Helper проверяет только
[параметр ядра](COMPATIBILITY.md#linux) перед запуском. На NixOS также проверьте брандмауэр вручную.

## Запуск без установки

```bash
nix run github:endercodezz/BYDLO
```

Так работает режим «Прокси». Для режима «Всё устройство» нужен helper, его ставит модуль.

## Модуль NixOS

```nix
# flake.nix системы
{
  inputs.bydlo.url = "github:endercodezz/BYDLO";

  outputs = { nixpkgs, bydlo, ... }: {
    nixosConfigurations.my-pc = nixpkgs.lib.nixosSystem {
      system = "x86_64-linux";
      modules = [
        bydlo.nixosModules.default
        {
          programs.bydlo = {
            enable = true;
            helper.enable = true;   # режим «Всё устройство» (TUN, маршруты, DNS)
            helper.owner = "alice"; # единственный пользователь, которому доступен helper
          };
        }
      ];
    };
  };
}
```

| Опция | По умолчанию | Назначение |
|---|---|---|
| `programs.bydlo.enable` | `false` | Ставит приложение, ярлык и иконки |
| `programs.bydlo.package` | пакет из flake | Свой вариант пакета |
| `programs.bydlo.helper.enable` | `false` | Служба `bydlo-helper.service` от root ([ADR-0004](adr/0004-privileges.md)) |
| `programs.bydlo.helper.owner` | — | Имя пользователя из `users.users`, не `root` |

Запускайте BYDLO от имени владельца helper, без `sudo`. Если его UID не задан в `users.users.<имя>.uid`, служба
определит его при старте.

Команды `bydlo-helper install` и `uninstall` в NixOS ничего не меняют: `/etc` собирается из конфигурации. Чтобы удалить
службу, выключите `helper.enable` и выполните `nixos-rebuild switch`.

## Что внутри пакета

- `bin/bydlo` — ссылка на приложение в `libexec/bydlo/`, там же лежит `bydlo-helper`.
- `libexec/bydlo/components/` — архивы движков для приложения и helper.
- `libexec/bydlo/openvpn-path` — путь к OpenVPN из nixpkgs для helper.
- Ярлык `bydlo.desktop` и иконки.

Helper запускается, только если его файл и все каталоги над ним принадлежат root и закрыты для записи. Для `/nix/store`,
куда может писать группа `nixbld`, сделано исключение: sticky-бит не даёт ей менять чужие файлы.

## DNS в режиме «Всё устройство»

**Включите systemd-resolved:** `services.resolved.enable = true`. Тогда helper задаёт DNS только своему интерфейсу
и ничего не пишет в `/etc`.

По умолчанию в NixOS `/etc/resolv.conf` создаёт openresolv. Helper заменит файл на время сеанса и потом вернёт прежний.
Но при смене сети или продлении аренды NetworkManager и dhcpcd перезапишут его, и запросы DNS могут пойти мимо VPN.
Если `/etc/resolv.conf` — ссылка на другой менеджер, helper его не меняет, а BYDLO предупреждает об этом.

## Компоненты и данные

Приложение проверяет архивы движков и распаковывает их в [каталог данных](IMPORT-AND-DATA.md#локальные-файлы), helper —
в `/var/lib/bydlo-helper`. В `/nix/store` ничего не пишется.

## Обновление

Если вход flake называется `bydlo`, выполните в каталоге конфигурации системы `nix flake update bydlo`, затем
`nixos-rebuild switch`. Для `nix run` укажите ревизию или добавьте `--refresh`.

## Ограничения

- Автозапуск использует постоянную ссылку на `bydlo` в профиле системы или пользователя. С `nix run` такой ссылки нет,
  и запись хранит путь в `/nix/store`: после сборки мусора она перестанет работать до следующего запуска BYDLO.
- Для Zapret добавьте `pkgs.nftables` в `environment.systemPackages`.
- CI только собирает пакеты и проверяет их файлы. Helper и движки на NixOS ещё не проверены вручную.
- Остальные требования — в [матрице совместимости](COMPATIBILITY.md#требования-linux).
