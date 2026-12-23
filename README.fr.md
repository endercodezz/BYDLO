<p align="center"><a href="README.md">Русский</a> · <a href="README.en.md">English</a> · <a href="README.fr.md">Français</a></p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="ui/assets/tray-white.png">
    <img src="ui/assets/tray-black.png" width="96" alt="Logo de BYDLO">
  </picture>
</p>

<h1 align="center">BYDLO</h1>
<p align="center"><b>B</b>ypass <b>Y</b>our <b>D</b>igital <b>L</b>imitations <b>O</b>nline<br>
<i>Une seule application. Tous les protocoles.</i></p>

BYDLO est un client libre et gratuit pour les VPN, les proxys et le contournement des blocages. Une seule fenêtre pilote
des moteurs éprouvés (sing-box, Xray-core, AmneziaWG et OpenVPN), ainsi que
[Zapret](https://github.com/Flowseal/zapret-discord-youtube) et
[tg-ws-proxy](https://github.com/Flowseal/tg-ws-proxy).

## État du projet

> **BYDLO 0.9, une nouvelle version en Rust, est en développement sur la branche `main`. Elle n’est pas encore utilisable.**
> La version à utiliser est la **0.4.4** : [téléchargez-la](https://github.com/endercodezz/BYDLO/releases)
> ou consultez son code et sa documentation, en russe, sur la branche [`legacy/0.4`](https://github.com/endercodezz/BYDLO/tree/legacy/0.4).

La version 0.9 est entièrement réécrite et propose volontairement moins de fonctionnalités :

- **Trois onglets** : VPN, Outils et Paramètres.
- **Vie privée** : aucune télémétrie, aucune requête en arrière-plan par défaut, un journal de toutes les requêtes
  externes, des clés et des mots de passe chiffrés.
- **Moteurs inclus** : BYDLO ne télécharge rien de plus et vérifie la somme SHA-256 de chaque moteur avant sa première
  exécution ([ADR-0013](docs/adr/0013-bundled-engines.md)).
- **Windows, Linux, macOS et Android** ([ce qui fonctionne sur chaque système](docs/COMPATIBILITY.md)).

Les fonctionnalités prévues sont en place, il reste les tests manuels. Une bêta publique `0.9.0-beta` suivra, puis la
version `0.9.0` après une semaine sans anomalie critique. Voir la [feuille de route](docs/ROADMAP.md).

L’interface est disponible en russe et en anglais. Il n’existe pas encore d’interface en français.
Ces captures de la version 0.9 en développement montrent l’interface anglaise en mode simulation (Mock),
avec des profils fictifs.

<p align="center">
  <img src="docs/images/en/desktop-6.png" width="265" alt="Onglet VPN en thème sombre avec une connexion simulée active et deux profils fictifs">
  <img src="docs/images/en/desktop-7.png" width="265" alt="Onglet Tools en thème clair avec TgWsProxy et la simulation de Zapret">
  <img src="docs/images/en/desktop-8.png" width="265" alt="Onglet Settings en thème clair avec la langue, le thème et la couleur d’accentuation">
</p>

### Si vous utilisez la version 0.4

Jusqu’à la sortie de la 0.9.0, la série 0.4.x ne reçoit que des correctifs critiques. Les programmes d’installation,
les paquets `.deb` et Arch et les AppImage sont sur la [page des versions](https://github.com/endercodezz/BYDLO/releases).
Avec Nix, exécutez `nix run "github:endercodezz/BYDLO?ref=legacy/0.4"`.

## Installation

La version 0.9 n’a pas encore été publiée. Elle comprendra les fichiers ci-dessous et, pour ordinateur, des archives
à décompresser.

| Système | Fichier |
|---|---|
| Windows x64 | `bydlo-<version>-windows-x86_64-setup.exe` |
| Debian 13, Ubuntu 24.04 et versions ultérieures | `bydlo-<version>-linux-x86_64.deb` |
| Fedora, openSUSE | `bydlo-<version>-linux-x86_64.rpm` |
| Arch Linux | `bydlo-<version>-linux-x86_64.pkg.tar.zst` |
| Autres distributions Linux | `bydlo-<version>-linux-x86_64.AppImage` |
| NixOS | `nix run github:endercodezz/BYDLO` · [module](docs/NIXOS.md) |
| macOS, Apple Silicon | `bydlo-<version>-macos-aarch64.pkg` |
| Android 8.0 et versions ultérieures, arm64 | `bydlo-<version>-android-arm64-v8a.apk` |

Pour faire passer tout le trafic de l’ordinateur par le VPN, il faut le service BYDLO Helper. Les programmes
d’installation pour Windows et macOS l’installent. Sous Linux, [une commande](docs/DESKTOP.md#установка-helper-на-linux)
suffit ; avec l’AppImage, utilisez le bouton dans les paramètres.

Les fichiers pour Windows et macOS ne portent pas de signature de développeur : le système signalera un éditeur inconnu.
Le [guide de vérification](docs/VERIFY.md) explique comment contrôler un fichier et ouvrir l’application.

## Compilation à partir des sources

```bash
source scripts/env.sh   # PowerShell: . ./scripts/env.ps1
./scripts/check.sh      # mise en forme, clippy et tests, sans démarrer les moteurs
```

Pour en savoir plus, consultez [BUILD.md](docs/BUILD.md).

## Documentation

Sauf indication contraire, ces documents sont en russe.

- [Interface et paramètres](docs/DESKTOP.md) · [Import et stockage des données](docs/IMPORT-AND-DATA.md)
- [Compatibilité](docs/COMPATIBILITY.md) · [Vérification des fichiers](docs/VERIFY.md) · [NixOS](docs/NIXOS.md)
- [Compilation](docs/BUILD.md) · [Tests](docs/TESTING.md) · [Moteurs](docs/COMPONENTS.md)
- [Feuille de route](docs/ROADMAP.md) · [Périmètre de la 0.9](docs/adr/0006-scope-0.9.md) · [Décisions d’architecture](docs/adr/README.md)
- [Contribuer](CONTRIBUTING.fr.md) (en français) · [Branches et revue](docs/GIT-WORKFLOW.md) · [Consignes pour les agents d’IA](AGENTS.md) (en anglais)
- [Historique des versions](https://github.com/endercodezz/BYDLO/releases) · [Composants tiers et licences](THIRD_PARTY_NOTICES.md)

## Soutenir le projet

Vous pouvez soutenir BYDLO en envoyant des **Tether (USDT)** sur le réseau **TRON (TRC-20)** à l’une de ces adresses :

- `TJQ3sBdoZFnT1Zvsgb4DwtibqU2uuHZSdh`
- `THJR1m7gu37LWtz5VqrSjU4jd9xFZ9mCgF`

## Remerciements

BYDLO s’appuie sur le travail des projets
[Flowseal/zapret-discord-youtube](https://github.com/Flowseal/zapret-discord-youtube),
[bol-van/zapret](https://github.com/bol-van/zapret),
[Flowseal/tg-ws-proxy](https://github.com/Flowseal/tg-ws-proxy),
[SagerNet/sing-box](https://github.com/SagerNet/sing-box),
[XTLS/Xray-core](https://github.com/XTLS/Xray-core),
[WireGuard](https://www.wireguard.com),
[AmneziaWG](https://github.com/amnezia-vpn),
[OpenVPN](https://github.com/OpenVPN/openvpn)
et des autres projets cités dans [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Merci à toutes leurs équipes.

Merci tout particulièrement à [@yawaflua](https://github.com/yawaflua) pour le serveur Gitea et les machines qui ont
hébergé le dépôt, les tickets et l’intégration continue pendant la suspension temporaire du compte du projet par GitHub.

## Contributrices et contributeurs

Merci à toutes les personnes qui participent au développement de BYDLO ❤️

[![Contributrices et contributeurs](https://contrib.rocks/image?repo=endercodezz/BYDLO&max=100&columns=12)](https://github.com/endercodezz/BYDLO/graphs/contributors)

## Licence

BYDLO — Bypass Your Digital Limitations Online<br>
Copyright (C) 2026 endercodezz et les personnes qui contribuent à BYDLO

BYDLO est distribué sous la [licence publique générale GNU version 3.0 ou ultérieure](LICENSE).
Les composants tiers ont [leurs propres licences](THIRD_PARTY_NOTICES.md).

Respectez la législation de votre pays et connectez-vous uniquement aux réseaux et aux serveurs que vous avez le droit
d’utiliser.
