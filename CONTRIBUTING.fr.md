<p align="center"><a href="CONTRIBUTING.md">Русский</a> · <a href="CONTRIBUTING.en.md">English</a> · <a href="CONTRIBUTING.fr.md">Français</a></p>

# Contribuer à BYDLO

Merci de votre aide ! Corrections, traductions, essais sur un réseau réel, améliorations de la documentation : tout est
utile. Les tickets et les pull requests (PR) en anglais sont les bienvenus. Sauf indication contraire, les documents cités
sont en russe.

Pour débuter, cherchez une petite tâche portant le libellé
[`good first issue`](https://github.com/endercodezz/BYDLO/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22).
Le libellé [`help wanted`](https://github.com/endercodezz/BYDLO/issues?q=is%3Aissue+is%3Aopen+label%3A%22help+wanted%22)
signale les tâches où nous avons le plus besoin d’aide.

## La sécurité du réseau avant tout

BYDLO modifie les routes, le DNS, le proxy du système et les règles du pare-feu. Une erreur pendant le développement peut
vous priver d’Internet ou couper votre accès à distance à la machine.

- **Avant toute compilation ou tout test, chargez `scripts/env.sh` ou `scripts/env.ps1`.** Ces scripts définissent
  `BYDLO_SAFE_DEV=1` : BYDLO refuse alors de démarrer les moteurs réels et les opérations privilégiées.
- **Vérifiez l’interface en mode simulation (Mock)**, avec `--mock` ou `BYDLO_MOCK=1`. Ce mode simule les moteurs
  et ne touche pas au réseau.
- **Les tests locaux ne démarrent aucun moteur et n’ouvrent aucune connexion.** Les processus, HTTP et les services
  du système y sont simulés. Les moteurs réels ne démarrent automatiquement que dans les
  [tests de bout en bout sur les machines de GitHub](docs/adr/0008-ci-e2e.md).
- **Testez les connexions réelles là où une coupure est sans conséquence** : dans une machine virtuelle ou sur
  un appareil dédié, en suivant le [guide de test](docs/TESTING.md).

## Compilation et lancement

Il vous faut Git, [rustup](https://rustup.rs) et Bash ou PowerShell. rustup installe lui-même la bonne version de Rust.

```bash
git clone https://github.com/endercodezz/BYDLO.git
cd BYDLO
source scripts/env.sh        # caches dans .tmp/, BYDLO_SAFE_DEV=1
./scripts/check.sh           # fmt, clippy -D warnings, tests
cargo run -p bydlo -- --mock
```

Dans PowerShell : `. ./scripts/env.ps1; ./scripts/check.ps1`.

Les scripts `scripts/env.*` conservent le cache de Cargo, les fichiers temporaires et les données de l’application dans
`.tmp/`, sans modifier le système. Les paquets nécessaires, la compilation pour Android et les contrôles de la CI sont
décrits dans [BUILD.md](docs/BUILD.md).

## Organisation du projet

```
crates/bydlo-core      Logique pure sans entrées-sorties : modèle, import, configurations des moteurs, masquage des secrets.
crates/bydlo-runtime   Moteurs et leur supervision, Mock, politique de sécurité, stockage, client réseau.
crates/bydlo-platform  Code propre à chaque système : chemins, stockage des clés, proxy système, démarrage automatique.
crates/bydlo-ipc       Messages entre l’application et le service auxiliaire.
apps/bydlo             Application pour Windows, Linux et macOS.
apps/bydlo-helper      Service disposant des droits d’administrateur (helper).
apps/bydlo-android     Application Android (Kotlin, Rust et Slint).
components/            Versions, sommes de contrôle et compilation des moteurs.
ui/                    Icônes et traductions.
docs/                  Documentation et décisions d’architecture.
```

Les dépendances vont dans un seul sens : `apps → bydlo-runtime → bydlo-platform, bydlo-ipc → bydlo-core`.
L’interface n’accède aux processus et au système que par `bydlo-runtime` ([ADR-0001](docs/adr/0001-rust-workspace.md)).

## Règles de développement

- Les **secrets** (UUID, mots de passe, clés, configurations WireGuard et OpenVPN) sont stockés séparément des profils
  et n’apparaissent ni dans les journaux ni dans les messages d’erreur
  ([ADR-0005](docs/adr/0005-privacy-network-secrets.md)).
- Les **opérations privilégiées** passent par le service auxiliaire sur ordinateur
  ([ADR-0004](docs/adr/0004-privileges.md)) et par `VpnService` sur Android. La politique de sécurité est vérifiée avant
  chacune d’elles.
- Les **requêtes réseau** passent par un client unique, uniquement après une action de l’utilisateur ou l’activation
  d’un paramètre.
- La **prise en charge des plateformes** est décrite honnêtement : si une fonction manque, l’interface
  et [COMPATIBILITY.md](docs/COMPATIBILITY.md) l’indiquent.
- Les **textes de l’interface** sont ajoutés en russe et en anglais en même temps.
- **Erreurs** : `thiserror` dans les bibliothèques, `anyhow` uniquement dans les programmes, `unwrap()` et `expect()`
  uniquement dans les tests.
- Toute **nouvelle dépendance** doit être justifiée dans la PR.
- **Langue** : les commentaires du code et les messages de commit sont en anglais, la documentation est en russe. Mettez
  à jour les traductions en même temps que l’original. Les noms d’outils, de protocoles et de commandes ne se traduisent pas.

## Nouvelles fonctionnalités, protocoles et moteurs

Jusqu’à la sortie de la 0.9.0, nous n’acceptons que ce qui entre dans le [périmètre de la 0.9](docs/adr/0006-scope-0.9.md).
Pour une idée à plus long terme, ouvrez un ticket et répondez aux cinq questions à la fin de l’ADR-0006. BYDLO utilise
les moteurs d’origine sans les réécrire ([ADR-0013](docs/adr/0013-bundled-engines.md)) et cite leurs auteurs
dans [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Étapes : ticket → branche → PR

1. **Ticket.** Choisissez une tâche ou créez-en une à partir du modèle. Discutez d’abord des changements importants.
2. **Branche** à partir de la dernière révision de `main`, avec le numéro du ticket et une description :
   `fix/51-tgwsproxy-pool-liveness`, `docs/54-contributing`.
3. **Commits** en anglais, à l’impératif : `Fix port conflict check for TgWsProxy`.
4. **Vérifications.** Exécutez `./scripts/check.sh` (ou `check.ps1`) et assurez-vous qu’il n’y a pas de conflit avec `main`.
   Contrôlez les changements d’interface en mode Mock et joignez une capture d’écran.
5. **PR** vers `main` en suivant le modèle, avec `Closes #<numéro du ticket>`. Indiquez ce que vous avez fait, comment vous
   l’avez vérifié et ce que vous n’avez pas pu vérifier.
6. **Revue.** Une personne disposant de l’accès en écriture fusionne la PR après la revue et la réussite de la CI. Cette
   réussite ne garantit pas le fonctionnement sur un réseau réel : le responsable du projet le vérifie manuellement
   en suivant [TESTING.md](docs/TESTING.md).

Pour la série 0.4.x, seuls les correctifs critiques sont acceptés, sur la branche `legacy/0.4`. Les règles concernant
les branches, la fusion et les versions sont dans [GIT-WORKFLOW.md](docs/GIT-WORKFLOW.md).

Ne publiez ni clés, ni UUID, ni mots de passe, ni liens vers des serveurs ou des abonnements réels dans les tickets,
les PR, les journaux et les données de test.

## Signaler un bug

Utilisez le modèle « Ошибка ». Indiquez la version ou le commit, le système et l’architecture, les étapes, le résultat
attendu et le résultat obtenu. Pour un problème de connexion, ajoutez le moteur, le protocole et le mode (proxy, tout
l’appareil ou Mock).

Joignez le [rapport de diagnostic](docs/DESKTOP.md#диагностический-отчёт) : **Settings → Diagnostic report** dans
l’interface anglaise. Il est disponible sur ordinateur et sur Android. Relisez le texte avant de l’envoyer.

## Assistants d’IA

Les règles destinées aux agents d’IA sont dans [AGENTS.md](AGENTS.md) (en anglais). Les auteurs des commits et des PR
restent des personnes : n’ajoutez pas d’IA comme coauteur et ne laissez pas de signature d’agent.

## Licence

En proposant des modifications, vous acceptez de les diffuser sous licence [GPL-3.0-or-later](LICENSE). Tout code tiers
doit avoir une licence compatible et ses auteurs doivent être cités dans [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
