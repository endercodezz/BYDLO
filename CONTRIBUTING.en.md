<p align="center"><a href="CONTRIBUTING.md">Русский</a> · <a href="CONTRIBUTING.en.md">English</a></p>

# Contributing to BYDLO

Thank you for helping! Fixes, translations, real-world network testing and documentation edits are all useful.
Issues and PRs in English are welcome. The linked documents are in Russian unless noted.

**What we need most is testing on real devices.** The main 0.9 features are in place, but many have not been checked by hand.
Once the first beta is out, pick an item from the [checklist](docs/TESTING.md#ручной-чек-лист-релиза) and report the
result in an issue. Read the network safety section below first.

Small tasks for newcomers are labeled
[`good first issue`](https://github.com/endercodezz/BYDLO/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22),
and tasks where we need help are labeled
[`help wanted`](https://github.com/endercodezz/BYDLO/issues?q=is%3Aissue+is%3Aopen+label%3A%22help+wanted%22).
If both lists are empty, suggest a fix of your own in a new issue.

## Network safety first

BYDLO changes routes, DNS, the system proxy and firewall rules. A mistake during development can cut off your internet
connection or remote access to your machine.

- **Source `scripts/env.sh` or `scripts/env.ps1` before building or testing.** They set `BYDLO_SAFE_DEV=1`, and BYDLO
  then refuses to start real engines and privileged operations.
- **Check the UI in Mock Mode** (`--mock` or `BYDLO_MOCK=1`). It simulates the engines and leaves the network alone.
- **Local tests start no engines and open no connections.** They replace processes, HTTP and OS services with fakes.
  Real engines start automatically only in [end-to-end tests on GitHub runners](docs/ARCHITECTURE.md#adr-0008-проверки-подключений-только-в-github-actions).
- **Test real connections where losing connectivity is safe:** in a virtual machine or on a separate device, following
  the [testing guide](docs/TESTING.md).

## Building and running

You need Git, [rustup](https://rustup.rs) and Bash or PowerShell. rustup installs the right Rust version itself.

```bash
git clone https://github.com/endercodezz/BYDLO.git
cd BYDLO
source scripts/env.sh        # caches in .tmp/, BYDLO_SAFE_DEV=1
./scripts/check.sh           # fmt, clippy -D warnings, tests
cargo run -p bydlo -- --mock
```

In PowerShell: `. ./scripts/env.ps1; ./scripts/check.ps1`.

`scripts/env.*` keeps the Cargo cache, temporary files and app data in `.tmp/` and does not change your system.
[BUILD.md](docs/BUILD.md) covers system packages, Android builds and CI checks.

## Project layout

```
crates/bydlo-core      Pure logic without I/O: model, import, engine configurations, secret redaction.
crates/bydlo-runtime   Engines and their supervisor, Mock, safety policy, storage, network client.
crates/bydlo-platform  OS-specific code: paths, key storage, system proxy, autostart.
crates/bydlo-ipc       Messages between the app and the helper.
apps/bydlo             App for Windows, Linux and macOS.
apps/bydlo-helper      Service with administrator rights.
apps/bydlo-android     Android app (Kotlin, Rust and Slint).
components/            Engine versions, checksums and builds.
ui/                    Icons and translations.
nix/                   NixOS package and module.
scripts/               Development environment, checks, installer and package builds.
docs/                  Documentation and architecture decisions.
```

Dependencies flow one way: `apps → bydlo-runtime → bydlo-platform, bydlo-ipc → bydlo-core`.
The UI reaches processes and the OS only through `bydlo-runtime` ([ADR-0001](docs/ARCHITECTURE.md#adr-0001-rust-и-структура-проекта)).

## Coding guidelines

- **Secrets** (UUIDs, passwords, keys, WireGuard and OpenVPN configurations) are stored separately from profiles and stay
  out of logs and error messages ([ADR-0005](docs/ARCHITECTURE.md#adr-0005-приватность-и-секреты)).
- **Privileged operations** run in the helper on desktop ([ADR-0004](docs/ARCHITECTURE.md#adr-0004-права-администратора-и-helper)) and in `VpnService`
  on Android. The safety policy is checked before each one.
- **Network requests** go through the shared client, only after a user action or a setting the user turned on.
- **Platform support** is described honestly. If a feature is missing, the UI and
  [COMPATIBILITY.md](docs/COMPATIBILITY.md) say so.
- **UI strings** are added in Russian and English at once.
- **Errors:** `thiserror` in libraries, `anyhow` only in binaries, `unwrap()` and `expect()` only in tests.
- **New dependencies** must be justified in the PR.
- **Language:** code comments and commit messages are in English, documentation is in Russian. Update translations together
  with the original. Names of tools, protocols and commands are not translated.

## New features, protocols and engines

Until 0.9.0 ships, we accept only what is in the [scope of 0.9](docs/ARCHITECTURE.md#adr-0006-состав-090). Describe ideas for later
in an issue and answer the five questions in ADR-0006. BYDLO runs the original engines instead of rewriting
them ([ADR-0013](docs/ARCHITECTURE.md#adr-0013-движки-в-комплекте)) and credits their authors
in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Workflow: issue → branch → PR

1. **Issue.** Find a suitable task or create one from the template. Discuss large changes first.
2. **Branch** from the latest `main`, with the issue number and a description: `fix/51-tgwsproxy-pool-liveness`,
   `docs/54-contributing`.
3. **Commits** in English, in the imperative: `Fix port conflict check for TgWsProxy`.
4. **Checks.** Run `./scripts/check.sh` (or `check.ps1`) and make sure there are no conflicts with `main`. Look at UI
   changes in Mock Mode and attach a screenshot.
5. **PR** to `main` using the template, with `Closes #<issue number>`. Say what you did, how you checked it and what you
   could not check.
6. **Review.** A contributor with write access merges the PR after review and successful CI. Passing CI does not mean
   the feature works on a real network. The maintainer checks that manually, following [TESTING.md](docs/TESTING.md).

For 0.4.x we accept only critical fixes, on `legacy/0.4`. [GIT-WORKFLOW.md](docs/GIT-WORKFLOW.md) describes the rules for
branches, merging and releases.

Do not publish keys, UUIDs, passwords or links to real servers and subscriptions in issues, PRs, logs or test data.

## Reporting bugs

Use the bug template («Ошибка»). Include the version or commit, OS and architecture, steps, and the expected and actual
results. For connection problems, add the engine, protocol and mode (Proxy, Whole device or Mock).

Attach the [diagnostic report](docs/DESKTOP.md#диагностический-отчёт): **Settings → Diagnostic report**. It is available
on desktop and Android. Read the text before sending it.

## AI assistants

The rules for AI agents are in [AGENTS.md](AGENTS.md) (in English). People remain the authors of commits and PRs: do not
list AI as a co-author or leave agent signatures.

## License

By submitting changes, you agree to license them under [GPL-3.0-or-later](LICENSE). Third-party code needs a compatible
license and credit in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
