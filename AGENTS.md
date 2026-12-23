# AGENTS.md — BYDLO project rules

BYDLO — **B**ypass **Y**our **D**igital **L**imitations **O**nline.
*One app. Every protocol.*

This file is the **single** instruction file for coding agents working on this repository.
Keep `CLAUDE.md` as a one-line import of `AGENTS.md`. Do not duplicate these rules elsewhere.

**BYDLO 0.9 is a rewrite in Rust** with a deliberately smaller feature set. Before changing anything, read
`docs/adr/` (accepted decisions) and `docs/ROADMAP.md` (release criteria and tasks for the
[0.9.0 milestone](https://github.com/endercodezz/BYDLO/milestone/10)). The C# 0.4 code base
lives in the `legacy/0.4` branch and receives only critical fixes; its own rules are in that branch's
`CLAUDE.md`. When a task conflicts with an ADR, the ADR wins; propose a new ADR instead of
silently diverging. Do not add features outside `docs/adr/0006-scope-0.9.md`.

---

## 0. Network safety (highest priority)

Contributors' machines may depend on their current network setup (existing VPNs, mesh networks,
remote access). Development work must never break the developer's connectivity.

Agents MUST NOT, under any circumstances:

- Run Zapret, `winws.exe`, WinDivert, Flowseal strategies (`general*.bat`, `service.bat`) or their tests.
- Run real VPN tunnels or proxies (sing-box, Xray, WireGuard, AmneziaWG, OpenVPN, tg-ws-proxy) for testing.
- Change routes, DNS, network interfaces, firewall, `hosts`, system proxy settings or drivers.
- Stop, restart or reconfigure VPN / mesh-network clients already installed on the machine.
- Install or remove system network services.
- Run any command or script that could break the current connection.
- Automatically verify that a censorship-bypass method works.

Allowed: reading docs, reading source code, fetching dependencies, static analysis, compiling,
and isolated tests that do not touch system networking.

Engines run automatically **only** in the e2e workflow on GitHub-hosted runners (ADR-0008). An agent may trigger it
with `gh workflow run` / a pushed branch and read its logs; it never runs those tests, or unsets
`BYDLO_SAFE_DEV` to imitate CI, on the local machine. CI checks that connections work, not that censorship is bypassed.

### Agent workflow (not the user launch instructions)

**Agents never build or test locally.** No `cargo build` / `check` / `clippy` / `test` / `run`,
no `scripts/check.*`, no Gradle, no app launches on the developer's machine. Every build and test runs in
GitHub Actions: push the task branch, open the PR and read the results of `rust.yml` (and the other
workflows) with `gh`. Fix failures from the CI logs. Formatting without compiling (`cargo fmt`) and
reading or editing files stay allowed locally.

Before any .NET / NuGet / Python / Cargo command that is still allowed, load `scripts/env.ps1` or
`scripts/env.sh`. Keep `BYDLO_SAFE_DEV=1` throughout agent work. Workflows that run the UI or flows use
`--mock` (or `BYDLO_MOCK=1`).
Never execute the user commands that clear the safety flags as part of agent verification.

### Manual user launch

Real connectivity is verified only by the maintainer, manually, following `docs/TESTING.md`: no `env.*`,
no `--mock`, no `BYDLO_MOCK=1` or `BYDLO_SAFE_DEV=1`.
Fresh settings default to real engines. `BYDLO_DATA_DIR` selects the data directory.
Do not weaken the safety policy or force mock in normal entry points to reconcile these workflows.

Safety mechanisms in the code base (keep them working):

- `BYDLO_SAFE_DEV=1` (set by `scripts/env.sh` / `scripts/env.ps1`, `.claude/settings.json` and CI) makes
  `bydlo_runtime::safety::SafetyPolicy` refuse every real engine start and privileged operation.
  Every such code path calls `SafetyPolicy::ensure_allowed` first.
- **Mock Mode** (`--mock` flag or `BYDLO_MOCK=1`) replaces every engine with the
  mock engine and also refuses real starts. Use it for every UI / flow test. Mock Mode is a *test tool*,
  never a feature claim.
- Tests use fake process runners, fake HTTP transports and in-memory OS services. Tests must never spawn engines,
  open real connections or change the system.

If a test could possibly affect the connection — **do not run it**. The maintainer runs real network tests manually.

## 1. Repository layout

```
crates/bydlo-core      Pure logic, no I/O, no async: model, import, config generators, redaction.
crates/bydlo-runtime   Orchestration: engines and supervisor, mock engine, safety policy, storage, network client.
crates/bydlo-platform  OS-specific services behind cfg: paths, keyring, system proxy, autostart, single instance.
crates/bydlo-ipc       Versioned app <-> helper messages, no logic.
apps/bydlo             Desktop application (UI and tray), only displays runtime state.
apps/bydlo-helper      Privileged helper (ADR-0004).
apps/bydlo-android     Android application (Kotlin, Rust and Slint, ADR-0012).
ui/                    UI files, icons, theme tokens, translations.
docs/                  User guides, ADRs, roadmap, build, testing, compatibility (Russian).
scripts/               env + check scripts (bash and PowerShell).
.claude/               Agent skills, hooks, settings (see .claude/README.md).
notice.json, themes/   Read by installed 0.4 apps from `main`; keep them until 0.9.0 replaces 0.4.
```

Dependency direction (ADR-0001): `apps → bydlo-runtime → bydlo-platform, bydlo-ipc → bydlo-core`.
`bydlo-core` depends on no project crate. The UI never talks to processes or the OS directly — only through
`bydlo-runtime`.

## 2. Environment & files

- Never hardcode absolute paths, drive letters or the repository location. Resolve everything relative to the checkout.
- Temporary files: `<repo>/.tmp/`. Build output stays inside the project (`target/`, `artifacts/`).
- Before using Cargo / Python, run `source scripts/env.sh` (bash) or `. ./scripts/env.ps1` (PowerShell).
  They set `TMP`, `TEMP`, `TMPDIR`, `CARGO_HOME` (registry cache in `.tmp/`), pip cache, `BYDLO_DATA_DIR` and
  `BYDLO_SAFE_DEV=1` for the current shell only. Toolchains stay with rustup; `rust-toolchain.toml` pins the version.
- Do not install tools globally (including `cargo install`), change persistent environment variables, write agent
  memory to the user profile, create files in system directories, or delete foreign files/caches without explicit permission.

## 3. Build & check

Agents do not run these commands: they push and let CI run them (section 0). They are for people and for CI.

```bash
source scripts/env.sh
./scripts/check.sh          # hook self-test + cargo fmt --check + clippy -D warnings + tests; never runs engines
```

PowerShell: `. ./scripts/env.ps1; ./scripts/check.ps1`. CI (`.github/workflows/rust.yml`) runs the same on
Windows and Linux plus `cargo deny`; pull requests and pushes to `main` check macOS code with a Linux cross-clippy;
the full macOS run happens nightly and on demand (GitHub's macOS queue is slow). Android is part of 0.9.0 (ADR-0012); its CI job builds the APK
and checks the Rust code for the Android targets, never the `VpnService` or engines.

## 4. Architecture rules

- Follow the ADRs in `docs/adr/`. Scope is fixed by ADR-0006; anything else needs an issue answering its five questions.
- Engines are upstream programs managed through one engine trait (lifecycle, state and log streams), never rewrites
  (ADR-0013). No engine is mandatory. Components are verified against SHA-256 from the components lock file.
- Profiles hold non-secret options only. Secrets live in the encrypted secret store; secret values are wrapped in
  `Secret<T>` without `Debug`/`Display` (ADR-0005).
- Never log secrets. All engine output and errors pass through the log redactor.
- No background network requests without a user action or an explicit setting. Every external request goes through
  the single network client and its local request journal (ADR-0005).
- Privileged operations (TUN, system proxy, DNS, routes, drivers) run only in the helper behind a whitelist IPC with a
  rollback journal (ADR-0004), and are guarded by the safety policy. They are never activated during development.
  On Android the `VpnService` takes the helper's place (ADR-0012); agents never start it on a device or emulator.
- `thiserror` in libraries, `anyhow` only in binaries; no `unwrap()`/`expect()` outside tests; `unsafe` is denied
  workspace-wide and needs a justified, local `allow`. A new dependency needs a reason in the PR and must pass `cargo deny`.
- Do not claim support for a feature on a platform where it is not implemented. The UI says so, and
  `docs/COMPATIBILITY.md` stays truthful.
- Credit upstream projects in `THIRD_PARTY_NOTICES.md` and in the app (Settings → About). Respect their licenses.

## 5. UI rules

- Beauty and simplicity first: three tabs — VPN, Инструменты (Tools), Настройки (Settings); a big connect button on
  the VPN tab; advanced options hidden under *Advanced*. The UI framework is Slint (ADR-0002).
- Themes are local only (light / dark / system, accent, palette); no remote theme catalog.
- All user-visible strings go through localization, Russian and English. Add both languages.

## 5a. Documentation language

- User-facing documentation is written in **Russian**: `README.md`, `THIRD_PARTY_NOTICES.md`, everything in `docs/`,
  and README files inside the repository. Keep names of tools, protocols, commands and code identifiers as they are.
- English and French translations are allowed in `README.en.md`, `CONTRIBUTING.en.md`, `README.fr.md` and
  `CONTRIBUTING.fr.md`. The Russian originals are authoritative.
  Whenever an original changes, update all its existing translations in the same PR.
- This file (`AGENTS.md`) and `.claude/` stay in English (agent configuration). Code comments and commit messages stay in English.
- Use Mock Mode for screenshots. Use the Russian UI for Russian docs and the English UI for English and French docs.

## 6. Git

The model is defined in `docs/adr/0007-git-and-review.md`.

- `main` is the only long-lived branch and the default branch. The old integration branch `developer`
  was merged into `main` and deleted.
  For automation never hardcode the branch name or remote URL — detect them.
- Every independent task follows: issue → dedicated branch from `main` → implement → checks →
  PR into `main` with `Closes #<issue>`. Never open a PR without an issue.
  Create/publish PRs only when the maintainer asks. Merge only with explicit permission.
  Check conflicts with `main` before publishing.
- `main` protection (one ruleset): changes only through PRs, required Rust checks from `rust.yml` (`fmt`, `clippy`,
  `test` on Windows and Linux, the macOS cross-check, plus `cargo deny`), no force push, no deletion, no required approvals.
  Collaborators with write access merge;
  the maintainer's own PRs go through the self-review checklist in `.github/pull_request_template.md`.
  Normal merge and GitHub auto-merge both work; no bot enables auto-merge.
- `legacy/0.4` receives only critical fixes for the C# 0.4.x line until 0.9.0 ships: branch from it and open the
  PR into it; its `ci.yml` checks those PRs. Fixes that also matter for 0.9 get a separate issue for `main`.
- Releases are tags on `main`: public `v0.9.0-beta.N`, then stable `v0.9.0` after about a week of testing
  without critical issues. No alpha releases, no extra milestones — keep the process as small as the product.
- Before deleting any branch, check it for unmerged commits; preserve them as an `archive/*` tag.
  Deleting branches, closing issues in bulk and other destructive operations need explicit permission.
- Detect the hosting: GitHub → `gh`, Gitea → `tea`.
- Branch names describe the task; never use `codex` (any case) in branch names.
- Never push without permission.
- Commit messages: clear, English, imperative.

### No AI contributions in attribution (permanent rule)

- Do not add AI to AUTHORS/CONTRIBUTORS, commit authors/co-authors, maintainers, reviewers or committers.
- No AI `Co-Authored-By` trailers, no agent signatures in commits or PRs.
- Do not change `git config user.name` / `user.email`. Do not rewrite history to hide or fake authorship.
- Do not list AI as a project participant in metadata.
- Use the GitHub CLI (`gh`) for GitHub operations, including issues, PR creation, updates, reviews and merges.

## 7. Agent configuration locations

Only these are allowed: skills `.claude/skills/<name>/SKILL.md`, hooks `.claude/hooks/`,
registration `.claude/settings.json`, inventory `.claude/README.md`.
Never create `.agents`, `.codex`, `.cursor` or similar directories.
Hooks must never start engines, touch the network configuration, build the project or do anything risky.
