# .claude inventory

| Path | Kind | Purpose |
|------|------|---------|
| `settings.json` | registration | Registers the hooks; sets `BYDLO_SAFE_DEV=1` for agent shells. |
| `hooks/pre-tool-use-network-guard.sh` | PreToolUse (Bash) | Blocks commands that could start tunnels / Zapret or change routes, DNS, services, system proxy, or control existing VPN / mesh clients. |
| `hooks/post-tool-use-check.sh` | PostToolUse (Write/Edit/Bash) | Policy checks: no `.agents` / `.codex` / `.Codex` / `.cursor`, no AI attribution in commits, no hardcoded drive paths in Rust sources. |
| `skills/safe-check/SKILL.md` | skill | How to verify a change: push and read the GitHub Actions results. Agents never build locally. |
| `skills/project-review/SKILL.md` | skill | Full read-only review of `main` (code, security, telemetry, battery, installation, updates, docs and each platform) that creates GitHub issues with priorities, and a recheck of fixed ones. Started by the maintainer only. |
| `skills/frontend-design/SKILL.md` | skill | Anthropic frontend-design 1.1.1. Design direction, typography, accessibility and visual critique. Apache-2.0 terms are included beside the skill. |

Claude Code discovers project skills in `.claude/skills/`; they need no entry in the hook settings.

Hooks are Bash scripts. On Windows they need Git Bash (or another bash) on `PATH`.
No hook builds the project: builds and tests run only in GitHub Actions (`AGENTS.md`, section 0).
No other agent-specific directories are allowed (see `AGENTS.md`).
