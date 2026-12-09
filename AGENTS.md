# AGENTS.md

Instructions for AI coding agents and developers working on **NS8-AdvancedPolicyManager**.

## NethServer skills

General NethServer 8 conventions live in the agent skills of the
[NethServer/agents](https://github.com/NethServer/agents) repository:
module layout, actions and events, backup and restore, UI, Containerfiles,
commits, pull requests, and releases. Install them in your agent as that
repository's README explains.

Load the matching skill before starting a task (for example,
`nethserver-ns8-module` / `nethserver8-module` for module packaging and UI
changes, or `nethserver-admin` when testing on an NS8 node). Do not duplicate
general skill rules here.

## Module instructions

Read [README.md](README.md) for product overview, installation, configuration,
and architecture, and [docs/contracts/api-and-policy-contract.md](docs/contracts/api-and-policy-contract.md)
for the shared API, policy schema, and environment variable contract.

### Component layout

- `imageroot/` — NS8 rootless Podman module scripts, actions, events, systemd unit (`advancedpolicymanager.service`), backup/restore/clone hooks, and `bin/discover-ldap`.
- `ui/` — NS8 Cluster-Admin (Cockpit) module UI (Vue 2 + Vite + `@nethserver/ns8-ui-lib` + Carbon, bilingual `en`/`de`).
- `backend/` — FastAPI Policy Engine & Directory Auth (`SQLite` WAL in `/data/apm.db`, Samba AD & OpenLDAP via NS8 `ldapproxy`, PBKDF2 bootstrap admin).
- `web/` — Dedicated Policy Admin Web Console served behind Traefik (Vue 3 + TypeScript + Vite + Tailwind CSS, bilingual `en`/`de`).
- `agent/` — Cross-platform Rust client daemon (`ns8-policy-agent`) for Windows, Linux, and macOS plus rollout installers (`agent/installers/`).
- `tests/` — NS8 packaging unit tests (`tests/ns8/`) and full-stack end-to-end tests (`tests/e2e/`).

### Critical module-specific rules & invariants

1. **Zero secrets in NS8 cluster Redis (`agent.set_env()`):**
   - Never pass `JWT_SECRET`, `BOOTSTRAP_ADMIN_PASSWORD_HASH`, or `LDAP_BIND_PASSWORD` to `agent.set_env()`.
   - Persistent secrets (`JWT_SECRET`, `BOOTSTRAP_ADMIN_PASSWORD_HASH`) live strictly in `~/.config/state/secrets.env` (mode `0600`, atomic `os.replace`).
   - LDAP endpoint parameters and bind credentials are resolved dynamically on every start by `imageroot/bin/discover-ldap` (`ExecStartPre=/usr/local/bin/runagent discover-ldap`) into ephemeral `~/.config/state/discovery_ldap.env` (mode `0600`), rewriting `127.0.0.1`/`localhost` to `10.0.2.2` for rootless `slirp4netns:allow_host_loopback=true`.
   - Always call `agent.dump_env()` after modifying non-secret environment variables.
2. **Never override `imageroot/actions/get-status`:**
   - NS8 core provides `get-status`. Expose module-specific settings and discovered domains/groups strictly via `imageroot/actions/get-configuration/20read`.
3. **Backup, restore, clone & upgrade hygiene:**
   - Online SQLite backup uses `sqlite3.Connection.backup()` in `imageroot/bin/module-dump-state` -> `state/apm.db.bak`.
   - `imageroot/etc/state-include.conf` includes `state/environment`, `state/secrets.env`, `state/apm.db.bak`, and `volumes/apm-data`; `imageroot/etc/state-exclude.conf` excludes live `volumes/apm-data/apm.db*` and ephemeral `state/discovery_ldap.env`.
   - `restore-module/50configure` and `clone-module/50configure` must always set `TRAEFIK_LETS_ENCRYPT=false` (`lets_encrypt: False`), and `clone-module` must rotate `JWT_SECRET` in `state/secrets.env`.
   - Keep `imageroot/update-module.d/10migrate_secrets` idempotent for upgrades from pre-1.2.0 instances, and do not pull images inside `update-module.d/` or with `--pull=always` in systemd units (`--pull=missing` only).
4. **Cockpit UI (`ui/`) assets & API pitfalls:**
   - The app logo MUST exist at `ui/public/img/module_default_logo.png` and build to `ui/dist/img/module_default_logo.png` (`/ui/img/module_default_logo.png`) with `assetsInlineLimit: 0` in `ui/vite.config.mjs` so NS8 `AppDrawer` (`glob(f'{app}/img/*logo*png')`) detects it.
   - Ensure `ui/dist/metadata.json` and `ui/dist/shortcuts.json` are always emitted (enforced in CI).
   - Never call `this.createSuccessNotificationForApp(...)` — it does not exist in `@nethserver/ns8-ui-lib`.
   - Keep `ui/public/i18n/en/translation.json` and `ui/public/i18n/de/translation.json` symmetric.
5. **Strict LF (`\n`) line endings:**
   - All files under `imageroot/`, `agent/installers/*.sh`, `build-images.sh`, `Containerfile*`, and `.github/workflows/*.yml` must use pure LF (`\n`, no `\r\n`). CI fails on any CRLF byte.
6. **Pure SemVer release tags (no `v` prefix):**
   - Tag releases with pure SemVer (e.g. `1.2.0`, **not** `v1.2.0`) so GitHub Releases, GHCR OCI tags, `repodata.json`, and `ns8-apps` `released_at` timestamps stay aligned. `.github/workflows/build-and-test.yml` triggers on `[0-9]*.[0-9]*.[0-9]*` (and legacy `v*` as fallback).

### Verification commands

```bash
# 1. NS8 packaging & FastAPI backend tests
python -m pytest tests/ns8/ backend/tests/ -v

# 2. Validate Python AST & strict LF endings on imageroot & workflow files
python -m compileall -q imageroot backend/app

# 3. Policy Web Console (Vue 3 + TypeScript)
npm --prefix web ci
npm --prefix web run typecheck
npm --prefix web run build

# 4. NS8 Cockpit UI (Vue 2) + required NS8 static asset check
npm --prefix ui install --legacy-peer-deps
npm --prefix ui run build
test -f ui/dist/img/module_default_logo.png
test -f ui/dist/metadata.json
test -f ui/dist/shortcuts.json

# 5. Cross-platform Rust agent & full-stack E2E suite
cargo test --manifest-path agent/Cargo.toml
python -m pytest tests/e2e/ -v
```
