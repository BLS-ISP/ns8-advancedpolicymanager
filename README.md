# NS8-AdvancedPolicyManager

Centralized, easy-to-use **policy, privilege, and workstation configuration management** for **NethServer 8 (NS8)** — built for **Windows, Linux, and macOS** endpoints with native **NS8 Samba Active Directory** and **NS8 OpenLDAP** integration.

> **Deutsch:** Zentrale, leicht verständliche Richtlinien-, Berechtigungs- und Arbeitsplatz-Verwaltung für **NethServer 8 (NS8)** mit nativer **Samba-AD**- und **OpenLDAP**-Anbindung sowie leichtgewichtigem Rust-Agenten für Windows, Linux und macOS (vollständig zweisprachige Oberfläche in `DE` / `EN`). Datenschutzhinweise auf Deutsch siehe [PRIVACY.md](PRIVACY.md#deutsch).

---

## Overview & Key Features

- **4-Domain Policy Model (11 structured cross-platform rules instead of cryptic RSAT GPOs):**
  1. **Access & Privileges (`ACCESS`):** Per-device login access control (`ALLOW_ALL` / `ALLOW_LIST` / deny groups) and local administrator or `sudo` elevation (safely preserving pre-existing local administrators).
  2. **Workspace (`WORKSPACE`):** Automated SMB/NFS network shares, IPP/SMB printers, and logon/startup scripts (PowerShell, Bash, Zsh).
  3. **Security & Devices (`SECURITY`):** Screen lock and idle timeouts, USB & removable media enforcement (`ALLOW` / `READ_ONLY` / `BLOCK`), and host firewall rules.
  4. **Desktop & Browser (`DESKTOP`):** Managed browser policies for Chrome, Edge, and Firefox, central desktop wallpaper, and OS/desktop restrictions.
- **Samba AD & OpenLDAP Parity:** Integrates natively with NS8 `ldapproxy` (`schema=ad` including nested groups and well-known AD `primaryGroupID` RIDs, as well as `schema=rfc2307` for OpenLDAP), including live directory group discovery directly in the NS8 Cockpit Settings view.
- **Device Groups, Priority Matrix (`#1` wins) & Live Simulator:** Combine live directory users and groups (*Who?*) with flexible device groups (*Where?*) and OS filters (`WINDOWS`, `LINUX`, `MACOS`), supporting both `OVERRIDE` and `APPEND_UNIQUE` merge strategies. Preview effective policies and conflict traces for any user + endpoint pair before rollout.
- **Cross-Platform Rust Agent with Desired-State Rollback:** Single zero-dependency binary (`ns8-policy-agent`) running as a Windows Service, Linux `systemd` service, or macOS `LaunchDaemon` (`aarch64` & `x86_64`). Features one-line installers, two-phase desired-state enforcement, surgical rollback (`ROLLED_BACK`) when policies are removed, and live compliance reporting.
- **100% Self-Hosted & Bilingual (`EN` / `DE`):** Both the NS8 Cluster-Admin (Cockpit) module UI and the dedicated Policy Admin Web Console are fully localized in English and German, with zero external cloud dependencies or telemetry (see [PRIVACY.md](PRIVACY.md)).

---

## Installation

### Option 1: NethServer 8 Software Center (BLS-ISP Repository)

In the **NethServer 8 Cluster Admin** UI, navigate to **Settings → Software repositories → Add repository**:

- **Name:** `bls-isp`
- **URL:**
  ```text
  https://raw.githubusercontent.com/BLS-ISP/ns8-nethforge/repomd/ns8/updates/
  ```

Then open **Software Center**, locate **Advanced Policy Manager**, and click **Install**.

### Option 2: Command Line (`add-module`)

```bash
add-module ghcr.io/bls-isp/advancedpolicymanager:1.2.0 1
```

Example output:
```json
{"module_id": "advancedpolicymanager1", "image_name": "advancedpolicymanager", "image_url": "ghcr.io/bls-isp/advancedpolicymanager:1.2.0"}
```

### Uninstall

To remove the instance and all associated volumes:
```bash
remove-module --no-preserve advancedpolicymanager1
```

---

## Administrator Configuration Guide

### Via NS8 Cluster Admin UI

Open **Advanced Policy Manager → Settings** in NS8 Cluster Admin and configure:

1. **FQDN (`host`):** Dedicated virtual hostname served behind NS8 Traefik (e.g. `policies.example.org`). Route collisions are validated automatically before saving.
2. **HTTP to HTTPS & Let's Encrypt (`http2https`, `lets_encrypt`):** Enforce HTTPS redirection and optionally request a Let's Encrypt TLS certificate via NS8 Traefik.
3. **NS8 User Domain (`ldap_domain`):** Select a configured NS8 **Samba Active Directory** or **OpenLDAP** user domain (or leave unbound to rely solely on the local emergency bootstrap administrator).
4. **Authorized Admin Groups (`admin_groups`):** Choose LDAP/AD groups granted administrative access to the Policy Web Console using the searchable live-discovered group selector (default: `Domain Admins,admins`).
5. **Emergency Bootstrap Administrator (`bootstrap_admin_*`):** Optional local break-glass account (PBKDF2-HMAC-SHA256 hashed in `state/secrets.env`) for initial setup or directory outages.

### Via CLI (`api-cli`)

Assuming the module instance ID is `advancedpolicymanager1`:

```bash
api-cli run module/advancedpolicymanager1/configure-module --data '{
  "host": "policies.example.org",
  "http2https": true,
  "lets_encrypt": true,
  "ldap_domain": "ad.example.org",
  "admin_groups": "Domain Admins,IT-Admins",
  "bootstrap_admin_enabled": true,
  "bootstrap_admin_username": "admin",
  "bootstrap_admin_password": "ChangeMeStrongPassword!"
}'
```

Once configured, open the **Policy Web Console** from the module's **Status** page (or directly at `https://policies.example.org`) and sign in with an authorized LDAP/AD administrator account.

---

## Technical Reference

### Container Images & Persistent Volumes

| Component | Reference / Name | Details |
|---|---|---|
| **NS8 Module Image** | `ghcr.io/bls-isp/advancedpolicymanager:<version>` | Rootless (`org.nethserver.rootfull=0`), `FROM scratch`, demands `1` TCP port (`org.nethserver.tcp-ports-demand=1`), requires `traefik@node:routeadm` and `cluster:accountconsumer`, `min-core >= 3.0.0-0`. |
| **Application Runtime Image** | `ghcr.io/bls-isp/advancedpolicymanager-app:<version>` | Python 3.12 FastAPI backend (`uvicorn` on port `8080`), bundled Vue 3 Policy Web Console (`/app/web_dist`), and prebuilt Windows/Linux/macOS agent binaries & installers (`/app/agent_artifacts`). Published exclusively on `127.0.0.1:${TCP_PORT}:8080` behind Traefik. |
| **Persistent Volume** | `apm-data` (mounted at `/data:Z`) | Stores the SQLite WAL database (`/data/apm.db`) holding policies, device groups, priority assignments, enrolled endpoints, hashed tokens, and compliance logs. |

### Environment Variables, Secret Isolation & Dynamic LDAP Discovery

Advanced Policy Manager strictly separates non-secret cluster state, persistent instance secrets, and ephemeral directory credentials:

1. **Non-Secret Configuration (`~/.config/state/environment` & NS8 Redis):**
   | Variable | Default / Example | Description |
   |---|---|---|
   | `TRAEFIK_HOST` | `policies.example.org` | Configured Traefik virtual host FQDN |
   | `TRAEFIK_HTTP2HTTPS` | `true` | Redirect HTTP requests to HTTPS |
   | `TRAEFIK_LETS_ENCRYPT` | `false` | Request a Let's Encrypt certificate via Traefik |
   | `APM_PUBLIC_URL` | `https://policies.example.org` | Public base URL embedded in generated agent rollout installers |
   | `APM_PORT` | `8080` | Internal container HTTP port |
   | `APM_DATA_DIR` | `/data` | Persistent SQLite data directory inside container |
   | `APM_STATIC_DIR` | `/app/web_dist` | Static Policy Web Console assets path |
   | `APM_AGENT_ARTIFACTS_DIR` | `/app/agent_artifacts` | Prebuilt agent binaries and installer templates path |
   | `LDAP_MODE` | `ldapproxy` \| `mock` | Directory mode (`ldapproxy` when bound to a domain, `mock` otherwise) |
   | `LDAP_DOMAIN` | `ad.example.org` | Name of the bound NS8 user domain |
   | `ADMIN_GROUPS` | `Domain Admins,admins` | Comma-separated LDAP/AD groups granted admin access |
   | `BOOTSTRAP_ADMIN_ENABLED` | `true` | Enables local emergency bootstrap administrator login |
   | `BOOTSTRAP_ADMIN_USERNAME` | `admin` | Username of the local emergency bootstrap administrator |

2. **Persistent Instance Secrets (`~/.config/state/secrets.env`, mode `0600`):**
   - Stores `JWT_SECRET` (64-hex HMAC-SHA256 signing key) and `BOOTSTRAP_ADMIN_PASSWORD_HASH` (PBKDF2-HMAC-SHA256, 260,000 iterations).
   - **Zero secrets are stored in NS8 cluster Redis (`agent.set_env()`).** Upgrades from pre-1.2.0 installations automatically migrate legacy secrets out of Redis via `imageroot/update-module.d/10migrate_secrets`.

3. **Ephemeral Dynamic LDAP Discovery (`~/.config/state/discovery_ldap.env`, mode `0600`):**
   - Every time `advancedpolicymanager.service` starts, `ExecStartPre=/usr/local/bin/runagent discover-ldap` (`imageroot/bin/discover-ldap`) queries NS8 `Ldapproxy().get_domain(LDAP_DOMAIN)` and atomically writes `LDAP_MODE`, `LDAP_DOMAIN`, `LDAP_SCHEMA`, `LDAP_HOST`, `LDAP_PORT`, `LDAP_TLS`, `LDAP_BASE_DN`, `LDAP_BIND_DN`, and `LDAP_BIND_PASSWORD` to `state/discovery_ldap.env` (`0600`).
   - Host loopback addresses (`127.0.0.1` / `localhost`) are rewritten to `10.0.2.2` for rootless Podman networking (`--network=slirp4netns:allow_host_loopback=true`).
   - Whenever the bound user domain changes, `imageroot/events/user-domain-changed/10reload` restarts the service (`systemctl --user try-restart`) so `discover-ldap` refreshes credentials automatically.

### Backup, Restore & Clone

- **Consistent Online SQLite Backup:** Before Restic runs, `imageroot/bin/module-dump-state` executes Python's online `sqlite3.Connection.backup()` API inside the running container to snapshot `/data/apm.db` into `state/apm.db.bak`; `imageroot/bin/module-cleanup-state` removes the temporary snapshot afterward.
- **Backup Scope:** `imageroot/etc/state-include.conf` includes `state/environment`, `state/secrets.env`, `state/apm.db.bak`, and `volumes/apm-data`. `imageroot/etc/state-exclude.conf` excludes live `volumes/apm-data/apm.db*` (preventing inconsistent WAL copies) and ephemeral `state/discovery_ldap.env`.
- **Restore & Clone Safety:**
  - `restore-module/50configure` restores `apm.db.bak` into `apm-data`, re-binds `LDAP_DOMAIN`, migrates legacy pre-1.2.0 backups seamlessly, and **forces `lets_encrypt: false`** (`TRAEFIK_LETS_ENCRYPT=false`) on the Traefik route to prevent ACME conflicts during disaster recovery.
  - `clone-module/50configure` rotates `JWT_SECRET` inside `state/secrets.env` (preserving `BOOTSTRAP_ADMIN_PASSWORD_HASH`), re-binds `LDAP_DOMAIN`, and **forces `lets_encrypt: false`** on the cloned Traefik route.

---

## Roadmap & Current Limitations

### Current Limitations (1.x)
- **Agent-based enforcement:** Managed Windows, Linux, and macOS endpoints require installing the lightweight `ns8-policy-agent` binary via the generated one-line rollout scripts in the Policy Web Console.
- **Curated policy catalog:** Version 1.x focuses on the 11 high-value cross-platform rules across the 4 core policy domains rather than arbitrary raw OS key editing.

### Planned Roadmap (v2+)
Schema and delivery adapter interfaces are already scaffolded in `backend/app/adapters/` for upcoming releases:
- **Fine-grained raw OS settings (`custom.raw_setting`):** Guided catalog for Windows Registry / ADMX templates, Linux `dconf` / Polkit rules, and macOS `plist` payloads.
- **Samba `SYSVOL` GPO export (`SambaSysvolExporterAdapter`):** Optional hybrid export of compatible policies directly to Samba Active Directory `SYSVOL`.
- **Mobile MDM delivery (`MobileMdmProfileAdapter`):** Configuration profile generation for iOS/iPadOS and Android devices.

---

## Repository Structure

| Path | Component | Description |
|---|---|---|
| `imageroot/` | `ns8-packaging` | NS8 rootless actions, `discover-ldap`, `user-domain-changed` event hook, Podman systemd unit, Restic backup/restore/clone & update hooks |
| `ui/` | `ns8-packaging` | NS8 Cluster-Admin (Cockpit) UI (Vue 2 + `@nethserver/ns8-ui-lib` + Carbon, `en`/`de`) |
| `backend/` | `directory-auth` & `policy-core` | FastAPI backend, Samba AD/OpenLDAP connector, SQLite WAL engine, priority simulator & agent API |
| `web/` | `policy-web` | Dedicated Policy Admin Web Console behind Traefik (Vue 3 + TypeScript + Vite + Tailwind CSS, `en`/`de`) |
| `agent/` | `policy-agent` | Cross-platform Rust agent (`ns8-policy-agent`), OS enforcers, rollback engine & rollout installers |
| `tests/` | Verification | NS8 packaging test suite (`tests/ns8/`) and full-stack E2E tests (`tests/e2e/`) |
| `docs/` | Architecture & Contracts | Design intent (`docs/intent/`) and API/schema contract (`docs/contracts/`) |

---

## Development, Local Testing & Building Container Images

### 1. NS8 Packaging & Cockpit UI
```bash
python -m pytest tests/ns8/ -v
npm --prefix ui install --legacy-peer-deps
npm --prefix ui run build
```

### 2. FastAPI Backend
```bash
pip install -r backend/requirements.txt
python -m pytest backend/tests/ -v
cd backend && python -m uvicorn app.main:app --host 127.0.0.1 --port 8080
```
*(When `LDAP_HOST` is unset in local development, the backend starts in `mock` mode with demo directory accounts — default login: `administrator` / `Admin123!`.)*

### 3. Policy Admin Web Console
```bash
npm --prefix web ci
npm --prefix web run typecheck
npm --prefix web run build
```

### 4. Cross-Platform Rust Agent & Full-Stack E2E Tests
```bash
cargo test --manifest-path agent/Cargo.toml
cargo build --release --manifest-path agent/Cargo.toml
python -m pytest tests/e2e/ -v
```

### 5. Building OCI Container Images Locally
```bash
REPOBASE=ghcr.io/bls-isp IMAGETAG=1.2.0 ./build-images.sh
```
*(Set `PUSH=1` to push the built module and application images to GHCR. Official releases use pure SemVer Git tags without a `v` prefix, e.g. `1.2.0`, to match `repodata.json` and `ns8-apps` metadata.)*

---

## Privacy, License & Community

- **Privacy & Data Treatment:** [PRIVACY.md](PRIVACY.md) (English & Deutsch — 100% self-hosted, zero telemetry, GDPR/DSGVO ready)
- **License:** [GNU General Public License v3.0 or later (`GPL-3.0-or-later`)](LICENSE)
- **Changelog & Releases:** [CHANGELOG.md](CHANGELOG.md) · [GitHub Releases](https://github.com/BLS-ISP/ns8-advancedpolicymanager/releases)
- **Bug Reports & Feature Requests:** [GitHub Issues](https://github.com/BLS-ISP/ns8-advancedpolicymanager/issues)
- **Maintainer / Contact:** **BLS-ISP** (`info@bls-isp.de`) · [BLS-ISP NS8 Software Repository](https://github.com/BLS-ISP/ns8-nethforge)
