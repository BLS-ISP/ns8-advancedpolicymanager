# Data Treatment & Privacy Notice / Datenschutz & Datenverarbeitung

**NS8-AdvancedPolicyManager** — [English](#english) | [Deutsch](#deutsch)

---

<a id="english"></a>
## English

### 1. 100% Self-Hosted Operation — Zero Cloud Dependencies & Zero Telemetry

**NS8-AdvancedPolicyManager** runs exclusively on-premises inside your own **NethServer 8 (NS8)** cluster as a rootless Podman module.

- **No external cloud services or SaaS relays:** Policy authoring, directory queries, simulation, and client agent check-ins happen solely between your endpoints and your own NS8 node.
- **No telemetry, analytics, or phone-home traffic:** Neither the FastAPI backend, the Policy Web Console, the NS8 Cockpit UI, nor the cross-platform Rust client agent (`ns8-policy-agent`) transmits usage metrics, crash reports, or diagnostics to BLS-ISP or any third party.
- **Transport security:** HTTPS termination and optional Let's Encrypt certificate provisioning are handled exclusively by your NethServer 8 node's local Traefik instance when enabled by the cluster administrator.

### 2. Data Processed Locally

All data remains strictly within your NethServer 8 instance and enrolled endpoints:

| Category | Storage Location | Processed Data & Purpose |
|---|---|---|
| **Directory Lookups (transient)** | NS8 `ldapproxy` (in-memory only) | Read-only lookups against your bound NS8 **Samba Active Directory** or **OpenLDAP** domain: usernames, display names, Distinguished Names (DNs), group names, and group memberships. Used solely for administrator RBAC (`ADMIN_GROUPS`), policy targeting, and live policy simulation. Directory user passwords are verified live against LDAP/AD and are **never** stored by Advanced Policy Manager. |
| **Policies & Assignments** | Podman volume `apm-data` (`/data/apm.db`, SQLite WAL) | Administrator-defined policies, rules across the 4 policy domains, device groups, priority matrix assignments, and short-lived HTTP idempotency records. |
| **Enrolled Endpoints & Compliance** | Podman volume `apm-data` (`/data/apm.db`, SQLite WAL) | Endpoint `hostname`, `os_family`, `os_version`, CPU `arch`, `agent_version`, optional `machine_id`, currently active `current_user`, `applied_revision`, `compliance_status`, per-rule compliance items, `last_seen_at` timestamp, compliance event logs, and one-way hashed enrollment/device bearer tokens (`token_hash`, `device_token_hash`). |
| **Module Configuration (non-secret)** | `~/.config/state/environment` & NS8 cluster Redis | Non-sensitive module attributes only (Traefik FQDN, `TRAEFIK_HTTP2HTTPS`, `TRAEFIK_LETS_ENCRYPT`, bound `LDAP_DOMAIN`, `LDAP_MODE`, `ADMIN_GROUPS`, `BOOTSTRAP_ADMIN_ENABLED`, `BOOTSTRAP_ADMIN_USERNAME`, `APM_PUBLIC_URL`, and internal container paths). |

### 3. Credential & Secret Isolation

Advanced Policy Manager enforces strict separation between cluster configuration metadata and secrets:

- **Zero secrets in NS8 cluster Redis:** `JWT_SECRET`, `BOOTSTRAP_ADMIN_PASSWORD_HASH`, and `LDAP_BIND_PASSWORD` are **never** written to NS8 cluster Redis (`agent.set_env()`) or `state/environment`.
- **Persistent instance secrets (`state/secrets.env`, mode `0600`):** `JWT_SECRET` (HMAC-SHA256 signing key for admin sessions) and `BOOTSTRAP_ADMIN_PASSWORD_HASH` (PBKDF2-HMAC-SHA256, 260,000 iterations) are stored exclusively in the rootless module file `~/.config/state/secrets.env` with owner-only permissions (`0600`).
- **Ephemeral LDAP bind credentials (`state/discovery_ldap.env`, mode `0600`):** Connection details and bind credentials from NS8 `ldapproxy` (`LDAP_HOST`, `LDAP_PORT`, `LDAP_SCHEMA`, `LDAP_TLS`, `LDAP_BASE_DN`, `LDAP_BIND_DN`, `LDAP_BIND_PASSWORD`) are resolved dynamically on service start by `imageroot/bin/discover-ldap`, written atomically to `~/.config/state/discovery_ldap.env` with mode `0600`, and excluded from backups via `imageroot/etc/state-exclude.conf`.

### 4. GDPR / Data Controller Responsibilities, Backups & Erasure

- **Data Controller:** Because NS8-AdvancedPolicyManager is self-hosted software, the operating organization is the sole Data Controller under Art. 4(7) EU GDPR. BLS-ISP has no access to your installation or stored data.
- **Backups:** NethServer 8 Restic backups capture `state/environment`, `state/secrets.env`, a consistent online SQLite snapshot (`state/apm.db.bak`), and the `apm-data` volume (excluding live SQLite WAL files and ephemeral `state/discovery_ldap.env`), encrypted in the administrator's own backup repository.
- **Deletion & Retention:** Administrators can revoke or delete enrolled devices, enrollment tokens, and policies directly in the Policy Web Console, or completely remove all module state and volumes using `remove-module --no-preserve <module_id>`.

### 5. License, Warranty & Contact

- **License:** Copyright (C) BLS-ISP. Licensed under the **GNU General Public License v3.0 or later (`GPL-3.0-or-later`)**. See [LICENSE](LICENSE) for full terms.
- **Warranty:** This software is distributed in the hope that it will be useful, but **WITHOUT ANY WARRANTY**, to the extent permitted by applicable law.
- **Contact & Issue Tracker:** `info@bls-isp.de` · [https://github.com/BLS-ISP/ns8-advancedpolicymanager/issues](https://github.com/BLS-ISP/ns8-advancedpolicymanager/issues)

---

<a id="deutsch"></a>
## Deutsch

### 1. 100 % Self-Hosted Betrieb — Keine Cloud-Dienste & keine Telemetrie

**NS8-AdvancedPolicyManager** läuft vollständig lokal (on-premises) als Rootless-Podman-Modul auf Ihrem eigenen **NethServer 8 (NS8)**-Cluster.

- **Keine externen Cloud-Dienste:** Richtlinienverwaltung, Verzeichnisabfragen, Simulation und Endgeräte-Check-ins erfolgen ausschließlich zwischen Ihren verwalteten Endgeräten und Ihrem eigenen NS8-Node.
- **Keine Telemetrie oder Drittanbieter-Tracking:** Weder das FastAPI-Backend noch die Policy-Web-GUI, die NS8-Cockpit-Oberfläche oder der plattformübergreifende Rust-Agent (`ns8-policy-agent`) senden Nutzungsdaten, Fehlerberichte oder Diagnosedaten an BLS-ISP oder Dritte.
- **Transportverschlüsselung:** HTTPS-Terminierung sowie optionale Let's-Encrypt-Zertifikate werden ausschließlich durch die lokale Traefik-Instanz Ihres NethServer 8 bereitgestellt, sofern vom Administrator aktiviert.

### 2. Lokal verarbeitete Daten

Sämtliche verarbeiteten Daten verbleiben ausschließlich auf Ihrer NethServer-8-Instanz und den angebundenen Endgeräten:

| Kategorie | Speicherort | Verarbeitete Daten & Zweck |
|---|---|---|
| **Verzeichnisabfragen (flüchtig)** | NS8 `ldapproxy` (nur im Arbeitsspeicher) | Lesezugriffe auf die angebundene NS8-**Samba-Active-Directory**- oder **OpenLDAP**-Benutzerdomäne: Benutzernamen, Anzeigenamen, Distinguished Names (DNs), Gruppennamen und Gruppenmitgliedschaften. Ausschließlicher Zweck: Admin-Authentifizierung (`ADMIN_GROUPS`), Richtlinienzuweisung und Live-Simulation. Verzeichnis-Passwörter werden live gegen LDAP/AD geprüft und **niemals** gespeichert. |
| **Richtlinien & Zuweisungen** | Podman-Volume `apm-data` (`/data/apm.db`, SQLite WAL) | Vom Administrator erstellte Richtlinien über die 4 Policy-Bereiche, Gerätegruppen, Prioritäts-Matrix-Zuweisungen sowie kurzlebige Idempotenz-Datensätze. |
| **Registrierte Endgeräte & Compliance** | Podman-Volume `apm-data` (`/data/apm.db`, SQLite WAL) | `hostname`, `os_family`, `os_version`, CPU-`arch`, `agent_version`, optionale `machine_id`, aktuell angemeldeter `current_user`, `applied_revision`, `compliance_status`, Regel-Compliance-Details, `last_seen_at`-Zeitstempel, Compliance-Ereignisprotokolle sowie kryptografisch gehashte Registrierungs- und Geräte-Tokens (`token_hash`, `device_token_hash`). |
| **Modulkonfiguration (nicht geheim)** | `~/.config/state/environment` & NS8-Cluster-Redis | Ausschließlich nicht-sensible Konfigurationswerte (Traefik-FQDN, `TRAEFIK_HTTP2HTTPS`, `TRAEFIK_LETS_ENCRYPT`, angebundene `LDAP_DOMAIN`, `LDAP_MODE`, `ADMIN_GROUPS`, `BOOTSTRAP_ADMIN_ENABLED`, `BOOTSTRAP_ADMIN_USERNAME`, `APM_PUBLIC_URL` sowie interne Pfade). |

### 3. Isolation von Geheimnissen & Zugangsdaten

Advanced Policy Manager trennt strikt zwischen regulärer Modulkonfiguration und geheimen Zugangsdaten:

- **Keine Geheimnisse in NS8-Cluster-Redis:** `JWT_SECRET`, `BOOTSTRAP_ADMIN_PASSWORD_HASH` und `LDAP_BIND_PASSWORD` werden **niemals** in Redis (`agent.set_env()`) oder `state/environment` abgelegt.
- **Persistente Instanz-Geheimnisse (`state/secrets.env`, Dateirechte `0600`):** `JWT_SECRET` (HMAC-SHA256-Signaturschlüssel für Admin-Sitzungen) sowie `BOOTSTRAP_ADMIN_PASSWORD_HASH` (PBKDF2-HMAC-SHA256 mit 260.000 Iterationen) liegen ausschließlich in `~/.config/state/secrets.env` mit strikten Eigentümerrechten (`0600`).
- **Flüchtige LDAP-Zugangsdaten (`state/discovery_ldap.env`, Dateirechte `0600`):** Bind-Zugangsdaten und Verbindungsdetails aus dem NS8 `ldapproxy` (`LDAP_HOST`, `LDAP_PORT`, `LDAP_SCHEMA`, `LDAP_TLS`, `LDAP_BASE_DN`, `LDAP_BIND_DN`, `LDAP_BIND_PASSWORD`) werden bei jedem Dienststart dynamisch durch `imageroot/bin/discover-ldap` ermittelt, atomar mit Dateirechten `0600` in `~/.config/state/discovery_ldap.env` geschrieben und über `imageroot/etc/state-exclude.conf` von Backups ausgeschlossen.

### 4. DSGVO-Verantwortlichkeit, Backups & Löschung

- **Verantwortliche Stelle:** Da NS8-AdvancedPolicyManager vollständig selbst betrieben wird, ist die betreibende Organisation alleinige Verantwortliche im Sinne von Art. 4 Nr. 7 DSGVO. BLS-ISP hat keinen Zugriff auf Ihre Installation oder gespeicherte Daten.
- **Backups:** NethServer-8-Restic-Backups sichern `state/environment`, `state/secrets.env`, einen konsistenten Online-SQLite-Snapshot (`state/apm.db.bak`) sowie das Volume `apm-data` (unter Ausschluss offener SQLite-WAL-Dateien und der flüchtigen `state/discovery_ldap.env`) verschlüsselt im konfigurierten Backup-Repository des Administrators.
- **Löschung:** Administratoren können registrierte Geräte, Registrierungs-Tokens und Richtlinien jederzeit in der Policy-Web-GUI entfernen oder sämtliche Moduldaten und Volumes vollständig per `remove-module --no-preserve <module_id>` löschen.

### 5. Lizenz, Gewährleistung & Kontakt

- **Lizenz:** Copyright (C) BLS-ISP. Veröffentlicht unter der **GNU General Public License v3.0 oder neuer (`GPL-3.0-or-later`)**. Vollständiger Lizenztext: [LICENSE](LICENSE).
- **Gewährleistung:** Die Software wird im gesetzlich zulässigen Umfang ohne jegliche ausdrückliche oder stillschweigende Gewährleistung bereitgestellt.
- **Kontakt & Problemverfolgung:** `info@bls-isp.de` · [https://github.com/BLS-ISP/ns8-advancedpolicymanager/issues](https://github.com/BLS-ISP/ns8-advancedpolicymanager/issues)
