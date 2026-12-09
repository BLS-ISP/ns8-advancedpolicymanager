"""Comprehensive NethServer 8 packaging, security, lifecycle, and Cockpit UI compliance tests."""

from __future__ import annotations

import ast
import hashlib
import io
import json
import os
import re
import runpy
import stat
import subprocess
import sys
import types
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
IMAGEROOT = REPO_ROOT / "imageroot"
UI_DIR = REPO_ROOT / "ui"

FORBIDDEN_REDIS_SECRET_KEYS = {
    "JWT_SECRET",
    "BOOTSTRAP_ADMIN_PASSWORD_HASH",
    "LDAP_BIND_PASSWORD",
}

LEGACY_SECRET_AND_LDAP_KEYS = {
    "JWT_SECRET",
    "BOOTSTRAP_ADMIN_PASSWORD_HASH",
    "LDAP_BIND_PASSWORD",
    "LDAP_HOST",
    "LDAP_PORT",
    "LDAP_SCHEMA",
    "LDAP_TLS",
    "LDAP_BASE_DN",
    "LDAP_BIND_DN",
}


def parse_env_file(path: Path) -> dict[str, str]:
    """Parse a KEY=VALUE env file (Podman --env-file format)."""
    assert path.is_file(), f"Expected env file does not exist: {path}"
    raw_bytes = path.read_bytes()
    assert b"\r" not in raw_bytes, f"Env file contains CR bytes: {path}"
    values: dict[str, str] = {}
    for raw_line in raw_bytes.decode("utf-8").splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#") or "=" not in raw_line:
            continue
        key, val = raw_line.split("=", 1)
        values[key.strip()] = val
    return values


def assert_secret_file_permissions(path: Path) -> None:
    """Assert 0600 permissions on POSIX platforms."""
    assert path.is_file(), f"Missing secret file: {path}"
    if os.name != "nt":
        mode = stat.S_IMODE(path.stat().st_mode)
        assert mode == 0o600, f"Expected mode 0600 for {path}, got {oct(mode)}"


class MockNs8Env:
    """In-memory mock for NethServer 8 `agent` and `agent.ldapproxy` Python packages."""

    def __init__(
        self,
        *,
        initial_env: dict[str, str] | None = None,
        route_in_use: bool = False,
        traefik_id: str | None = "traefik1",
        domains_list: list[str] | None = None,
        domains_detail: dict[str, dict[str, Any]] | None = None,
        get_domain_error: Exception | None = None,
        task_exit_code: int = 0,
    ) -> None:
        self.env: dict[str, str] = dict(initial_env or {})
        self.flushed_env: dict[str, str] = {}
        self.call_log: list[str] = []
        self.set_env_calls: list[tuple[str, str]] = []
        self.unset_env_calls: list[str] = []
        self.status_history: list[str] = []
        self.bound_domains_history: list[list[str]] = []
        self.tasks_calls: list[dict[str, Any]] = []
        self.route_in_use = route_in_use
        self.traefik_id = traefik_id
        self.domains_list = list(domains_list if domains_list is not None else ["ad.example.org"])
        self.domains_detail = dict(
            domains_detail
            or {
                "ad.example.org": {
                    "name": "ad.example.org",
                    "host": "127.0.0.1",
                    "port": 40123,
                    "schema": "ad",
                    "tls": False,
                    "base_dn": "dc=ad,dc=example,dc=org",
                    "bind_dn": "cn=ldapservice,cn=Users,dc=ad,dc=example,dc=org",
                    "bind_password": "secret-bind-password",
                },
                "ldap.example.org": {
                    "name": "ldap.example.org",
                    "host": "localhost",
                    "port": 40124,
                    "schema": "rfc2307",
                    "tls": True,
                    "base_dn": "dc=ldap,dc=example,dc=org",
                    "bind_dn": "",
                    "bind_password": "",
                },
            }
        )
        self.get_domain_error = get_domain_error
        self.task_exit_code = task_exit_code
        self.ldapproxy_get_domains_called = 0
        self.ldapproxy_get_domain_calls: list[str] = []
        self.last_stderr: str = ""

    def build_modules(self) -> tuple[types.ModuleType, types.ModuleType, types.ModuleType, types.ModuleType]:
        env_self = self

        agent_mod = types.ModuleType("agent")
        tasks_mod = types.ModuleType("agent.tasks")
        ldapproxy_mod = types.ModuleType("agent.ldapproxy")
        ldapclient_mod = types.ModuleType("agent.ldapclient")

        def set_env(key: str, value: str) -> None:
            env_self.call_log.append(f"set_env:{key}")
            env_self.set_env_calls.append((key, str(value)))
            env_self.env[key] = str(value)

        def unset_env(key: str) -> None:
            env_self.call_log.append(f"unset_env:{key}")
            env_self.unset_env_calls.append(key)
            env_self.env.pop(key, None)

        def dump_env() -> None:
            env_self.call_log.append("dump_env")
            env_self.flushed_env = dict(env_self.env)
            for key in env_self.unset_env_calls:
                if key not in env_self.flushed_env:
                    os.environ.pop(key, None)
            os.environ.update(env_self.flushed_env)

        def set_status(status: str) -> None:
            env_self.call_log.append(f"set_status:{status}")
            env_self.status_history.append(status)

        def http_route_in_use(domain: str) -> bool:
            env_self.call_log.append(f"http_route_in_use:{domain}")
            return env_self.route_in_use

        def bind_user_domains(domains: list[str]) -> None:
            env_self.call_log.append("bind_user_domains")
            env_self.bound_domains_history.append(list(domains))

        def resolve_agent_id(pattern: str) -> str | None:
            env_self.call_log.append(f"resolve_agent_id:{pattern}")
            if pattern == "traefik@node":
                return env_self.traefik_id
            return pattern

        def assert_exp(expr: bool, msg: str = "Assertion failed") -> None:
            if not expr:
                raise AssertionError(msg)

        def tasks_run(*, agent_id: str, action: str, data: dict[str, Any] | None = None) -> dict[str, Any]:
            env_self.call_log.append(f"tasks.run:{agent_id}:{action}")
            env_self.tasks_calls.append(
                {"agent_id": agent_id, "action": action, "data": data}
            )
            return {"exit_code": env_self.task_exit_code, "output": ""}

        class Ldapproxy:
            def get_domains_list(self) -> list[str]:
                env_self.ldapproxy_get_domains_called += 1
                return list(env_self.domains_list)

            def get_domain(self, name: str) -> dict[str, Any]:
                env_self.ldapproxy_get_domain_calls.append(name)
                if env_self.get_domain_error is not None:
                    raise env_self.get_domain_error
                if name not in env_self.domains_detail:
                    raise KeyError(f"Unknown domain: {name}")
                return dict(env_self.domains_detail[name])

        tasks_mod.run = tasks_run
        ldapproxy_mod.Ldapproxy = Ldapproxy

        class Ldapclient:
            def __init__(self, **domparams: Any) -> None:
                self.domparams = domparams

            @classmethod
            def factory(cls, **domparams: Any) -> "Ldapclient":
                return cls(**domparams)

            def list_groups(self) -> list[dict[str, Any]]:
                if self.domparams.get("schema") == "rfc2307":
                    return [
                        {"group": "buchhaltung", "description": "Accounting", "users": ["m.mueller"]},
                        {"group": "admins", "description": "LDAP Admins", "users": ["admin1", "admin2"]},
                    ]
                return [
                    {"group": "Buchhaltung", "description": "Finanzabteilung", "users": ["m.mueller"]},
                    {"group": "Domain Admins", "description": "Designated administrators of the domain", "users": ["administrator"]},
                    {"group": "IT-Admins", "description": "IT Operations", "users": ["administrator", "s.weber"]},
                ]

        ldapclient_mod.Ldapclient = Ldapclient

        agent_mod.SD_EMERG = "<0>"
        agent_mod.SD_ALERT = "<1>"
        agent_mod.SD_CRIT = "<2>"
        agent_mod.SD_ERR = "<3>"
        agent_mod.SD_WARNING = "<4>"
        agent_mod.SD_NOTICE = "<5>"
        agent_mod.SD_INFO = "<6>"
        agent_mod.SD_DEBUG = "<7>"

        agent_mod.set_env = set_env
        agent_mod.unset_env = unset_env
        agent_mod.dump_env = dump_env
        agent_mod.set_status = set_status
        agent_mod.http_route_in_use = http_route_in_use
        agent_mod.bind_user_domains = bind_user_domains
        agent_mod.resolve_agent_id = resolve_agent_id
        agent_mod.assert_exp = assert_exp
        agent_mod.tasks = tasks_mod
        agent_mod.ldapproxy = ldapproxy_mod
        agent_mod.ldapclient = ldapclient_mod

        return agent_mod, tasks_mod, ldapproxy_mod, ldapclient_mod


def run_imageroot_script(
    monkeypatch: pytest.MonkeyPatch,
    rel_path: str,
    mock_ns8: MockNs8Env,
    *,
    state_dir: Path | None = None,
    stdin_data: Any = None,
    subprocess_handler: Any = None,
) -> tuple[str, int]:
    """Execute an imageroot Python script in-process with mocked NS8 modules & clean env."""
    script_path = IMAGEROOT / rel_path
    assert script_path.is_file(), f"Missing script: {script_path}"

    agent_mod, tasks_mod, ldapproxy_mod, ldapclient_mod = mock_ns8.build_modules()
    monkeypatch.setitem(sys.modules, "agent", agent_mod)
    monkeypatch.setitem(sys.modules, "agent.tasks", tasks_mod)
    monkeypatch.setitem(sys.modules, "agent.ldapproxy", ldapproxy_mod)
    monkeypatch.setitem(sys.modules, "agent.ldapclient", ldapclient_mod)

    # Isolate relevant environment variables
    managed_prefixes = (
        "AGENT_STATE_DIR",
        "APM_",
        "LDAP_",
        "TRAEFIK_",
        "BOOTSTRAP_",
        "JWT_",
        "ADMIN_GROUPS",
        "TCP_PORT",
        "MODULE_ID",
        "ADVANCEDPOLICYMANAGER_",
    )
    for key in list(os.environ.keys()):
        if key.startswith(managed_prefixes):
            monkeypatch.delenv(key, raising=False)
    for key, val in mock_ns8.env.items():
        monkeypatch.setenv(key, str(val))
    if state_dir is not None:
        monkeypatch.setenv("AGENT_STATE_DIR", str(state_dir))

    if stdin_data is None:
        raw_in = ""
    elif isinstance(stdin_data, str):
        raw_in = stdin_data
    else:
        raw_in = json.dumps(stdin_data)

    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()
    monkeypatch.setattr(sys, "stdin", io.StringIO(raw_in))
    monkeypatch.setattr(sys, "stdout", stdout_buf)
    monkeypatch.setattr(sys, "stderr", stderr_buf)

    if subprocess_handler is not None:
        monkeypatch.setattr(subprocess, "run", subprocess_handler)

    exit_code = 0
    try:
        runpy.run_path(str(script_path), run_name="__main__")
    except SystemExit as exc:
        exit_code = int(exc.code) if exc.code is not None else 0

    mock_ns8.last_stderr = stderr_buf.getvalue()
    return stdout_buf.getvalue(), exit_code


# ---------------------------------------------------------------------------
# 1. NS8 Architectural & Static Compliance Rules
# ---------------------------------------------------------------------------


def test_never_overrides_core_get_status() -> None:
    """NS8 Rule #1: imageroot/actions/get-status MUST NEVER exist."""
    assert not (IMAGEROOT / "actions" / "get-status").exists()


def test_strict_lf_line_endings_across_imageroot_and_container_files() -> None:
    """NS8 Rule #8: All imageroot/ files, Containerfiles, and build-images.sh must use LF only."""
    targets = [p for p in IMAGEROOT.rglob("*") if p.is_file()]
    for root_file in ("Containerfile", "Containerfile.app", "build-images.sh"):
        path = REPO_ROOT / root_file
        assert path.is_file(), f"Missing {root_file}"
        targets.append(path)

    crlf_files = [str(p.relative_to(REPO_ROOT)) for p in targets if b"\r" in p.read_bytes()]
    assert crlf_files == [], f"Files contain CRLF (\\r) bytes: {crlf_files}"


def test_all_executable_scripts_have_clean_shebang_valid_ast_and_dump_env_discipline() -> None:
    """NS8 Rules #2 & #8: Clean LF shebangs, valid Python AST, dump_env() after set_env()/unset_env()."""
    script_globs = [
        "actions/*/[0-9]*",
        "events/*/[0-9]*",
        "bin/*",
        "update-module.d/*",
    ]
    found_scripts: list[Path] = []
    for pattern in script_globs:
        found_scripts.extend(p for p in IMAGEROOT.glob(pattern) if p.is_file())

    assert len(found_scripts) >= 14
    assert (IMAGEROOT / "bin" / "discover-ldap").is_file()
    assert (IMAGEROOT / "update-module.d" / "10migrate_secrets").is_file()
    assert (IMAGEROOT / "update-module.d" / "20restart_service").is_file()
    assert not (IMAGEROOT / "update-module.d" / "20pull_images").exists()

    for script in found_scripts:
        text = script.read_text(encoding="utf-8")
        first_line = text.split("\n", 1)[0]
        assert first_line.startswith("#!/"), f"Missing shebang in {script}"
        if "python3" in first_line:
            ast.parse(text, filename=str(script))
        if "agent.set_env(" in text or "agent.unset_env(" in text:
            assert "agent.dump_env()" in text, (
                f"{script.relative_to(REPO_ROOT)} mutates agent env without agent.dump_env()"
            )


def test_no_imageroot_script_persists_secrets_via_agent_set_env() -> None:
    """Security rule: NEVER call agent.set_env() for JWT_SECRET, BOOTSTRAP_ADMIN_PASSWORD_HASH, or LDAP_BIND_PASSWORD."""
    forbidden_patterns = [
        re.compile(r'agent\.set_env\(\s*["\']JWT_SECRET["\']'),
        re.compile(r'agent\.set_env\(\s*["\']BOOTSTRAP_ADMIN_PASSWORD_HASH["\']'),
        re.compile(r'agent\.set_env\(\s*["\']LDAP_BIND_PASSWORD["\']'),
    ]
    for path in IMAGEROOT.rglob("*"):
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8")
        for pattern in forbidden_patterns:
            assert not pattern.search(text), (
                f"Forbidden secret persistence via agent.set_env() in {path.relative_to(REPO_ROOT)}"
            )


def test_systemd_unit_rootless_podman_compliance() -> None:
    """NS8 Rules #3 & #5 + 1.2.0 security: no :latest fallback, discover-ldap ExecStartPre, 3 env-files."""
    unit_path = IMAGEROOT / "systemd" / "user" / "advancedpolicymanager.service"
    assert unit_path.is_file()
    content = unit_path.read_text(encoding="utf-8")

    assert "Environment=ADVANCEDPOLICYMANAGER_APP_IMAGE=" not in content
    assert ":latest" not in content
    assert "EnvironmentFile=-%S/state/agent.env" in content
    assert "EnvironmentFile=%S/state/environment" in content
    assert "ExecStartPre=/usr/local/bin/runagent discover-ldap" in content
    assert "--pull=missing" in content
    assert "--pull=always" not in content
    assert "--network=slirp4netns:allow_host_loopback=true" in content
    assert "-p 127.0.0.1:${TCP_PORT}:8080" in content
    assert "0.0.0.0:${TCP_PORT}" not in content
    assert "-v apm-data:/data:Z" in content
    assert "--env-file=%S/state/environment" in content
    assert "--env-file=%S/state/secrets.env" in content
    assert "--env-file=%S/state/discovery_ldap.env" in content
    assert (
        content.index("--env-file=%S/state/environment")
        < content.index("--env-file=%S/state/secrets.env")
        < content.index("--env-file=%S/state/discovery_ldap.env")
    )
    assert "${ADVANCEDPOLICYMANAGER_APP_IMAGE}" in content


def test_backup_include_and_exclude_conf_compliance() -> None:
    """Restic backup includes secrets.env + apm.db.bak + volume, excludes live sqlite files and discovery_ldap.env."""
    state_inc = (IMAGEROOT / "etc" / "state-include.conf").read_text(encoding="utf-8")
    inc_lines = {line.strip() for line in state_inc.splitlines() if line.strip() and not line.strip().startswith("#")}
    assert "state/environment" in inc_lines
    assert "state/secrets.env" in inc_lines
    assert "state/apm.db.bak" in inc_lines
    assert "volumes/apm-data" in inc_lines

    exclude_path = IMAGEROOT / "etc" / "state-exclude.conf"
    assert exclude_path.is_file()
    state_exc = exclude_path.read_text(encoding="utf-8")
    exc_lines = {line.strip() for line in state_exc.splitlines() if line.strip() and not line.strip().startswith("#")}
    assert "volumes/apm-data/apm.db*" in exc_lines
    assert "state/discovery_ldap.env" in exc_lines


def test_containerfiles_and_build_script_compliance() -> None:
    """Verify Containerfile (FROM scratch + Rule #8), Containerfile.app, and build-images.sh."""
    cf_module = (REPO_ROOT / "Containerfile").read_text(encoding="utf-8")
    assert "FROM scratch" in cf_module
    assert "sed -i 's/\\r$//'" in cf_module
    assert "chmod +x" in cf_module
    assert "/imageroot" in cf_module
    assert "/ui" in cf_module
    assert "traefik@node:routeadm" in cf_module
    assert "cluster:accountconsumer" in cf_module
    assert 'org.nethserver.tcp-ports-demand="1"' in cf_module
    assert 'org.nethserver.rootfull="0"' in cf_module
    assert "org.nethserver.images=" in cf_module

    cf_app = (REPO_ROOT / "Containerfile.app").read_text(encoding="utf-8")
    assert "docker.io/library/python:3.12-slim-trixie" in cf_app
    assert "bookworm" not in cf_app.lower()
    assert "apt-get upgrade -y" in cf_app
    assert "/opt/venv" in cf_app
    assert "ensurepip" in cf_app
    assert "requirements-runtime.txt" in cf_app
    assert "/app/web_dist" in cf_app
    assert "/app/agent_artifacts/binaries/linux/x86_64/ns8-policy-agent" in cf_app
    assert "/app/agent_artifacts/installers/" in cf_app
    assert '"uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080"' in cf_app

    req_runtime = (REPO_ROOT / "backend" / "requirements-runtime.txt").read_text(encoding="utf-8")
    assert "pytest" not in req_runtime.lower()

    build_sh = (REPO_ROOT / "build-images.sh").read_text(encoding="utf-8")
    assert build_sh.startswith("#!/bin/bash\n")
    assert "Containerfile.app" in build_sh
    assert "Containerfile" in build_sh


def test_validate_input_schema_is_valid() -> None:
    schema_path = IMAGEROOT / "actions" / "configure-module" / "validate-input.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    assert schema["type"] == "object"
    assert set(schema["required"]) >= {"host", "http2https", "lets_encrypt"}
    expected_props = {
        "host",
        "http2https",
        "lets_encrypt",
        "ldap_domain",
        "admin_groups",
        "bootstrap_admin_enabled",
        "bootstrap_admin_username",
        "bootstrap_admin_password",
    }
    assert expected_props.issubset(schema["properties"].keys())


def test_cockpit_ui_compliance_and_i18n_keys() -> None:
    """Verify NS8 Cockpit UI rules (no createSuccessNotificationForApp, en+de i18n, Launch20)."""
    main_js = (UI_DIR / "src" / "main.js").read_text(encoding="utf-8")
    assert 'fallbackLocale: "en"' in main_js
    assert "en:" in main_js and "de:" in main_js

    required_keys = [
        ("action", "list-installed-modules"),
        ("task", "cannot_create_task"),
        ("error", "cannot_retrieve_installed_modules"),
        ("error", "cannot_retrieve_module_info"),
    ]
    for lang in ("en", "de"):
        i18n_file = UI_DIR / "public" / "i18n" / lang / "translation.json"
        assert i18n_file.is_file(), f"Missing {lang} translation.json"
        data = json.loads(i18n_file.read_text(encoding="utf-8"))
        for section, key in required_keys:
            assert section in data and key in data[section], (
                f"Missing required NS8 i18n key {section}.{key} in {lang}/translation.json"
            )

    # Never call createSuccessNotificationForApp anywhere in ui/src
    for src_file in (UI_DIR / "src").rglob("*"):
        if src_file.is_file() and src_file.suffix.lower() in {".js", ".ts", ".vue", ".css", ".json"}:
            txt = src_file.read_text(encoding="utf-8")
            assert "createSuccessNotificationForApp" not in txt, (
                f"Forbidden createSuccessNotificationForApp found in {src_file}"
            )

    status_vue = (UI_DIR / "src" / "views" / "Status.vue").read_text(encoding="utf-8")
    assert '"get-status"' in status_vue
    assert '"get-configuration"' in status_vue
    assert "<Launch20" in status_vue
    assert re.search(r"components\s*:\s*\{[^}]*Launch20", status_vue)

    settings_vue = (UI_DIR / "src" / "views" / "Settings.vue").read_text(encoding="utf-8")
    assert '"configure-module"' in settings_vue
    for field_name in (
        "host",
        "lets_encrypt",
        "http2https",
        "ldap_domain",
        "admin_groups",
        "bootstrap_admin_enabled",
        "bootstrap_admin_username",
        "bootstrap_admin_password",
    ):
        assert field_name in settings_vue


# ---------------------------------------------------------------------------
# 2. Action, Event, Discovery & Lifecycle Behavioral Unit Tests
# ---------------------------------------------------------------------------


def test_create_module_20initialize_writes_jwt_secret_to_secrets_env_only(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    mock_ns8 = MockNs8Env()
    _, exit_code = run_imageroot_script(
        monkeypatch,
        "actions/create-module/20initialize",
        mock_ns8,
        state_dir=tmp_path,
    )
    assert exit_code == 0
    assert mock_ns8.call_log[-1] == "dump_env"

    flushed = mock_ns8.flushed_env
    assert FORBIDDEN_REDIS_SECRET_KEYS.isdisjoint(flushed.keys())
    assert FORBIDDEN_REDIS_SECRET_KEYS.isdisjoint({k for k, _ in mock_ns8.set_env_calls})
    assert flushed["ADMIN_GROUPS"] == "Domain Admins,admins"
    assert flushed["BOOTSTRAP_ADMIN_ENABLED"] == "true"
    assert flushed["BOOTSTRAP_ADMIN_USERNAME"] == "admin"
    assert flushed["APM_PORT"] == "8080"
    assert flushed["APM_DATA_DIR"] == "/data"
    assert flushed["APM_STATIC_DIR"] == "/app/web_dist"
    assert flushed["APM_AGENT_ARTIFACTS_DIR"] == "/app/agent_artifacts"
    assert flushed["LDAP_MODE"] == "mock"

    secrets_file = tmp_path / "secrets.env"
    assert_secret_file_permissions(secrets_file)
    secrets_env = parse_env_file(secrets_file)
    first_jwt = secrets_env["JWT_SECRET"]
    assert re.fullmatch(r"[0-9a-f]{64}", first_jwt)

    # Re-running 20initialize preserves the existing JWT_SECRET
    mock_ns8_second = MockNs8Env()
    _, exit_code_2 = run_imageroot_script(
        monkeypatch,
        "actions/create-module/20initialize",
        mock_ns8_second,
        state_dir=tmp_path,
    )
    assert exit_code_2 == 0
    assert parse_env_file(secrets_file)["JWT_SECRET"] == first_jwt


def test_get_configuration_20read_checks_secrets_env_with_env_fallback(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    base_env = {
        "TRAEFIK_HOST": "policies.example.org",
        "TRAEFIK_HTTP2HTTPS": "true",
        "TRAEFIK_LETS_ENCRYPT": "false",
        "LDAP_DOMAIN": "ad.example.org",
        "ADMIN_GROUPS": "Domain Admins,IT-Admins",
        "BOOTSTRAP_ADMIN_ENABLED": "true",
        "BOOTSTRAP_ADMIN_USERNAME": "emergency-admin",
        "APM_PUBLIC_URL": "https://policies.example.org",
    }

    # 1. Without secrets.env or legacy env var -> bootstrap_admin_password_configured is False
    mock_empty = MockNs8Env(
        initial_env=base_env,
        domains_list=["ad.example.org", "ldap.example.org"],
    )
    stdout_empty, code_empty = run_imageroot_script(
        monkeypatch,
        "actions/get-configuration/20read",
        mock_empty,
        state_dir=tmp_path,
    )
    assert code_empty == 0
    assert mock_empty.ldapproxy_get_domains_called == 1
    payload = json.loads(stdout_empty)
    assert payload["host"] == "policies.example.org"
    assert payload["http2https"] is True
    assert payload["lets_encrypt"] is False
    assert payload["ldap_domain"] == "ad.example.org"
    assert payload["admin_groups"] == "Domain Admins,IT-Admins"
    assert payload["bootstrap_admin_enabled"] is True
    assert payload["bootstrap_admin_username"] == "emergency-admin"
    assert payload["bootstrap_admin_password_configured"] is False
    assert payload["app_url"] == "https://policies.example.org"
    assert payload["user_domains"] == [
        {"name": "ad.example.org", "schema": "ad"},
        {"name": "ldap.example.org", "schema": "rfc2307"},
    ]
    assert [g["group"] for g in payload["discovered_groups"]] == [
        "Domain Admins",
        "IT-Admins",
        "Buchhaltung",
    ]

    # 2. Legacy os.environ fallback -> bootstrap_admin_password_configured is True
    legacy_env = dict(base_env)
    legacy_env["BOOTSTRAP_ADMIN_PASSWORD_HASH"] = "pbkdf2:sha256:260000$legacy$hash"
    mock_legacy = MockNs8Env(initial_env=legacy_env)
    stdout_legacy, code_legacy = run_imageroot_script(
        monkeypatch,
        "actions/get-configuration/20read",
        mock_legacy,
        state_dir=tmp_path,
    )
    assert code_legacy == 0
    assert json.loads(stdout_legacy)["bootstrap_admin_password_configured"] is True

    # 3. Preferred state/secrets.env -> True even when absent from os.environ
    (tmp_path / "secrets.env").write_text(
        "JWT_SECRET=" + ("a" * 64) + "\nBOOTSTRAP_ADMIN_PASSWORD_HASH=pbkdf2:sha256:260000$s$d\n",
        encoding="utf-8",
        newline="\n",
    )
    mock_sec = MockNs8Env(initial_env=base_env)
    stdout_sec, code_sec = run_imageroot_script(
        monkeypatch,
        "actions/get-configuration/20read",
        mock_sec,
        state_dir=tmp_path,
    )
    assert code_sec == 0
    payload_sec = json.loads(stdout_sec)
    assert payload_sec["bootstrap_admin_password_configured"] is True
    assert "pbkdf2:" not in stdout_sec


def test_list_domain_groups_20read(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    mock_ns8 = MockNs8Env(initial_env={"LDAP_DOMAIN": "ad.example.org"})

    # 1. Explicit Samba AD domain query sorts admin candidates first
    stdout_ad, code_ad = run_imageroot_script(
        monkeypatch,
        "actions/list-domain-groups/20read",
        mock_ns8,
        state_dir=tmp_path,
        stdin_data={"domain": "ad.example.org"},
    )
    assert code_ad == 0
    res_ad = json.loads(stdout_ad)
    assert res_ad["domain"] == "ad.example.org"
    assert res_ad["schema"] == "ad"
    assert res_ad["error"] is None
    assert [g["group"] for g in res_ad["groups"]] == [
        "Domain Admins",
        "IT-Admins",
        "Buchhaltung",
    ]
    assert res_ad["groups"][0]["is_admin_candidate"] is True
    assert res_ad["groups"][0]["user_count"] == 1
    assert res_ad["groups"][2]["is_admin_candidate"] is False

    # 2. OpenLDAP domain query
    stdout_ldap, code_ldap = run_imageroot_script(
        monkeypatch,
        "actions/list-domain-groups/20read",
        mock_ns8,
        state_dir=tmp_path,
        stdin_data={"domain": "ldap.example.org"},
    )
    assert code_ldap == 0
    res_ldap = json.loads(stdout_ldap)
    assert res_ldap["schema"] == "rfc2307"
    assert [g["group"] for g in res_ldap["groups"]] == ["admins", "buchhaltung"]

    # 3. Unknown domain returns structured error without crashing
    stdout_err, code_err = run_imageroot_script(
        monkeypatch,
        "actions/list-domain-groups/20read",
        mock_ns8,
        state_dir=tmp_path,
        stdin_data={"domain": "missing.example.org"},
    )
    assert code_err == 0
    res_err = json.loads(stdout_err)
    assert res_err["groups"] == []
    assert "user_domain_not_found" in str(res_err["error"])


def test_configure_module_01hostname_validation_collision_exits_2(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    mock_ns8 = MockNs8Env(
        initial_env={"TRAEFIK_HOST": ""},
        route_in_use=True,
    )
    stdout, exit_code = run_imageroot_script(
        monkeypatch,
        "actions/configure-module/01hostname-validation",
        mock_ns8,
        state_dir=tmp_path,
        stdin_data={"host": "taken.example.org", "http2https": True, "lets_encrypt": False},
    )
    assert exit_code == 2
    assert mock_ns8.status_history == ["validation-failed"]
    errors = json.loads(stdout)
    assert isinstance(errors, list) and len(errors) == 1
    assert errors[0]["field"] == "host"
    assert errors[0]["value"] == "taken.example.org"
    assert errors[0]["error"] == "hostname_already_used_in_traefik"


def test_configure_module_01hostname_validation_allows_unchanged_or_free_host(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    mock_same = MockNs8Env(
        initial_env={"TRAEFIK_HOST": "policies.example.org"},
        route_in_use=True,
    )
    stdout_same, code_same = run_imageroot_script(
        monkeypatch,
        "actions/configure-module/01hostname-validation",
        mock_same,
        state_dir=tmp_path,
        stdin_data={"host": "policies.example.org", "http2https": True, "lets_encrypt": False},
    )
    assert code_same == 0
    assert stdout_same == ""

    mock_free = MockNs8Env(
        initial_env={"TRAEFIK_HOST": "old.example.org"},
        route_in_use=False,
    )
    stdout_free, code_free = run_imageroot_script(
        monkeypatch,
        "actions/configure-module/01hostname-validation",
        mock_free,
        state_dir=tmp_path,
        stdin_data={"host": "new.example.org", "http2https": True, "lets_encrypt": False},
    )
    assert code_free == 0
    assert stdout_free == ""


def test_configure_module_20configure_isolates_secrets_and_scrubs_legacy_keys(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    existing_jwt = "a" * 64
    mock_ns8 = MockNs8Env(
        initial_env={
            "MODULE_ID": "advancedpolicymanager1",
            "TCP_PORT": "20145",
            "APM_PORT": "8080",
            "APM_DATA_DIR": "/data",
            # Legacy keys from v1.0/v1.1 that must be scrubbed from Redis
            "JWT_SECRET": existing_jwt,
            "BOOTSTRAP_ADMIN_PASSWORD_HASH": "pbkdf2:sha256:260000$old$oldhash",
            "LDAP_BIND_PASSWORD": "legacy-secret-password",
            "LDAP_HOST": "10.0.2.2",
            "LDAP_PORT": "40123",
            "LDAP_SCHEMA": "ad",
            "LDAP_TLS": "false",
            "LDAP_BASE_DN": "dc=ad,dc=example,dc=org",
            "LDAP_BIND_DN": "cn=old,dc=ad,dc=example,dc=org",
        }
    )

    _, exit_code = run_imageroot_script(
        monkeypatch,
        "actions/configure-module/20configure",
        mock_ns8,
        state_dir=tmp_path,
        stdin_data={
            "host": "policies.example.org",
            "http2https": True,
            "lets_encrypt": True,
            "ldap_domain": "ad.example.org",
            "admin_groups": "Domain Admins,IT-Admins",
            "bootstrap_admin_enabled": True,
            "bootstrap_admin_username": "admin",
            "bootstrap_admin_password": "StrongEmergencyPassword!99",
        },
    )
    assert exit_code == 0
    assert mock_ns8.bound_domains_history == [["ad.example.org"]]
    assert mock_ns8.ldapproxy_get_domain_calls == ["ad.example.org"]
    assert "dump_env" in mock_ns8.call_log

    # Zero secrets or dynamic LDAP endpoint keys set via agent.set_env()
    set_keys = {k for k, _ in mock_ns8.set_env_calls}
    assert LEGACY_SECRET_AND_LDAP_KEYS.isdisjoint(set_keys)
    # Every legacy key was scrubbed via agent.unset_env()
    assert set(mock_ns8.unset_env_calls) == LEGACY_SECRET_AND_LDAP_KEYS

    flushed = mock_ns8.flushed_env
    assert LEGACY_SECRET_AND_LDAP_KEYS.isdisjoint(flushed.keys())
    assert flushed["LDAP_MODE"] == "ldapproxy"
    assert flushed["LDAP_DOMAIN"] == "ad.example.org"
    assert flushed["APM_PUBLIC_URL"] == "https://policies.example.org"
    assert flushed["ADMIN_GROUPS"] == "Domain Admins,IT-Admins"
    assert flushed["BOOTSTRAP_ADMIN_ENABLED"] == "true"
    assert flushed["BOOTSTRAP_ADMIN_USERNAME"] == "admin"
    assert "BOOTSTRAP_ADMIN_PASSWORD" not in flushed

    # Secrets are stored strictly in state/secrets.env (0600)
    secrets_file = tmp_path / "secrets.env"
    assert_secret_file_permissions(secrets_file)
    secrets_env = parse_env_file(secrets_file)
    assert secrets_env["JWT_SECRET"] == existing_jwt
    pw_hash = secrets_env["BOOTSTRAP_ADMIN_PASSWORD_HASH"]
    assert pw_hash.startswith("pbkdf2:sha256:260000$")
    _, _, rest = pw_hash.split(":", 2)
    iters_str, salt, digest_hex = rest.split("$")
    expected_dk = hashlib.pbkdf2_hmac(
        "sha256",
        b"StrongEmergencyPassword!99",
        salt.encode("utf-8"),
        int(iters_str),
    ).hex()
    assert digest_hex == expected_dk

    # Verify Traefik set-route call
    assert mock_ns8.tasks_calls == [
        {
            "agent_id": "traefik1",
            "action": "set-route",
            "data": {
                "instance": "advancedpolicymanager1",
                "url": "http://127.0.0.1:20145",
                "host": "policies.example.org",
                "lets_encrypt": True,
                "http2https": True,
            },
        }
    ]

    # Re-configuring without a new password and with empty ldap_domain preserves secrets.env
    mock_mock_mode = MockNs8Env(
        initial_env={
            "MODULE_ID": "advancedpolicymanager1",
            "TCP_PORT": "20145",
        }
    )
    _, exit_code_2 = run_imageroot_script(
        monkeypatch,
        "actions/configure-module/20configure",
        mock_mock_mode,
        state_dir=tmp_path,
        stdin_data={
            "host": "policies.example.org",
            "http2https": False,
            "lets_encrypt": False,
            "ldap_domain": "",
            "bootstrap_admin_enabled": True,
            "bootstrap_admin_username": "admin",
        },
    )
    assert exit_code_2 == 0
    assert mock_mock_mode.bound_domains_history == [[]]
    assert mock_mock_mode.flushed_env["LDAP_MODE"] == "mock"
    assert mock_mock_mode.flushed_env["LDAP_DOMAIN"] == ""
    assert parse_env_file(secrets_file)["JWT_SECRET"] == existing_jwt
    assert parse_env_file(secrets_file)["BOOTSTRAP_ADMIN_PASSWORD_HASH"] == pw_hash


def test_bin_discover_ldap_resolves_rewrites_mock_and_graceful_fallback(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    # 1. Bound Samba AD domain (127.0.0.1 -> 10.0.2.2) + auto-creates secrets.env
    mock_ad = MockNs8Env(initial_env={"LDAP_DOMAIN": "ad.example.org"})
    _, code_ad = run_imageroot_script(
        monkeypatch,
        "bin/discover-ldap",
        mock_ad,
        state_dir=tmp_path,
    )
    assert code_ad == 0
    assert mock_ad.set_env_calls == []
    assert mock_ad.ldapproxy_get_domain_calls == ["ad.example.org"]

    secrets_file = tmp_path / "secrets.env"
    discovery_file = tmp_path / "discovery_ldap.env"
    assert_secret_file_permissions(secrets_file)
    assert_secret_file_permissions(discovery_file)

    secrets_env = parse_env_file(secrets_file)
    generated_jwt = secrets_env["JWT_SECRET"]
    assert re.fullmatch(r"[0-9a-f]{64}", generated_jwt)

    disc_ad = parse_env_file(discovery_file)
    assert disc_ad == {
        "LDAP_MODE": "ldapproxy",
        "LDAP_DOMAIN": "ad.example.org",
        "LDAP_SCHEMA": "ad",
        "LDAP_HOST": "10.0.2.2",
        "LDAP_PORT": "40123",
        "LDAP_TLS": "false",
        "LDAP_BASE_DN": "dc=ad,dc=example,dc=org",
        "LDAP_BIND_DN": "cn=ldapservice,cn=Users,dc=ad,dc=example,dc=org",
        "LDAP_BIND_PASSWORD": "secret-bind-password",
    }

    # 2. Bound OpenLDAP domain (localhost -> 10.0.2.2, tls=True) preserves JWT_SECRET
    mock_ldap = MockNs8Env(initial_env={"LDAP_DOMAIN": "ldap.example.org"})
    _, code_ldap = run_imageroot_script(
        monkeypatch,
        "bin/discover-ldap",
        mock_ldap,
        state_dir=tmp_path,
    )
    assert code_ldap == 0
    assert parse_env_file(secrets_file)["JWT_SECRET"] == generated_jwt
    disc_ldap = parse_env_file(discovery_file)
    assert disc_ldap["LDAP_MODE"] == "ldapproxy"
    assert disc_ldap["LDAP_DOMAIN"] == "ldap.example.org"
    assert disc_ldap["LDAP_SCHEMA"] == "rfc2307"
    assert disc_ldap["LDAP_HOST"] == "10.0.2.2"
    assert disc_ldap["LDAP_PORT"] == "40124"
    assert disc_ldap["LDAP_TLS"] == "true"

    # 3. Empty LDAP_DOMAIN writes LDAP_MODE=mock and empty LDAP vars
    mock_empty = MockNs8Env(initial_env={"LDAP_DOMAIN": ""})
    _, code_empty = run_imageroot_script(
        monkeypatch,
        "bin/discover-ldap",
        mock_empty,
        state_dir=tmp_path,
    )
    assert code_empty == 0
    disc_empty = parse_env_file(discovery_file)
    assert disc_empty == {
        "LDAP_MODE": "mock",
        "LDAP_DOMAIN": "",
        "LDAP_SCHEMA": "",
        "LDAP_HOST": "",
        "LDAP_PORT": "",
        "LDAP_TLS": "false",
        "LDAP_BASE_DN": "",
        "LDAP_BIND_DN": "",
        "LDAP_BIND_PASSWORD": "",
    }

    # 4. Ldapproxy().get_domain failure logs SD_WARNING to stderr and writes safe fallback
    mock_fail = MockNs8Env(
        initial_env={"LDAP_DOMAIN": "missing.example.org"},
        get_domain_error=RuntimeError("ldapproxy unavailable during restore"),
    )
    _, code_fail = run_imageroot_script(
        monkeypatch,
        "bin/discover-ldap",
        mock_fail,
        state_dir=tmp_path,
    )
    assert code_fail == 0
    assert "<4>" in mock_fail.last_stderr
    assert "missing.example.org" in mock_fail.last_stderr
    disc_fail = parse_env_file(discovery_file)
    assert disc_fail["LDAP_MODE"] == "ldapproxy"
    assert disc_fail["LDAP_DOMAIN"] == "missing.example.org"
    assert disc_fail["LDAP_HOST"] == ""
    assert disc_fail["LDAP_BIND_PASSWORD"] == ""
    assert disc_fail["LDAP_TLS"] == "false"


def test_configure_module_80start_services(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    calls: list[list[str]] = []

    def fake_run_inactive(cmd: list[str], **kwargs: Any) -> MagicMock:
        calls.append(list(cmd))
        res = MagicMock()
        res.returncode = 3 if "is-active" in cmd else 0
        return res

    mock_ns8 = MockNs8Env()
    _, code = run_imageroot_script(
        monkeypatch,
        "actions/configure-module/80start_services",
        mock_ns8,
        state_dir=tmp_path,
        subprocess_handler=fake_run_inactive,
    )
    assert code == 0
    assert ["systemctl", "--user", "enable", "--now", "advancedpolicymanager.service"] in calls


def test_destroy_module_20destroy(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    calls: list[list[str]] = []

    def fake_run(cmd: list[str], **kwargs: Any) -> MagicMock:
        calls.append(list(cmd))
        res = MagicMock()
        res.returncode = 0
        return res

    mock_ns8 = MockNs8Env(initial_env={"MODULE_ID": "advancedpolicymanager1"})
    _, code = run_imageroot_script(
        monkeypatch,
        "actions/destroy-module/20destroy",
        mock_ns8,
        state_dir=tmp_path,
        subprocess_handler=fake_run,
    )
    assert code == 0
    assert mock_ns8.bound_domains_history == [[]]
    assert mock_ns8.tasks_calls == [
        {
            "agent_id": "traefik1",
            "action": "delete-route",
            "data": {"instance": "advancedpolicymanager1"},
        }
    ]
    assert ["systemctl", "--user", "disable", "--now", "advancedpolicymanager.service"] in calls


def test_restore_module_06copyenv_and_50configure_migrates_secrets_and_disables_lets_encrypt(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    # Step 1: 06copyenv from a legacy backup containing secrets AND TRAEFIK_LETS_ENCRYPT=true
    mock_copy = MockNs8Env(
        initial_env={
            "MODULE_ID": "advancedpolicymanager2",
            "TCP_PORT": "20999",
        }
    )
    backed_up_env = {
        "MODULE_ID": "advancedpolicymanager1",
        "TCP_PORT": "20111",
        "TRAEFIK_HOST": "policies.example.org",
        "TRAEFIK_HTTP2HTTPS": "true",
        "TRAEFIK_LETS_ENCRYPT": "true",
        "APM_PUBLIC_URL": "https://policies.example.org",
        "JWT_SECRET": "b" * 64,
        "LDAP_MODE": "ldapproxy",
        "LDAP_DOMAIN": "ldap.example.org",
        "LDAP_HOST": "10.0.2.2",
        "LDAP_PORT": "40124",
        "LDAP_BIND_PASSWORD": "legacy-bind-password",
        "ADMIN_GROUPS": "admins",
        "BOOTSTRAP_ADMIN_ENABLED": "true",
        "BOOTSTRAP_ADMIN_USERNAME": "admin",
        "BOOTSTRAP_ADMIN_PASSWORD_HASH": "pbkdf2:sha256:260000$salt$hash",
    }
    _, code_copy = run_imageroot_script(
        monkeypatch,
        "actions/restore-module/06copyenv",
        mock_copy,
        state_dir=tmp_path,
        stdin_data={"environment": backed_up_env},
    )
    assert code_copy == 0
    assert LEGACY_SECRET_AND_LDAP_KEYS.isdisjoint(mock_copy.flushed_env.keys())
    assert LEGACY_SECRET_AND_LDAP_KEYS.isdisjoint({k for k, _ in mock_copy.set_env_calls})
    assert mock_copy.flushed_env["MODULE_ID"] == "advancedpolicymanager2"
    assert mock_copy.flushed_env["TCP_PORT"] == "20999"
    assert mock_copy.flushed_env["LDAP_DOMAIN"] == "ldap.example.org"

    # Legacy JWT_SECRET and BOOTSTRAP_ADMIN_PASSWORD_HASH migrated into state/secrets.env
    secrets_file = tmp_path / "secrets.env"
    assert_secret_file_permissions(secrets_file)
    migrated = parse_env_file(secrets_file)
    assert migrated["JWT_SECRET"] == "b" * 64
    assert migrated["BOOTSTRAP_ADMIN_PASSWORD_HASH"] == "pbkdf2:sha256:260000$salt$hash"

    # Verify modern backup's existing secrets.env is NOT overwritten by 06copyenv
    modern_dir = tmp_path / "modern"
    modern_dir.mkdir()
    (modern_dir / "secrets.env").write_text(
        f"JWT_SECRET={'f' * 64}\nBOOTSTRAP_ADMIN_PASSWORD_HASH=pbkdf2:sha256:260000$new$newhash\n",
        encoding="utf-8",
        newline="\n",
    )
    mock_copy_modern = MockNs8Env(initial_env={"MODULE_ID": "apm3", "TCP_PORT": "20888"})
    _, code_modern = run_imageroot_script(
        monkeypatch,
        "actions/restore-module/06copyenv",
        mock_copy_modern,
        state_dir=modern_dir,
        stdin_data={"environment": backed_up_env},
    )
    assert code_modern == 0
    preserved = parse_env_file(modern_dir / "secrets.env")
    assert preserved["JWT_SECRET"] == "f" * 64
    assert preserved["BOOTSTRAP_ADMIN_PASSWORD_HASH"] == "pbkdf2:sha256:260000$new$newhash"

    # Step 2: 50configure with a present SQLite backup file AND TRAEFIK_LETS_ENCRYPT=true in env
    backup_db = tmp_path / "apm.db.bak"
    backup_db.write_bytes(b"SQLite format 3\x00dummy")

    subproc_calls: list[list[str]] = []

    def fake_run(cmd: list[str], **kwargs: Any) -> MagicMock:
        subproc_calls.append(list(cmd))
        res = MagicMock()
        res.returncode = 0
        return res

    restore_env = dict(mock_copy.flushed_env)
    restore_env["ADVANCEDPOLICYMANAGER_APP_IMAGE"] = "ghcr.io/bls-isp/advancedpolicymanager-app:1.2.0"

    mock_restore = MockNs8Env(initial_env=restore_env)
    _, code_restore = run_imageroot_script(
        monkeypatch,
        "actions/restore-module/50configure",
        mock_restore,
        state_dir=tmp_path,
        subprocess_handler=fake_run,
    )
    assert code_restore == 0
    assert mock_restore.bound_domains_history == [["ldap.example.org"]]
    assert LEGACY_SECRET_AND_LDAP_KEYS.isdisjoint(mock_restore.flushed_env.keys())
    assert LEGACY_SECRET_AND_LDAP_KEYS.isdisjoint({k for k, _ in mock_restore.set_env_calls})
    assert mock_restore.flushed_env["LDAP_MODE"] == "ldapproxy"
    assert mock_restore.flushed_env["LDAP_DOMAIN"] == "ldap.example.org"
    assert mock_restore.flushed_env["TRAEFIK_LETS_ENCRYPT"] == "false"
    assert not backup_db.exists()
    assert any(cmd[0] == "podman" and "apm-data:/data:Z" in cmd for cmd in subproc_calls)
    assert mock_restore.tasks_calls == [
        {
            "agent_id": "traefik1",
            "action": "set-route",
            "data": {
                "instance": "advancedpolicymanager2",
                "url": "http://127.0.0.1:20999",
                "host": "policies.example.org",
                "lets_encrypt": False,
                "http2https": True,
            },
        }
    ]
    assert ["systemctl", "--user", "enable", "advancedpolicymanager.service"] in subproc_calls
    assert ["systemctl", "--user", "restart", "advancedpolicymanager.service"] in subproc_calls


def test_clone_module_50configure_rotates_jwt_in_secrets_env_and_disables_lets_encrypt(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    old_jwt = "c" * 64
    existing_hash = "pbkdf2:sha256:260000$cloned$preservedhash"
    secrets_file = tmp_path / "secrets.env"
    secrets_file.write_text(
        f"JWT_SECRET={old_jwt}\nBOOTSTRAP_ADMIN_PASSWORD_HASH={existing_hash}\n",
        encoding="utf-8",
        newline="\n",
    )

    subproc_calls: list[list[str]] = []

    def fake_run(cmd: list[str], **kwargs: Any) -> MagicMock:
        subproc_calls.append(list(cmd))
        res = MagicMock()
        res.returncode = 0
        return res

    mock_clone = MockNs8Env(
        initial_env={
            "MODULE_ID": "advancedpolicymanager3",
            "TCP_PORT": "20333",
            "LDAP_DOMAIN": "ad.example.org",
            "TRAEFIK_HTTP2HTTPS": "true",
            "TRAEFIK_LETS_ENCRYPT": "true",
        }
    )
    _, code = run_imageroot_script(
        monkeypatch,
        "actions/clone-module/50configure",
        mock_clone,
        state_dir=tmp_path,
        stdin_data={"traefik_host": "policies-clone.example.org"},
        subprocess_handler=fake_run,
    )
    assert code == 0
    assert LEGACY_SECRET_AND_LDAP_KEYS.isdisjoint(mock_clone.flushed_env.keys())
    assert LEGACY_SECRET_AND_LDAP_KEYS.isdisjoint({k for k, _ in mock_clone.set_env_calls})

    assert_secret_file_permissions(secrets_file)
    cloned_secrets = parse_env_file(secrets_file)
    new_jwt = cloned_secrets["JWT_SECRET"]
    assert re.fullmatch(r"[0-9a-f]{64}", new_jwt)
    assert new_jwt != old_jwt
    assert cloned_secrets["BOOTSTRAP_ADMIN_PASSWORD_HASH"] == existing_hash

    assert mock_clone.bound_domains_history == [["ad.example.org"]]
    assert mock_clone.flushed_env["LDAP_MODE"] == "ldapproxy"
    assert mock_clone.flushed_env["LDAP_DOMAIN"] == "ad.example.org"
    assert mock_clone.flushed_env["TRAEFIK_LETS_ENCRYPT"] == "false"
    assert mock_clone.flushed_env["APM_PUBLIC_URL"] == "https://policies-clone.example.org"
    assert mock_clone.tasks_calls == [
        {
            "agent_id": "traefik1",
            "action": "set-route",
            "data": {
                "instance": "advancedpolicymanager3",
                "url": "http://127.0.0.1:20333",
                "host": "policies-clone.example.org",
                "lets_encrypt": False,
                "http2https": True,
            },
        }
    ]
    assert ["systemctl", "--user", "enable", "--now", "advancedpolicymanager.service"] in subproc_calls


def test_event_user_domain_changed_10reload_filters_and_uses_try_restart(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    subproc_calls: list[list[str]] = []

    def fake_run(cmd: list[str], **kwargs: Any) -> MagicMock:
        subproc_calls.append(list(cmd))
        res = MagicMock()
        res.returncode = 0
        return res

    # 1. Matching domain triggers try-restart without touching agent.set_env()
    mock_ev = MockNs8Env(initial_env={"LDAP_DOMAIN": "ad.example.org"})
    _, code = run_imageroot_script(
        monkeypatch,
        "events/user-domain-changed/10reload",
        mock_ev,
        state_dir=tmp_path,
        stdin_data={"domain": "ad.example.org"},
        subprocess_handler=fake_run,
    )
    assert code == 0
    assert mock_ev.set_env_calls == []
    assert subproc_calls == [
        ["systemctl", "--user", "try-restart", "advancedpolicymanager.service"]
    ]

    # 2. Unrelated domain does not restart service
    subproc_calls.clear()
    mock_other = MockNs8Env(initial_env={"LDAP_DOMAIN": "ad.example.org"})
    _, code_other = run_imageroot_script(
        monkeypatch,
        "events/user-domain-changed/10reload",
        mock_other,
        state_dir=tmp_path,
        stdin_data={"domain": "other.example.org"},
        subprocess_handler=fake_run,
    )
    assert code_other == 0
    assert subproc_calls == []

    # 3. No LDAP_DOMAIN bound does not restart service
    subproc_calls.clear()
    mock_unbound = MockNs8Env(initial_env={"LDAP_DOMAIN": ""})
    _, code_unbound = run_imageroot_script(
        monkeypatch,
        "events/user-domain-changed/10reload",
        mock_unbound,
        state_dir=tmp_path,
        stdin_data={"domain": "ad.example.org"},
        subprocess_handler=fake_run,
    )
    assert code_unbound == 0
    assert subproc_calls == []


def test_update_module_10migrate_secrets_is_idempotent(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    legacy_jwt = "d" * 64
    legacy_hash = "pbkdf2:sha256:260000$mig$mighash"
    legacy_env = {
        "TRAEFIK_HOST": "policies.example.org",
        "LDAP_MODE": "ldapproxy",
        "LDAP_DOMAIN": "ad.example.org",
        "JWT_SECRET": legacy_jwt,
        "BOOTSTRAP_ADMIN_PASSWORD_HASH": legacy_hash,
        "LDAP_BIND_PASSWORD": "legacy-bind-password",
        "LDAP_HOST": "10.0.2.2",
        "LDAP_PORT": "40123",
        "LDAP_SCHEMA": "ad",
        "LDAP_TLS": "false",
        "LDAP_BASE_DN": "dc=ad,dc=example,dc=org",
        "LDAP_BIND_DN": "cn=svc,dc=ad,dc=example,dc=org",
    }

    # First upgrade run migrates persistent secrets and unsets all 9 legacy keys
    mock_first = MockNs8Env(initial_env=legacy_env)
    _, code_1 = run_imageroot_script(
        monkeypatch,
        "update-module.d/10migrate_secrets",
        mock_first,
        state_dir=tmp_path,
    )
    assert code_1 == 0
    assert mock_first.set_env_calls == []
    assert set(mock_first.unset_env_calls) == LEGACY_SECRET_AND_LDAP_KEYS
    assert mock_first.call_log[-1] == "dump_env"
    assert LEGACY_SECRET_AND_LDAP_KEYS.isdisjoint(mock_first.flushed_env.keys())
    assert mock_first.flushed_env["TRAEFIK_HOST"] == "policies.example.org"
    assert mock_first.flushed_env["LDAP_DOMAIN"] == "ad.example.org"

    secrets_file = tmp_path / "secrets.env"
    assert_secret_file_permissions(secrets_file)
    migrated = parse_env_file(secrets_file)
    assert migrated == {
        "JWT_SECRET": legacy_jwt,
        "BOOTSTRAP_ADMIN_PASSWORD_HASH": legacy_hash,
    }

    # Second run is a clean idempotent no-op preserving secrets.env
    mock_second = MockNs8Env(initial_env=dict(mock_first.flushed_env))
    _, code_2 = run_imageroot_script(
        monkeypatch,
        "update-module.d/10migrate_secrets",
        mock_second,
        state_dir=tmp_path,
    )
    assert code_2 == 0
    assert mock_second.set_env_calls == []
    assert mock_second.unset_env_calls == []
    assert mock_second.call_log[-1] == "dump_env"
    assert parse_env_file(secrets_file) == migrated

    # Third run with stale legacy JWT_SECRET in env must NOT overwrite secrets.env
    mock_stale = MockNs8Env(initial_env={"JWT_SECRET": "e" * 64, "LDAP_BIND_PASSWORD": "stale"})
    _, code_3 = run_imageroot_script(
        monkeypatch,
        "update-module.d/10migrate_secrets",
        mock_stale,
        state_dir=tmp_path,
    )
    assert code_3 == 0
    assert set(mock_stale.unset_env_calls) == {"JWT_SECRET", "LDAP_BIND_PASSWORD"}
    assert parse_env_file(secrets_file)["JWT_SECRET"] == legacy_jwt


def test_update_module_20restart_service_reloads_daemon_and_try_restarts(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    calls: list[list[str]] = []

    def fake_run(cmd: list[str], **kwargs: Any) -> MagicMock:
        calls.append(list(cmd))
        res = MagicMock()
        res.returncode = 0
        return res

    mock_ns8 = MockNs8Env(
        initial_env={
            "ADVANCEDPOLICYMANAGER_APP_IMAGE": "ghcr.io/bls-isp/advancedpolicymanager-app:1.2.0",
        }
    )
    _, code = run_imageroot_script(
        monkeypatch,
        "update-module.d/20restart_service",
        mock_ns8,
        state_dir=tmp_path,
        subprocess_handler=fake_run,
    )
    assert code == 0
    assert calls == [
        ["systemctl", "--user", "daemon-reload"],
        ["systemctl", "--user", "try-restart", "advancedpolicymanager.service"],
    ]


def test_backup_dump_and_cleanup(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    backup_target = tmp_path / "apm.db.bak"
    dump_calls: list[list[str]] = []

    def fake_dump_run(cmd: list[str], **kwargs: Any) -> MagicMock:
        dump_calls.append(list(cmd))
        res = MagicMock()
        res.returncode = 0
        res.stdout = "true\n"
        if cmd[:2] == ["podman", "cp"]:
            Path(cmd[3]).write_bytes(b"sqlite-online-backup")
        return res

    mock_ns8 = MockNs8Env()
    _, code_dump = run_imageroot_script(
        monkeypatch,
        "bin/module-dump-state",
        mock_ns8,
        state_dir=tmp_path,
        subprocess_handler=fake_dump_run,
    )
    assert code_dump == 0
    assert backup_target.is_file()
    assert any(
        cmd[:3] == ["podman", "exec", "advancedpolicymanager-app"]
        and any("sqlite3.connect" in arg and ".backup(" in arg for arg in cmd)
        for cmd in dump_calls
    )

    _, code_clean = run_imageroot_script(
        monkeypatch,
        "bin/module-cleanup-state",
        mock_ns8,
        state_dir=tmp_path,
    )
    assert code_clean == 0
    assert not backup_target.exists()
