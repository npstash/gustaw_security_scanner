"""The secrets of the service: the credentials section of the configuration and the credential store of maya-auth.

The system names are invented. The fake store of the fixture ``credentials_store`` stands for the credential daemon
and the vault.
"""
from __future__ import annotations

import dataclasses

import pytest
from fakes import SECRET_VALUES, SECRETS, VAULT, settings
from maya_auth import CredentialStore, SecretNotFoundError

from gustaw_security_scanner import cli
from gustaw_security_scanner.config import BROKER_USERNAME, ConfigError, Credentials, SecretRef, parse


def raw_settings() -> dict[str, object]:
    """The configuration of fakes.settings as parsed YAML."""
    creds = settings().credentials
    return {
        "approvers": ["nestor"],
        "mattermost": {"base_url": "http://mm", "channel": "team:channel", "callback_url": "http://s/action"},
        "trivy": {"image": "aquasec/trivy:0.76.2@sha256:" + "a" * 64},
        "deployment": {"workspace_folder": "projects/deployment_h", "host_clone": "/home/u/repos/deployment_h"},
        "planner": {"url": "https://h:38443", "cert_file": "/c/agent_broker.crt", "model": "claude:opus",
                    "models": ["claude:opus"], "agents": {"claude": {"tools": ["WebSearch"]}}},
        "credentials": {"vault": creds.vault, "socket": creds.socket, "secrets": {
            name: {"system": ref.system, "key": ref.key, "env": ref.env} for name, ref in creds.secrets.items()}},
    }


def test_the_configuration_gives_the_vault_the_socket_and_each_secret() -> None:
    assert settings().credentials == Credentials(vault=VAULT, socket="/run/example/maya-auth-vaultkeeper-daemon.sock",
                                                 secrets=SECRETS)


def test_the_socket_is_optional_and_absolute() -> None:
    raw = raw_settings()
    section = raw["credentials"]
    assert isinstance(section, dict)
    del section["socket"]
    assert parse(raw).credentials.socket == ""
    section["socket"] = "relative.sock"
    with pytest.raises(ConfigError, match="credentials.socket"):
        parse(raw)


def test_the_env_of_a_secret_is_optional() -> None:
    raw = raw_settings()
    section = raw["credentials"]
    assert isinstance(section, dict)
    del section["secrets"][BROKER_USERNAME]["env"]
    assert parse(raw).credentials.secrets[BROKER_USERNAME].env is None


@pytest.mark.parametrize("name", ["mattermost_token", "broker_username", "broker_password"])
def test_each_secret_of_the_service_must_be_configured(name: str) -> None:
    raw = raw_settings()
    section = raw["credentials"]
    assert isinstance(section, dict)
    del section["secrets"][name]
    with pytest.raises(ConfigError, match=name):
        parse(raw)


def test_the_store_gives_the_preloaded_value_of_each_secret(credentials_store: CredentialStore) -> None:
    creds = settings().credentials
    for name, value in SECRET_VALUES.items():
        assert cli.read_secret(credentials_store, creds, name) == value


def test_a_missing_secret_raises(credentials_store: CredentialStore) -> None:
    creds = settings().credentials
    missing = dataclasses.replace(creds, secrets={
        **creds.secrets, BROKER_USERNAME: SecretRef(system="Example Broker 01", key="missing", env=None)})
    with pytest.raises(SecretNotFoundError):
        cli.read_secret(credentials_store, missing, BROKER_USERNAME)
