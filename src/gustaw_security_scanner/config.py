"""The configuration of the service: config.yaml in the configuration folder, and the folders of the process."""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, replace
from pathlib import Path

import yaml

from .jsonutil import as_bool, as_dict, as_int, as_str, opt_str, str_list

APP_FOLDER = Path("gustaw_security_scanner")
CONFIG_FILE = "config.yaml"
HOSTOPS_SOCKET = "/run/gustaw/hostops.sock"  # the default of docker.hostops
BROKER_USERNAME = "broker_username"  # the name of the login of the Agent Broker in credentials.secrets
BROKER_PASSWORD = "broker_password"


class ConfigError(ValueError):
    """The configuration is not valid."""


@dataclass(frozen=True)
class Folders:
    """The folders of the process, and the host folders for the Trivy container."""

    config: Path
    data: Path
    state: Path
    cache: Path
    trivy_cache: str  # the host folder of the Trivy cache; the scanner container does not mount it

    @staticmethod
    def from_env(env: dict[str, str]) -> Folders:
        home = Path(env.get("HOME", "/tmp"))

        def xdg(variable: str, default: str) -> Path:
            return Path(env.get(variable) or home / default) / APP_FOLDER

        cache = xdg("XDG_CACHE_HOME", ".cache")
        return Folders(
            config=xdg("XDG_CONFIG_HOME", ".config"),
            data=xdg("XDG_DATA_HOME", ".local/share"),
            state=xdg("XDG_STATE_HOME", ".local/state"),
            cache=cache,
            trivy_cache=env.get("GUSTAW_SECURITY_SCANNER_TRIVY_CACHE_DIR", f"{cache}-trivy"),
        )


@dataclass(frozen=True)
class TrivySettings:
    image: str
    timeout: str
    hidden_paths: tuple[str, ...]


@dataclass(frozen=True)
class PlannerAgent:
    """The settings of one agent of the broker for the planner."""

    tools: tuple[str, ...]  # the only tools of a session, by the tool names of the agent
    effort: str | None  # an effort of GET /efforts of the agent; None: the default of the agent


@dataclass(frozen=True)
class PlannerSettings:
    """The planner agent through the Agent Broker. agent, model, effort and allow_tools are the chosen model."""

    url: str  # e.g. https://<host>:38443
    cert_file: str  # the certificate of the broker in the container: the only certificate that the client trusts
    agent: str  # the agent of the broker, e.g. claude
    model: str  # a model ID of GET /models of the agent
    models: tuple[str, ...]  # the models that the scanner can use: agent:model
    agents: dict[str, PlannerAgent]
    effort: str | None
    allow_tools: tuple[str, ...]
    workspace: str  # the workspace of the sessions at the agent
    batch: int  # candidates in one request
    timeout_seconds: int

    def choose(self, spec: str) -> PlannerSettings:
        """The settings with another model of `models` (agent:model). Raise ConfigError for another value."""
        agent, _, model = spec.partition(":")
        if spec not in self.models or agent not in self.agents or not model:
            raise ConfigError(f"planner: {spec} is not in planner.models ({', '.join(self.models)})")
        choice = self.agents[agent]
        return replace(self, agent=agent, model=model, effort=choice.effort, allow_tools=choice.tools)


@dataclass(frozen=True)
class MattermostSettings:
    base_url: str  # the REST API of Mattermost, as the service reaches it
    callback_url: str  # the URL of the action listener, as Mattermost reaches it
    channel: str  # team:channel, e.g. home-ops:security-alerts
    token_secret: str  # the name of the secret in credentials.secrets: the access token of the bot
    mention_on_critical: str = "all"  # mentioned when a scan finds a new critical fix that is not automatic


@dataclass(frozen=True)
class DockerSettings:
    """Docker and the host: the service reaches them only through the host operation service hostops."""

    aio_mastercontainer: str  # the manual steps of the Nextcloud AIO update name it
    aio_image_prefix: str
    hostops: str = HOSTOPS_SOCKET  # the socket of hostops in the container


@dataclass(frozen=True)
class LocalImage:
    """A local image: the folder of its project in the workspace and its folder in the deployment project."""

    project_folder: str  # e.g. projects/gustaw/gustaw_agent_broker
    deploy_folder: str  # e.g. gustaw_agent_broker
    dockerfile: str = "Dockerfile"  # the Dockerfile in the project folder, e.g. components/broker_service/Dockerfile


@dataclass(frozen=True)
class DeploymentSettings:
    """The deployment project of the host. The manual steps use it."""

    workspace_folder: str  # the deployment project in the workspace, e.g. projects/deployment_nuc15
    host_clone: str  # the clone on the host, e.g. /home/<user>/repos/deployment_<host>
    host_name: str  # the name of the host in the steps, e.g. nuc15
    local_images: dict[str, LocalImage]  # the image repository, e.g. gustaw_agent_broker


@dataclass(frozen=True)
class ExposureSettings:
    caddy_container: str  # empty: no reverse proxy
    caddyfile: str  # the path of the Caddyfile in the container


@dataclass(frozen=True)
class LimitSettings:
    approve: int  # the most fixes that wait for an approval at a time
    manual: int  # the most manual fixes that wait for a person at a time


@dataclass(frozen=True)
class SecretRef:
    """Where a secret is: its system and key in the vault, and the environment variable of the environment source."""

    system: str
    key: str
    env: str | None


@dataclass(frozen=True)
class Credentials:
    """The secrets of the service in the credential store of maya-auth."""

    vault: str
    socket: str  # the socket of the credential daemon; empty: no credential daemon
    secrets: dict[str, SecretRef]  # by the name of the secret, e.g. broker_username


@dataclass(frozen=True)
class Settings:
    schedule: tuple[int, int] | None  # hour, minute in the local time of the host; None: no daily scan
    dry_run: bool  # only from scan --dry-run: the run makes dry fixes, which run no command
    approvers: tuple[str, ...]  # the Mattermost user names that can approve
    listen_host: str
    listen_port: int
    log_level: str
    mattermost: MattermostSettings
    trivy: TrivySettings
    planner: PlannerSettings
    docker: DockerSettings
    deployment: DeploymentSettings
    exposure: ExposureSettings
    credentials: Credentials
    limits: LimitSettings = LimitSettings(approve=20, manual=20)


_TIME = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")
_PATH = re.compile(r"^/[A-Za-z0-9._/-]*$")
_CHANNEL = re.compile(r"^[a-z0-9_-]+:[a-z0-9_-]+$")


def _mention(value: str) -> str:
    """A user name or a group, without @, e.g. all or nestor. Empty: no mention."""
    name = value.removeprefix("@")
    if name and not re.match(r"^[a-z0-9._-]+$", name):
        raise ConfigError("mattermost.mention_on_critical: expected a user name or a group, e.g. all")
    return name


def _channel(value: str) -> str:
    if not _CHANNEL.match(value):
        raise ConfigError("mattermost.channel: expected team:channel, e.g. home-ops:security-alerts")
    return value


def _credentials(raw: dict[str, object]) -> Credentials:
    secrets: dict[str, SecretRef] = {}
    for name, raw_ref in as_dict(raw.get("secrets"), "credentials.secrets").items():
        ref = as_dict(raw_ref, f"credentials.secrets.{name}")
        secrets[name] = SecretRef(system=as_str(ref.get("system"), f"credentials.secrets.{name}.system"),
                                  key=as_str(ref.get("key"), f"credentials.secrets.{name}.key"),
                                  env=opt_str(ref.get("env"), f"credentials.secrets.{name}.env"))
    return Credentials(vault=as_str(raw.get("vault"), "credentials.vault"),
                       socket=as_str(raw.get("socket", ""), "credentials.socket"), secrets=secrets)


_DIGEST = re.compile(r"@sha256:[0-9a-f]{64}$")


def parse(raw: object) -> Settings:
    """The settings from the parsed YAML."""
    try:
        root = as_dict(raw, "config")
        schedule = as_str(root.get("schedule", "off"), "schedule")
        match = _TIME.match(schedule)
        if match is None and schedule != "off":
            raise ConfigError("schedule: expected HH:MM or off")
        listen = as_dict(root.get("listen", {}), "listen")
        mm = as_dict(root.get("mattermost"), "mattermost")
        trivy = as_dict(root.get("trivy"), "trivy")
        pl = as_dict(root.get("planner"), "planner")
        docker = as_dict(root.get("docker", {}), "docker")
        deployment = as_dict(root.get("deployment"), "deployment")
        exposure = as_dict(root.get("exposure", {}), "exposure")
        local_images: dict[str, LocalImage] = {}
        for name, raw_image in as_dict(deployment.get("local_images", {}), "deployment.local_images").items():
            image = as_dict(raw_image, f"deployment.local_images.{name}")
            local_images[name] = LocalImage(
                project_folder=as_str(image.get("project_folder"), f"deployment.local_images.{name}.project_folder"),
                deploy_folder=as_str(image.get("deploy_folder"), f"deployment.local_images.{name}.deploy_folder"),
                dockerfile=as_str(image.get("dockerfile", "Dockerfile"), f"deployment.local_images.{name}.dockerfile"),
            )
        agents: dict[str, PlannerAgent] = {}
        for agent_name, raw_agent in as_dict(pl.get("agents"), "planner.agents").items():
            item = as_dict(raw_agent, f"planner.agents.{agent_name}")
            effort = item.get("effort")
            agents[agent_name] = PlannerAgent(
                tools=tuple(str_list(item.get("tools", []), f"planner.agents.{agent_name}.tools")),
                effort=as_str(effort, f"planner.agents.{agent_name}.effort") if effort is not None else None)
        hidden = tuple(str_list(trivy.get("hidden_paths", []), "trivy.hidden_paths"))
        for path in hidden:
            if not _PATH.match(path) or path == "/":
                raise ConfigError(f"trivy.hidden_paths: not a valid absolute path: {path!r}")
        raw_limits = as_dict(root.get("limits", {}), "limits")
        limits = LimitSettings(approve=as_int(raw_limits.get("approve", 20), "limits.approve"),
                               manual=as_int(raw_limits.get("manual", 20), "limits.manual"))
        if limits.approve < 1 or limits.manual < 1:
            raise ConfigError("limits: give at least 1")
        for removed in ("apply_fixes", "dry_run"):
            if removed in root:
                raise ConfigError(f"{removed}: not a setting any more; a dry run is only scan --dry-run")
        approvers = tuple(str_list(root.get("approvers"), "approvers"))
        if not approvers:
            raise ConfigError("approvers: give at least one Mattermost user name")
        settings = Settings(
            schedule=(int(match.group(1)), int(match.group(2))) if match is not None else None,
            dry_run=False,
            approvers=approvers,
            listen_host=as_str(listen.get("host", "0.0.0.0"), "listen.host"),
            listen_port=as_int(listen.get("port", 8080), "listen.port"),
            log_level=as_str(root.get("log_level", "INFO"), "log_level"),
            mattermost=MattermostSettings(
                base_url=as_str(mm.get("base_url"), "mattermost.base_url").rstrip("/"),
                callback_url=as_str(mm.get("callback_url"), "mattermost.callback_url"),
                channel=_channel(as_str(mm.get("channel"), "mattermost.channel")),
                token_secret=as_str(mm.get("token_secret", "mattermost_token"), "mattermost.token_secret"),
                mention_on_critical=_mention(as_str(mm.get("mention_on_critical", "all"),
                                                    "mattermost.mention_on_critical")),
            ),
            trivy=TrivySettings(
                image=as_str(trivy.get("image"), "trivy.image"),
                timeout=as_str(trivy.get("timeout", "30m"), "trivy.timeout"),
                hidden_paths=hidden,
            ),
            planner=PlannerSettings(
                url=as_str(pl.get("url"), "planner.url"),
                cert_file=as_str(pl.get("cert_file"), "planner.cert_file"),
                agent="", model="", effort=None, allow_tools=(),
                models=tuple(str_list(pl.get("models"), "planner.models")),
                agents=agents,
                workspace=as_str(pl.get("workspace", "gustaw_security_scanner"), "planner.workspace"),
                batch=as_int(pl.get("batch", 5), "planner.batch"),
                timeout_seconds=as_int(pl.get("timeout_seconds", 1800), "planner.timeout_seconds"),
            ),
            docker=DockerSettings(
                aio_mastercontainer=as_str(docker.get("aio_mastercontainer", "nextcloud-aio-mastercontainer"),
                                           "docker.aio_mastercontainer"),
                aio_image_prefix=as_str(docker.get("aio_image_prefix", "ghcr.io/nextcloud-releases/"),
                                        "docker.aio_image_prefix"),
                hostops=as_str(docker.get("hostops", HOSTOPS_SOCKET), "docker.hostops"),
            ),
            deployment=DeploymentSettings(
                workspace_folder=as_str(deployment.get("workspace_folder"), "deployment.workspace_folder"),
                host_clone=as_str(deployment.get("host_clone"), "deployment.host_clone"),
                host_name=as_str(deployment.get("host_name", "the host"), "deployment.host_name"),
                local_images=local_images,
            ),
            exposure=ExposureSettings(
                caddy_container=as_str(exposure.get("caddy_container", ""), "exposure.caddy_container"),
                caddyfile=as_str(exposure.get("caddyfile", "/etc/caddy/Caddyfile"), "exposure.caddyfile"),
            ),
            credentials=_credentials(as_dict(root.get("credentials"), "credentials")),
            limits=limits,
        )
    except ValueError as exc:
        raise ConfigError(str(exc)) from exc
    default = as_str(pl.get("model"), "planner.model")
    settings = replace(settings, planner=settings.planner.choose(default))
    if not _PATH.match(settings.docker.hostops):
        raise ConfigError(f"docker.hostops: give the absolute path of the hostops socket, not "
                          f"{settings.docker.hostops!r}; the service has no Docker CLI")
    if not _PATH.match(settings.deployment.host_clone):
        raise ConfigError(f"deployment: not a valid absolute path: {settings.deployment.host_clone!r}")
    if settings.credentials.socket and not _PATH.match(settings.credentials.socket):
        raise ConfigError(f"credentials.socket: give an absolute path, not {settings.credentials.socket!r}")
    for name in (settings.mattermost.token_secret, BROKER_USERNAME, BROKER_PASSWORD):
        if name not in settings.credentials.secrets:
            raise ConfigError(f"credentials.secrets: the secret {name} is missing")
    if not _DIGEST.search(settings.trivy.image):
        raise ConfigError("trivy.image: pin the image with its digest, e.g. aquasec/trivy:0.76.2@sha256:...")
    return settings


def load(folders: Folders) -> Settings:
    path = folders.config / CONFIG_FILE
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"cannot read {path}: {exc}") from exc
    try:
        raw: object = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ConfigError(f"{path}: {exc}") from exc
    return parse(raw)


def environment() -> dict[str, str]:
    return dict(os.environ)
