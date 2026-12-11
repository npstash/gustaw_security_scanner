"""Test doubles: a host access in memory, and a poster that keeps the messages."""
from __future__ import annotations

import json
from dataclasses import dataclass, field, replace
from collections.abc import Callable

from maya_auth import FakeSecret

from gustaw_security_scanner.config import BROKER_PASSWORD, BROKER_USERNAME, SecretRef, Settings, parse
from gustaw_security_scanner.host import (REBOOT_LINES, ComposeServices, ContainerInfo, ContainerRun, HostAccess, ImageInfo,
                                   Step, StepResult)
from gustaw_security_scanner.mattermost import Poster
from gustaw_security_scanner.planner import Asker, PlanError
from gustaw_security_scanner.registry import ImageName, Registry
from gustaw_security_scanner.runner import CommandResult

Scan = Callable[[ContainerRun], CommandResult]
Job = tuple[str, ...]  # an operation of a fix and its values, e.g. ("upgrade-packages", "openssl")


def _empty_scan(run: ContainerRun) -> CommandResult:
    return CommandResult(("hostops", "run-container", run.image), 0, json.dumps({"Results": []}), "")


@dataclass
class FakeHost(HostAccess):
    """The host access in memory. ``scan`` gives the result of each Trivy container. ``jobs`` keeps each operation
    of a fix that ran; ``runs`` keeps each container."""

    containers_list: list[ContainerInfo] = field(default_factory=list)
    image_info: dict[str, ImageInfo] = field(default_factory=dict)
    files: dict[tuple[str, str], str] = field(default_factory=dict)  # (container, path) -> content
    scan: Scan = _empty_scan
    job_exit_code: int = 0
    reboot_required: bool = False
    runs: list[ContainerRun] = field(default_factory=list)
    jobs: list[Job] = field(default_factory=list)

    def add(self, name: str, image_id: str, image_ref: str, project: str = "", service: str = "",
            digests: tuple[str, ...] = ()) -> None:
        """A container and its image. With ``project``: the Compose labels. An image that is known keeps its data."""
        labels: dict[str, str] = {}
        if project:
            labels = {"com.docker.compose.project": project, "com.docker.compose.service": service,
                      "com.docker.compose.project.working_dir": f"/home/u/containers/{project}",
                      "com.docker.compose.project.config_files": f"/home/u/containers/{project}/compose.yaml"}
        self.containers_list.append(ContainerInfo(name, image_ref, image_id, labels, ()))
        self.image_info.setdefault(image_id, ImageInfo(image_id, (), digests))

    def containers(self) -> list[ContainerInfo]:
        return list(self.containers_list)

    def images(self, image_ids: list[str]) -> dict[str, ImageInfo]:
        return {i: self.image_info[i] for i in image_ids if i in self.image_info}

    def run_container(self, run: ContainerRun) -> CommandResult:
        self.runs.append(run)
        return self.scan(run)

    def read_container_file(self, container: str, path: str) -> CommandResult:
        argv = ("hostops", "read-container-file", container, path)
        text = self.files.get((container, path))
        return CommandResult(argv, 0, text, "") if text is not None else CommandResult(argv, 125, "", "not-granted")

    def _step(self, job: Job, display: str, report_reboot: bool) -> Step:
        def run() -> StepResult:
            self.jobs.append(job)
            if self.job_exit_code != 0 or not report_reboot:
                return StepResult(self.job_exit_code, "done")
            return StepResult(0, "done", (f"ok: {display}", REBOOT_LINES[1 if self.reboot_required else 0]))
        return Step(display=display, run=run)

    def upgrade_steps(self, packages: tuple[str, ...], autoremove: bool) -> list[Step]:
        steps = [self._step(("upgrade-packages", *packages), "upgrade-packages: apt-get update, then apt-get install "
                            "--only-upgrade " + " ".join(packages), report_reboot=not autoremove)]
        return steps + (self.autoremove_steps() if autoremove else [])

    def autoremove_steps(self) -> list[Step]:
        return [self._step(("autoremove-packages",), "autoremove-packages: apt-get autoremove --purge -y",
                           report_reboot=True)]

    def compose_steps(self, project: ComposeServices) -> list[Step]:
        return [self._step(("update-compose-services", project.project, *project.services),
                           f"update-compose-services: project {project.project}, services "
                           f"{' '.join(project.services)}", report_reboot=False)]


class FakePoster(Poster):
    """Keeps the posts of the channel: post ID -> message, and the replies of each root post."""

    def __init__(self) -> None:
        self.messages: list[dict[str, object]] = []  # each root post, in order, also a deleted one
        self.channel: dict[str, dict[str, object]] = {}
        self._replies: dict[str, tuple[str, str]] = {}  # reply ID -> (root post ID, text)
        self.deleted: list[str] = []
        self.log: list[tuple[str, str]] = []  # (post, reply, update or delete; the post ID)
        self._next = 0

    def post(self, payload: dict[str, object], root_id: str = "") -> str:
        self._next += 1
        post_id = f"p{self._next}"
        if root_id:
            assert root_id in self.channel, root_id
            self._replies[post_id] = (root_id, str(payload["text"]))
            self.log.append(("reply", root_id))
        else:
            self.messages.append(payload)
            self.channel[post_id] = payload
            self.log.append(("post", post_id))
        return post_id

    def update(self, post_id: str, payload: dict[str, object]) -> None:
        assert post_id in self.channel, post_id
        self.channel[post_id] = payload
        self.log.append(("update", post_id))

    def delete(self, post_id: str) -> None:
        """A root post takes its replies with it, as in Mattermost."""
        assert post_id in self.channel or post_id in self._replies, post_id
        self.channel.pop(post_id, None)
        self._replies.pop(post_id, None)
        for reply_id in [r for r, (root, _) in self._replies.items() if root == post_id]:
            del self._replies[reply_id]
        self.deleted.append(post_id)
        self.log.append(("delete", post_id))

    def permalink(self, post_id: str) -> str:
        return f"https://mm.example/home-ops/pl/{post_id}"

    @property
    def replies(self) -> dict[str, list[str]]:
        """Root post ID -> the texts of its replies, in order."""
        result: dict[str, list[str]] = {}
        for root, text in self._replies.values():
            result.setdefault(root, []).append(text)
        return result

    def attachment(self, post_id: str) -> dict[str, object]:
        attachments = self.channel[post_id]["attachments"]
        assert isinstance(attachments, list)
        first = attachments[0]
        assert isinstance(first, dict)
        return first

    def text_of(self, post_id: str) -> str:
        return json.dumps(self.channel[post_id], ensure_ascii=False)

    def texts(self) -> str:
        return "\n".join(json.dumps(m, ensure_ascii=False) for m in self.messages)


DIGEST = "aquasec/trivy:0.76.2@sha256:" + "a" * 64
# The secrets of the configuration of the tests, and their values in the fake credential store. The names are invented.
VAULT = "vault-example"
SECRETS = {
    "mattermost_token": SecretRef(system="Example Mattermost 01", key="token",
                                  env="GUSTAW_SECURITY_SCANNER_MATTERMOST_TOKEN"),
    BROKER_USERNAME: SecretRef(system="Example Broker 01", key="username", env="GUSTAW_SECURITY_SCANNER_BROKER_USERNAME"),
    BROKER_PASSWORD: SecretRef(system="Example Broker 01", key="password", env="GUSTAW_SECURITY_SCANNER_BROKER_PASSWORD"),
}
SECRET_VALUES = {"mattermost_token": "token-1", BROKER_USERNAME: "user-1", BROKER_PASSWORD: "password-1"}
FAKE_SECRETS = [FakeSecret(vault=VAULT, system=SECRETS[name].system, key=SECRETS[name].key, value=value)
                for name, value in SECRET_VALUES.items()]


def settings(dry: bool = True) -> Settings:
    """``dry``: as scan --dry-run."""
    return replace(parse({
        "schedule": "22:00",
        "approvers": ["nestor"],
        "mattermost": {"base_url": "http://mattermost:8065", "channel": "home-ops:security-alerts",
                       "callback_url": "http://gustaw_security_scanner:8080/mattermost/action"},
        "trivy": {"image": DIGEST, "hidden_paths": ["/home", "/var/lib/docker"]},
        "deployment": {"workspace_folder": "projects/deployment_h", "host_clone": "/home/u/repos/deployment_h",
                       "host_name": "h",
                       "local_images": {"gustaw_agent_broker": {"project_folder": "projects/gustaw/gustaw_agent_broker",
                                                         "deploy_folder": "gustaw_agent_broker"},
                                        "gustaw_security_scanner": {"project_folder": "projects/gustaw/gustaw_security_scanner",
                                                             "deploy_folder": "gustaw_security_scanner"}}},
        "exposure": {"caddy_container": "caddy", "caddyfile": "/etc/caddy/Caddyfile"},
        "planner": {"url": "https://h:38443", "cert_file": "/c/agent_broker.crt", "model": "claude:opus",
                    "models": ["claude:opus", "claude:sonnet", "opencode:cloudflare/@cf/openai/gpt-oss-120b"],
                    "agents": {"claude": {"tools": ["WebSearch", "WebFetch"], "effort": "medium"},
                               "opencode": {"tools": ["webfetch", "websearch"]}}},
        "credentials": {"vault": VAULT, "socket": "/run/example/maya-auth-vaultkeeper-daemon.sock", "secrets": {
            name: {"system": ref.system, "key": ref.key, "env": ref.env} for name, ref in SECRETS.items()}},
    }), dry_run=dry)


def trivy_report(*vulns: tuple[str, str, str, str, str], package_type: str = "ubuntu", target: str = "t") -> str:
    """(id, package, installed, fixed, severity) for each vulnerability."""
    return json.dumps({"Results": [{"Target": target, "Type": package_type, "Vulnerabilities": [
        {"VulnerabilityID": v[0], "PkgName": v[1], "InstalledVersion": v[2], "FixedVersion": v[3],
         "Severity": v[4], "Title": f"title of {v[0]}"} for v in vulns]}]})


class FakeRegistry(Registry):
    """Each tag has the digest of `digests`, else `default`."""

    def __init__(self, default: str, tags: list[str] | None = None, digests: dict[str, str] | None = None) -> None:
        self.default = default
        self.tag_list = tags or []
        self.digests = digests or {}

    def digest(self, image: ImageName, tag: str) -> str:
        return self.digests.get(tag, self.default)

    def tags(self, image: ImageName) -> list[str]:
        return list(self.tag_list)


class FakeAsker(Asker):
    """Gives each reply in turn. A PlanError in the list is raised. It keeps the texts it got."""

    def __init__(self, *replies: str | PlanError, answer: Callable[[str], str] | None = None) -> None:
        self.replies = list(replies)
        self.answer = answer
        self.texts: list[str] = []

    def ask(self, title: str, text: str) -> str:
        self.texts.append(text)
        if self.answer is not None:
            return self.answer(text)
        reply = self.replies.pop(0)
        if isinstance(reply, PlanError):
            raise reply
        return reply
