"""Test doubles: a command runner with scripted replies, and a poster that keeps the messages."""
from __future__ import annotations

import json
from dataclasses import replace
from collections.abc import Callable

from security_scanner.config import Folders, Settings, parse
from security_scanner.docker_cli import DockerCliHost
from security_scanner.mattermost import Poster
from security_scanner.planner import Asker, PlanError
from security_scanner.registry import ImageName, Registry
from security_scanner.runner import CommandResult, CommandRunner

Reply = Callable[[list[str], str | None], CommandResult]


class FakeRunner(CommandRunner):
    """Each rule is (prefix, reply). The first rule whose prefix is a prefix of argv gives the reply."""

    def __init__(self) -> None:
        self.rules: list[tuple[list[str], Reply]] = []
        self.calls: list[list[str]] = []
        self.stdins: list[str | None] = []

    def on(self, prefix: list[str], stdout: str = "", returncode: int = 0, stderr: str = "") -> None:
        def reply(argv: list[str], stdin: str | None) -> CommandResult:
            return CommandResult(tuple(argv), returncode, stdout, stderr)
        self.rules.append((prefix, reply))

    def on_call(self, prefix: list[str], reply: Reply) -> None:
        self.rules.append((prefix, reply))

    def run(self, argv: list[str], stdin: str | None = None, timeout: float | None = None) -> CommandResult:
        self.calls.append(argv)
        self.stdins.append(stdin)
        for prefix, reply in self.rules:
            if argv[: len(prefix)] == prefix:
                return reply(argv, stdin)
        return CommandResult(tuple(argv), 1, "", f"no fake rule for {' '.join(argv[:4])}")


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


def settings(dry: bool = True) -> Settings:
    """``dry``: as scan --dry-run."""
    return replace(parse({
        "schedule": "22:00",
        "approvers": ["nestor"],
        "mattermost": {"base_url": "http://mattermost:8065", "channel": "home-ops:security-alerts",
                       "callback_url": "http://security_scanner:8080/mattermost/action"},
        "trivy": {"image": DIGEST, "hidden_paths": ["/home", "/var/lib/docker"]},
        "deployment": {"workspace_folder": "projects/deployment_h", "host_clone": "/home/u/repos/deployment_h",
                       "host_name": "h",
                       "local_images": {"agent_broker": {"project_folder": "projects/gustaw/gustaw_agent_broker",
                                                         "deploy_folder": "gustaw_agent_broker"},
                                        "security_scanner": {"project_folder": "projects/gustaw/gustaw_security_scanner",
                                                             "deploy_folder": "gustaw_security_scanner"}}},
        "exposure": {"caddy_container": "caddy", "caddyfile": "/etc/caddy/Caddyfile"},
        "planner": {"url": "https://h:38443", "cert_file": "/c/agent_broker.crt", "model": "claude:opus",
                    "models": ["claude:opus", "claude:sonnet", "opencode:cloudflare/@cf/openai/gpt-oss-120b"],
                    "agents": {"claude": {"tools": ["WebSearch", "WebFetch"], "effort": "medium"},
                               "opencode": {"tools": ["webfetch", "websearch"]}}},
        "credentials": {"secrets": {"mattermost_token": {"env": "TOKEN"}}},
    }), dry_run=dry)


def trivy_report(*vulns: tuple[str, str, str, str, str], package_type: str = "ubuntu") -> str:
    """(id, package, installed, fixed, severity) for each vulnerability."""
    return json.dumps({"Results": [{"Target": "t", "Type": package_type, "Vulnerabilities": [
        {"VulnerabilityID": v[0], "PkgName": v[1], "InstalledVersion": v[2], "FixedVersion": v[3],
         "Severity": v[4], "Title": f"title of {v[0]}"} for v in vulns]}]})


def container(name: str, image_id: str, image_ref: str, project: str = "", service: str = "") -> dict[str, object]:
    labels: dict[str, str] = {}
    if project:
        labels = {"com.docker.compose.project": project, "com.docker.compose.service": service,
                  "com.docker.compose.project.working_dir": f"/home/u/containers/{project}",
                  "com.docker.compose.project.config_files": f"/home/u/containers/{project}/compose.yaml"}
    return {"Name": f"/{name}", "Image": image_id, "Config": {"Image": image_ref, "Labels": labels}}


def docker_inventory(runner: FakeRunner, containers: list[dict[str, object]],
                     images: list[dict[str, object]]) -> None:
    runner.on(["docker", "ps"], "\n".join(f"id{i}" for i in range(len(containers))))
    runner.on(["docker", "container", "inspect"], json.dumps(containers))
    runner.on(["docker", "image", "inspect"], json.dumps(images))


def cli_host(runner: FakeRunner, folders: Folders) -> DockerCliHost:
    """The Docker CLI implementation of the host access on the fake runner, as UID 1000."""
    return DockerCliHost(runner, "security_scanner:latest", folders.cache, folders.host_cache, uid=1000, gid=1000)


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
