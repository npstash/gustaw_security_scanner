"""Fix candidates and the plan of the agent."""
from __future__ import annotations

import json
from dataclasses import replace

from fakes import FakeAsker, settings

from gustaw_security_scanner.candidates import build
from gustaw_security_scanner.models import (Candidate, ComposeRef, Finding, FixKind, Impact, Risk, ScanMethod, Target, TargetKind)
from gustaw_security_scanner.planner import PlanError, Planner, clean_text, parse_plan
from gustaw_security_scanner.registry import parse_reference
from gustaw_security_scanner.upstream import ImageUpdate

HOST = Target(id="host", kind=TargetKind.HOST, name="host", method=ScanMethod.ROOTFS)
COMPOSE = (ComposeRef("ollama", "ollama", "/home/u/containers/ollama", ("/home/u/containers/ollama/compose.yaml",)),)


def f(target: str, package: str, severity: str, fixed: str = "2", package_type: str = "ubuntu") -> Finding:
    return Finding(target, f"CVE-{package}-{severity}", package, package_type, "1", fixed, severity)


def image(tid: str, ref: str, digest: str = "r@sha256:1", compose: tuple[ComposeRef, ...] = COMPOSE) -> Target:
    return Target(id=tid, kind=TargetKind.IMAGE, name=ref, method=ScanMethod.REMOTE, image_ref=ref,
                  image_id=f"sha256:{tid}", digest_ref=digest, containers=(tid,), compose=compose)


def update(tid: str, ref: str, rebuilt: str = "", rebuilt_fixes: frozenset[tuple[str, str]] = frozenset(),
           patch: str = "", patch_fixes: frozenset[tuple[str, str]] = frozenset(), other: str = "") -> ImageUpdate:
    return ImageUpdate(tid, parse_reference(ref), rebuilt, rebuilt_fixes, patch, patch_fixes, other)


def test_candidates_follow_the_impact_rules() -> None:
    caddy_compose = (ComposeRef("caddy", "caddy", "/home/u/containers/caddy", ("/home/u/containers/caddy/compose.yaml",)),)
    targets = [HOST, image("ollama", "ollama/ollama"), image("mm", "mattermost/x:11.7.15"),
               image("caddy", "caddy:2.11.9-alpine", compose=caddy_compose), image("ddns", "ghcr.io/n/ddns:3.3.0"),
               image("broker", "gustaw_agent_broker:latest", digest=""), image("scanner", "gustaw_security_scanner:latest", digest=""),
               image("aio1", "ghcr.io/nextcloud-releases/aio-apache:latest"),
               image("aio2", "ghcr.io/nextcloud-releases/aio-redis:latest")]
    findings = [f("host", "openssl", "HIGH"), f("host", "linux-image-6.8.0-1-generic", "CRITICAL"),
                f("host", "linux-headers-6.8.0-1", "HIGH"),
                f("host", "containerd.io", "LOW"), f("host", "requests", "HIGH", package_type="python-pkg"),
                f("host", "zlib", "LOW", fixed=""),
                f("ollama", "glibc", "HIGH"), f("mm", "x", "LOW"), f("caddy", "musl", "HIGH", package_type="alpine"),
                f("ddns", "ssl", "CRITICAL", package_type="debian"),
                f("broker", "libc", "CRITICAL"), f("broker", "cryptography", "HIGH", package_type="python-pkg"),
                f("scanner", "libc", "HIGH"),
                f("aio1", "a", "HIGH"), f("aio2", "b", "LOW")]
    updates = {
        "ollama": update("ollama", "ollama/ollama", rebuilt="sha256:" + "2" * 64,
                         rebuilt_fixes=frozenset({("glibc", "CVE-glibc-HIGH")})),
        "mm": update("mm", "mattermost/x:11.7.15", other="11.11.4"),
        "caddy": update("caddy", "caddy:2.11.9-alpine", patch="2.11.10-alpine",
                        patch_fixes=frozenset({("musl", "CVE-musl-HIGH")})),
        "ddns": update("ddns", "ghcr.io/n/ddns:3.3.0"),
        # Only aio1 has a newer image in the registry that fixes its finding.
        "aio1": update("aio1", "ghcr.io/nextcloud-releases/aio-apache:latest", rebuilt="sha256:" + "3" * 64,
                       rebuilt_fixes=frozenset({("a", "CVE-a-HIGH")})),
        "aio2": update("aio2", "ghcr.io/nextcloud-releases/aio-redis:latest"),
    }
    cands = build(targets, findings, settings(), updates)
    by_target = {(c.target_ids[0], c.kind): c for c in cands}
    packages = [c for c in cands if c.kind is FixKind.APT_UPGRADE and c.impact is Impact.LOW][0]
    assert packages.packages == ("openssl",) and packages.risk is Risk.HIGH
    # A package of one kernel version never gets a newer version: the fix upgrades the kernel meta packages.
    reboot = [c for c in cands if "linux-image-generic" in c.packages][0]
    assert reboot.packages == ("linux-generic", "linux-headers-generic", "linux-image-generic", "linux-tools-generic")
    assert len(reboot.finding_keys) == 2
    assert reboot.impact is Impact.HIGH and reboot.risk is Risk.CRITICAL and "reboot" in " ".join(reboot.steps)
    assert [c for c in cands if c.packages == ("containerd.io",)][0].impact is Impact.MEDIUM
    assert by_target[("ollama", FixKind.PULL_RECREATE)].impact is Impact.MEDIUM
    tag = by_target[("caddy", FixKind.MANUAL)]
    assert "`image: caddy:2.11.9-alpine` to `image: caddy:2.11.10-alpine`" in " ".join(tag.steps)
    assert "projects/deployment_h/caddy/compose.yaml" in " ".join(tag.steps)
    assert "/home/u/repos/deployment_h/caddy/deploy.sh" in " ".join(tag.steps)
    upgrade = by_target[("mm", FixKind.MANUAL)]
    assert upgrade.steps[0].startswith("This is a minor upgrade (11.7 → 11.11). Read the release notes of ")
    assert "11.11.4" in upgrade.steps[1]
    assert by_target[("ddns", FixKind.WAITING)].risk is Risk.CRITICAL
    rebuild = [c for c in cands if c.key.startswith("manual:broker:rebuild:")][0]
    assert rebuild.impact is Impact.HIGH and rebuild.default_summary.startswith("Build ")
    assert rebuild.steps[0].startswith("Deploy the image again: its build pulls the base image")
    assert "`projects/gustaw/gustaw_agent_broker/Dockerfile` names the base image by tag" in rebuild.steps[0]
    assert "deploy.sh" in rebuild.steps[1] and "APT_SNAPSHOT" not in " ".join(rebuild.steps)
    libraries = by_target[("broker", FixKind.MANUAL)]
    assert "`cryptography` 1 → 2" in " ".join(libraries.steps) and "projects/gustaw/gustaw_agent_broker" in " ".join(
        libraries.steps)
    assert any(c.key.startswith("manual:scanner:rebuild:") for c in cands)
    aio = by_target[("aio1", FixKind.MANUAL)]                  # the Nextcloud AIO update is manual
    assert aio.target_ids == ("aio1",) and aio.key.startswith("manual:aio_update:") and aio.impact is Impact.HIGH
    assert "`nextcloud-aio-mastercontainer`" in aio.steps[0] and "Start and update containers" in aio.steps[1]
    assert "aio_update" not in {kind.value for kind in FixKind}
    assert by_target[("aio2", FixKind.WAITING)].finding_keys == ("aio2|b|CVE-b-LOW",)
    assert not any("zlib" in c.packages for c in cands)


def test_an_image_without_an_upstream_fix_waits() -> None:
    target = image("ollama", "ollama/ollama")
    [cand] = build([target], [f("ollama", "glibc", "HIGH")], settings(),
                   {"ollama": update("ollama", "ollama/ollama")})
    assert cand.kind is FixKind.WAITING


def test_parse_plan_accepts_only_data_that_fits_a_candidate() -> None:
    cands = build([HOST], [f("host", "openssl", "HIGH"), f("host", "curl", "LOW")], settings(), {})
    key = cands[0].key
    reply = json.dumps({"fixes": [
        {"candidate": key, "include": True, "packages": ["openssl"], "risk": "low", "impact": "medium",
         "summary": "Upgrade @all openssl", "effect": "see [x](http://evil)", "manual_steps": []},
        {"candidate": "apt_upgrade:host:packages:evil", "include": True},
    ]})
    plan = parse_plan(f"```json\n{reply}\n```", cands)
    fix = plan.fixes[0]
    assert fix.packages == ("openssl",)
    assert fix.risk is Risk.HIGH  # the agent cannot lower the risk
    assert fix.impact is Impact.MEDIUM  # the agent can raise the impact
    assert "@all" not in fix.summary and "](" not in fix.effect
    assert any("unknown candidate" in n for n in plan.notes)


def test_parse_plan_refuses_packages_outside_the_candidate() -> None:
    cands = build([HOST], [f("host", "openssl", "HIGH")], settings(), {})
    reply = json.dumps({"fixes": [{"candidate": cands[0].key, "packages": ["openssl", "netcat"]}]})
    plan = parse_plan(reply, cands)
    assert plan.fixes[0].packages == ("openssl",) and not plan.fixes[0].reviewed
    assert any("not valid" in n for n in plan.notes)


def test_planner_falls_back_when_the_agent_fails() -> None:
    asker = FakeAsker(PlanError("no session"), PlanError("no session"))
    cands = build([HOST], [f("host", "openssl", "HIGH")], settings(), {})
    plan = Planner(asker).plan("r1", cands, [HOST], [])
    assert not plan.ok and len(plan.fixes) == 1 and len(asker.texts) == 2      # one retry
    assert cands[0].key in asker.texts[0] and "web search" in asker.texts[0]


def test_clean_text_makes_one_line() -> None:
    assert clean_text("a\nb\x00c") == "a b c"


def test_a_local_image_with_a_moving_tag_is_never_pulled() -> None:
    local = Target(id="claude", kind=TargetKind.IMAGE, name="gustaw_claude_server:latest", method=ScanMethod.ARCHIVE,
                   image_ref="gustaw_claude_server:latest", image_id="sha256:c", digest_ref="", containers=("c",),
                   compose=COMPOSE)
    [candidate] = build([local], [f("claude", "y", "HIGH")], settings(), {})
    assert candidate.kind is FixKind.MANUAL


def test_a_skip_of_the_agent_becomes_a_remark() -> None:
    cands = build([HOST], [f("host", "openssl", "LOW")], settings(), {})
    plan = parse_plan(json.dumps({"fixes": [{"candidate": cands[0].key, "include": False}]}), cands)
    assert plan.fixes[0].remark and plan.fixes[0].reviewed


def test_a_kernel_older_than_the_running_one_gets_only_a_removal() -> None:
    findings = [f("host", "linux-headers-7.0.0-43-generic", "HIGH"), f("host", "linux-image-7.0.0-44-generic", "HIGH"),
                f("host", "linux-tools-7.0.0-45", "CRITICAL")]
    cands = build([HOST], findings, settings(), {}, "7.0.0-44-generic")
    [remove] = [c for c in cands if c.kind is FixKind.REMOVE_OLD_KERNELS]
    assert remove.impact is Impact.LOW and remove.packages == () and len(remove.finding_keys) == 1
    assert remove.default_summary == "Remove the old kernels and the other removable packages of the host: 7.0.0-43"
    assert not remove.steps and "apt-get autoremove --purge" in remove.reason and "apt keeps" in remove.facts[0]
    [upgrade] = [c for c in cands if c.kind is FixKind.APT_UPGRADE]
    assert upgrade.impact is Impact.HIGH and len(upgrade.finding_keys) == 2  # the running and the newer kernel
    assert [c.kind for c in build([HOST], findings, settings(), {})] == [FixKind.APT_UPGRADE]  # unknown: no removal


def test_nextcloud_aio_without_a_newer_image_waits() -> None:
    targets = [image("aio1", "ghcr.io/nextcloud-releases/aio-apache:latest")]
    cands = build(targets, [f("aio1", "a", "CRITICAL")], settings(),
                  {"aio1": update("aio1", "ghcr.io/nextcloud-releases/aio-apache:latest")})
    assert [c.kind for c in cands] == [FixKind.WAITING]   # the AIO panel says: the latest version


# -- the library fixes of a local image, by Trivy type ------------------------------------------

BROKER = Target(id="broker", kind=TargetKind.IMAGE, name="gustaw_agent_broker:latest", method=ScanMethod.ARCHIVE,
                image_ref="gustaw_agent_broker:latest", image_id="sha256:b", containers=("broker",), compose=COMPOSE)
SCANNER = Target(id="scanner", kind=TargetKind.IMAGE, name="gustaw_security_scanner:latest", method=ScanMethod.ARCHIVE,
                 image_ref="gustaw_security_scanner:latest", image_id="sha256:s", containers=("scanner",), compose=COMPOSE)


def lib(target: str, package: str, package_type: str, *locations: str, fixed: str = "2") -> Finding:
    return Finding(target, f"CVE-{package}", package, package_type, "1", fixed, "HIGH", locations=locations)


def library_fixes(target: Target, findings: list[Finding]) -> dict[str, Candidate]:
    """The manual library fixes by the group part of their key, e.g. libraries or libraries-go."""
    cands = build([target], findings, settings(), {})
    assert all(c.kind is FixKind.MANUAL and c.target_ids == (target.id,) for c in cands)
    return {c.key.split(":")[2]: c for c in cands}


def test_a_python_only_image_gets_the_pin_steps() -> None:
    fixes = library_fixes(SCANNER, [lib("scanner", "requests", "python-pkg", "Python"),
                                    lib("scanner", "urllib3", "python-pkg", fixed="2.5.0")])
    assert set(fixes) == {"libraries"}
    fix = fixes["libraries"]
    assert fix.key.startswith("manual:scanner:libraries:") and fix.fixed_summary
    assert fix.default_summary == "Raise requests to 2 and urllib3 to 2.5.0 in the gustaw_security_scanner image"
    assert fix.facts == ("file of the project's build: requests, urllib3",)
    assert fix.steps[0] == ("In the workspace, in `projects/gustaw/gustaw_security_scanner`: raise the pins in "
                            "`requirements.txt` or `pyproject.toml`: `requests` 1 → 2, `urllib3` 1 → 2.5.0. A package "
                            "that is not pinned comes from another package: raise that one.")
    assert fix.steps[1] == "Run `./run.sh test` in `projects/gustaw/gustaw_security_scanner`."
    assert "component" not in " ".join(fix.steps)
    assert fix.steps[2] == "Commit and push `projects/gustaw/gustaw_security_scanner`."
    assert "/home/u/repos/deployment_h/gustaw_security_scanner/deploy.sh" in fix.steps[3]


def test_the_python_steps_name_the_component_that_builds_the_image() -> None:
    conf = settings()
    local = replace(conf.deployment.local_images["gustaw_agent_broker"], dockerfile="components/broker_service/Dockerfile")
    conf = replace(conf, deployment=replace(conf.deployment, local_images={"gustaw_agent_broker": local}))
    [fix] = build([BROKER], [lib("broker", "cryptography", "python-pkg")], conf, {})
    assert fix.steps[0].startswith("In the workspace, in `projects/gustaw/gustaw_agent_broker/components/"
                                   "broker_service`: raise the pins in `requirements.txt` or `pyproject.toml`: "
                                   "`cryptography` 1 → 2.")
    assert fix.steps[1] == "Run `./run.sh test` in `projects/gustaw/gustaw_agent_broker/components/broker_service`."
    assert "each component" not in " ".join(fix.steps)
    assert fix.steps[2] == "Commit and push `projects/gustaw/gustaw_agent_broker`."
    [plain] = build([BROKER], [lib("broker", "cryptography", "python-pkg")], settings(), {})
    assert "component" not in " ".join(plain.steps)


def test_a_go_only_image_gets_the_steps_of_the_image_build() -> None:
    fixes = library_fixes(SCANNER, [
        lib("scanner", "golang.org/x/net", "gobinary", "usr/local/bin/hostops", "usr/bin/tool", fixed="0.38.0"),
        lib("scanner", "stdlib", "gobinary", "usr/local/bin/hostops", fixed="1.24.4")])
    assert set(fixes) == {"libraries-go"}
    fix = fixes["libraries-go"]
    assert fix.key.startswith("manual:scanner:libraries-go:")
    assert fix.default_summary == ("Raise Go golang.org/x/net to 0.38.0 and Go stdlib to 1.24.4 in the "
                                   "gustaw_security_scanner image")
    first = fix.steps[0]
    assert first.startswith("The Go binaries `/usr/bin/tool`, `/usr/local/bin/hostops` come from the image build, "
                            "e.g. a `COPY --from` of another image or a download.")
    assert "in `projects/gustaw/gustaw_security_scanner/Dockerfile`: raise their source" in first
    assert "`golang.org/x/net` 1 → 0.38.0, `stdlib` 1 → 1.24.4" in first and "Go version" in first
    assert "requirements.txt" not in " ".join(fix.steps) and "base image" not in " ".join(fix.steps)
    assert fix.steps[1] == "Run `./run.sh test` in `projects/gustaw/gustaw_security_scanner`."
    assert fix.steps[2] == "Commit and push `projects/gustaw/gustaw_security_scanner`."
    assert "deploy.sh" in fix.steps[3] and fix.steps[4].startswith("Check: ")


def test_a_mixed_image_gets_one_fix_for_each_group() -> None:
    findings = [lib("scanner", "requests", "python-pkg"), lib("scanner", "golang.org/x/net", "gobinary", "usr/bin/a"),
                lib("scanner", "lodash", "node-pkg", "app/node_modules/lodash/package.json"),
                f("scanner", "libc", "HIGH")]
    cands = build([SCANNER], findings, settings(), {})
    parts = [c.key.split(":")[2] for c in cands]
    assert parts == ["rebuild", "libraries-go", "libraries-node-pkg", "libraries"]  # groups go, node-pkg, python
    by_part = {c.key.split(":")[2]: c for c in cands}
    assert by_part["libraries"].finding_keys == ("scanner|requests|CVE-requests",)
    assert by_part["libraries-go"].finding_keys == ("scanner|golang.org/x/net|CVE-golang.org/x/net",)
    assert "`lodash`" in by_part["libraries-node-pkg"].steps[0] and "`lodash`" not in by_part["libraries"].steps[0]
    assert by_part["rebuild"].steps[0].startswith("Deploy the image again")  # the rebuild step stays
    # The key of a group depends only on its own findings: the next run gives the same keys.
    again = build([SCANNER], findings + [lib("scanner", "lodash", "node-pkg", fixed="3")], settings(), {})
    assert {c.key for c in again if ":libraries:" in c.key or ":libraries-go:" in c.key} == {
        by_part["libraries"].key, by_part["libraries-go"].key}


def test_an_unknown_type_gets_the_generic_step() -> None:
    fixes = library_fixes(SCANNER, [lib("scanner", "log4j-core", "jar", "opt/app/lib/log4j-core.jar", "Java",
                                        fixed="2.25.3"),
                                    lib("scanner", "thing", "", fixed="5")])
    assert set(fixes) == {"libraries-jar", "libraries-unknown"}
    jar = fixes["libraries-jar"]
    assert jar.steps[0] == ("The files `/opt/app/lib/log4j-core.jar` come from the image build. In the workspace, "
                            "raise their source in `projects/gustaw/gustaw_security_scanner/Dockerfile`. The fixed "
                            "versions: `log4j-core` 1 → 2.25.3.")
    assert jar.default_summary == "Raise log4j-core to 2.25.3 in the gustaw_security_scanner image"
    unknown = fixes["libraries-unknown"]
    assert "(the Trivy report gives the paths)" in unknown.steps[0] and "`thing` 1 → 5" in unknown.steps[0]
    assert unknown.steps[1].startswith("Run `./run.sh test` in ") and unknown.steps[2].startswith("Commit and push ")


def test_a_library_fix_of_an_image_without_a_project_has_no_steps() -> None:
    other = replace(SCANNER, id="x", image_ref="unknown_local:latest", name="unknown_local:latest")
    cands = build([other], [lib("x", "a", "python-pkg"), lib("x", "b", "gobinary", "usr/bin/b")], settings(), {})
    assert len(cands) == 2 and all(c.steps == () and "deployment.local_images" in c.reason for c in cands)


def upgrade_steps(tid: str, ref: str, other: str) -> tuple[str, ...]:
    """The steps of the upgrade fix of one image with a newer minor or major tag."""
    [cand] = build([image(tid, ref)], [f(tid, "x", "HIGH")], settings(), {tid: update(tid, ref, other=other)})
    assert cand.key == f"manual:{tid}:upgrade:{other}"
    return cand.steps


def test_an_upgrade_states_its_kind() -> None:
    steps = upgrade_steps("mattermost", "mattermost/mattermost-team-edition:11.7.15", "11.11.5")
    assert steps[0] == ("This is a minor upgrade (11.7 → 11.11). Read the release notes of "
                        "mattermost/mattermost-team-edition. It can change the data, e.g. a database migration. Back "
                        "up the data folders that `projects/deployment_h/ollama/README.md` lists.")
    assert "pg_dumpall" not in " ".join(steps)
    neutral = upgrade_steps("n", "n/n:latest", "stable")
    assert neutral[0].startswith("Read the release notes of n/n before the upgrade (latest → stable). It can change")


def test_a_major_upgrade_of_postgres_dumps_and_restores_the_databases() -> None:
    steps = upgrade_steps("mattermost-postgres", "postgres:18.7-alpine", "19.0-alpine")
    assert steps[0].startswith("This is a major upgrade (18 → 19). Read the release notes of postgres.")
    assert steps[1] == ("On h, before the upgrade: stop each other container of the compose project, so that no "
                        "write comes after the dump. Dump each database with `docker exec mattermost-postgres "
                        "pg_dumpall -U <user> > mattermost-postgres-dump.sql`. `<user>` is the database user of the "
                        "compose file. The new major version cannot read the old data folder. Stop "
                        "`mattermost-postgres`, then move its data folder away: the new version then starts with an "
                        "empty data folder.")
    assert steps[2].startswith("In the workspace, in ") and steps[4].startswith("On h: `git -C ")
    assert steps[5] == ("On h, after the upgrade: restore the dump into the new version with `docker exec -i "
                        "mattermost-postgres psql -U <user> -d postgres < mattermost-postgres-dump.sql`. Keep the old "
                        "data folder until the service works.")
    assert steps[6].startswith("Check: ")
    # A minor upgrade of postgres, or a major upgrade of another image, needs no dump.
    assert "pg_dumpall" not in " ".join(upgrade_steps("p", "postgres:18.7-alpine", "18.8-alpine"))
    assert "pg_dumpall" not in " ".join(upgrade_steps("r", "redis:7.4", "8.0"))
    assert "pg_dumpall" in " ".join(upgrade_steps("g", "ghcr.io/x/postgres:18", "19"))
