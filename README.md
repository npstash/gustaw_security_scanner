# gustaw_security_scanner

The security scanner of a Docker host. It scans the host and the image of each container with Trivy. An agent of the
Agent Broker plans the fixes. The service reports to Mattermost, runs the low-impact fixes, and runs each other fix after an
approval in Mattermost.

The decisions are in [ADL.md](ADL.md). The files of a host are in its deployment project, e.g.
`projects/deployment_nuc15/gustaw_security_scanner/`.

## Pipeline

One run does these steps:

1. **Scan.** The inventory lists the host and the image of each container, running or stopped. Trivy scans each target
   in a separate container. See "Trivy".
2. **Collect.** The Trivy reports go to `results/<run>/` of the data folder. `targets.tsv` lists the targets.
   A run deletes the reports of the earlier runs. The state database keeps the actions.
3. **Exposure.** The published ports of each container, and the public host names of the reverse proxy (the
   Caddyfile of `exposure.caddy_container`), tell how each target is reachable. They are facts for the plan.
4. **Upstream.** For each registry image with fixes, the service asks the registry: is the same tag rebuilt, is
   there a newer tag? Trivy scans the new image. Only an image that fixes findings gives a fix. See "Upstream".
   For a local image with findings in its base image, the service reads the digest of the base image tag. See
   "Base image".
5. **Candidates.** The rules in [candidates.py](src/gustaw_security_scanner/candidates.py) make the fix candidates from the
   findings with a fixed version. Each candidate has a kind, a risk, an impact, and for a manual fix the exact steps.
   See "Risk and impact".
6. **Plan.** An agent of the Agent Broker gets the candidates and returns declarative data: the packages of an apt fix,
   a higher risk or impact, the texts and a remark. It returns no command. See "Plan".
7. **Closed.** Each earlier fix that waits, and that this scan does not find again, closes. If this scan has another
   fix of the same kind for the same target, it is "Superseded at <time>". Else it gets ✅ and "Resolved at <time>
   (not found by the scan)". A fix of a target that this scan could not scan stays. A fix of a target that is gone,
   e.g. the image of an earlier tag, closes. If the inventory fails, each fix stays.
8. **Summary.** Mattermost gets one line for each way to apply the fixes (automatic, approval with a service restart,
   approval with a reboot, manual), with the number of fixes by risk. Below each line except the automatic one, a list
   gives each fix that waits: its risk, and its header as a link to its post. The list is sorted by risk, then impact.
   The service edits the summary after the fix posts; without a site URL in Mattermost, the titles have no link. Then
   the counts: images that wait for an upstream fix, new fixes, fixes done since the last scan, ignored fixes, the
   fixes over the limits, and the targets that failed. A new critical fix that is not automatic adds a mention of
   `mattermost.mention_on_critical`, by default `@all`. The new summary replaces the summaries of the earlier scans of
   the same type (normal or dry): the service deletes them.
9. **Fixes.** Each new fix gets one post: `<target> — <summary>`, then its description: risk, impact, target,
   information and, for a manual fix, the steps. A fix that waits has the buttons **Approve**, or **Mark done** for a
   manual fix, and **Ignore**. A fix that still waits from an earlier scan, or that a person ignores, gets no new post.
   `limits.approve` and `limits.manual` (default 20 each) limit the fixes that wait at a time. A scan posts the most
   severe new fixes until the limit. The other new fixes get no post and no row; a later scan posts them.
10. **Automatic fixes.** The service runs the low-impact fixes after their posts.

## Posts of a fix

The root post has the header, up to two bold status lines, and the description while the fix waits. The first line
is the approval; a fix without an approval does not have it. The second line is the last other state change. A new
fix has no status line. The status lines:

| Status line | When |
| --- | --- |
| `Approved at <time> by <user>.` or `Approved automatically at <time> (impact low).` | The approval |
| `Queued at <time>.` | The fix waits for the worker |
| `Started at <time>.` | The worker runs the fix |
| `Done at <time>.` or `Failed at <time>.` | The fix ended. The header gets ✅, or ❗ for a failure |
| `Marked done at <time> by <user>.` | A person did a manual fix. Its header gets ✅ |
| `Marked to ignore at <time> by <user>.` | A person ignores the fix. Its header gets ✅, and the post gets **Unignore** |
| `Resolved at <time> (not found by the scan).` | The scan does not find the fix any more. Its header gets ✅ |
| `Superseded at <time>.` | The scan has another fix of the same kind for the same target |

The thread of the root post has only these replies:

| Reply | When |
| --- | --- |
| The description | The fix leaves its first state: approved, marked done, ignored, resolved or superseded. The root post loses it |
| `Commands:`, one command in each line | The fix starts |
| `Output:`, the output of the commands | The fix ended |

**Unignore** puts the fix back into its first state: the root post gets its description and its buttons again, and
the description reply is deleted. A manual fix that is marked done, and that a later scan finds again, gets a new
post. Ignore applies to one fix: a changed fix of the same target, e.g. a newer version, gets a new post.

## Dry run

A dry run makes dry fixes. Only `scan --dry-run` makes a dry run; the configuration has no setting for it.

- A dry fix goes through all states, with its posts and its buttons. It runs no command. Its output is
  `none - dry run`.
- A dry fix has `[dry run]` before its header, and `(dry run)` in each status line. The summary of a dry run has
  "(dry run)" in its title.
- Normal fixes and dry fixes do not see each other. A dry run does not close, count or post again a normal fix, and
  a normal run does not see a dry fix. Dry runs see each other.
- A normal fix runs its commands also during a dry run.
- A normal run first deletes the dry fixes, their posts, and the dry runs with their summaries.

`python -m gustaw_security_scanner clear` deletes each post of the bot in the channel. It does not change the state
database.

Risk and impact have a colour mark, because Mattermost cannot colour words. Risk: 🔴 critical, 🟠 high, 🟢 low.
Impact: 🔴 high, 🟠 medium, 🟢 low. A time is the local time of the host, with the zone.

The service runs a scan each day at `schedule`. The default `schedule: off` has no daily scan; the deployment project of
a host sets the time. `python -m gustaw_security_scanner scan`
runs one scan now. `scan --dry-run` runs one dry run (see "Dry run").

## Risk and impact

| Risk | Meaning | Rule |
| --- | --- | --- |
| low | A compromise soon is unlikely | Trivy severity LOW, MEDIUM or UNKNOWN |
| high | A compromise is likely; an immediate action is not necessary | Trivy severity HIGH |
| critical | A compromise can occur at any time | Trivy severity CRITICAL |

| Impact | Meaning | Fix kinds |
| --- | --- | --- |
| low | Automatic, no interruption of a service | `apt_upgrade` of host packages; `remove_old_kernels` |
| medium | Automatic after an approval; a service stops for a time | `apt_upgrade` of the Docker engine, `pull_recreate` |
| high | A reboot or a manual step is necessary | `apt_upgrade` of the kernel, `libc6`, `systemd` or `dbus`; `manual`, the Nextcloud AIO update included |

- The agent can raise the risk and the impact of a candidate. It cannot lower them.
- An invalid risk or impact of the agent gets the value of the rules. The other fields of the entry stay.
- The matrix puts a finding without a fixed version into the column `no fix`. It puts a finding that no fix covers
  into `not planned`.

## Fix kinds

[executor.py](src/gustaw_security_scanner/executor.py) has one command template for each kind. The action gives only
checked values: package names, or the Compose labels of the current containers of the image. The host access runs
the commands (see "Docker and the host").

| Kind | Commands |
| --- | --- |
| `apt_upgrade` | `apt-get update`, then `apt-get install --only-upgrade` of the packages, on the host. A kernel fix then runs `apt-get autoremove --purge`. It reports if a reboot is necessary |
| `pull_recreate` | `docker compose pull` and `docker compose up` of the services of the image, on the host. Only if the registry rebuilt the same tag, and the new image fixes findings |
| `remove_old_kernels` | `apt-get autoremove --purge -y` on the host: it removes each package that apt marks as removable, the old kernels included. For findings only in kernels older than the running kernel. It installs nothing and needs no reboot |
| `manual` | No command. The message gives the exact steps: a newer patch tag, an upgrade that needs a decision, a newer apt snapshot or new library pins of a local image, a reboot, or the Nextcloud AIO update |
| `waiting` | No command, no message. The registry has no image that fixes the findings yet. The summary counts it |

- A dry fix runs no command (see "Dry run").
- A local image names its base image by tag. Its build pulls the tag and upgrades the OS packages from the live
  Ubuntu archive. For fixed OS packages, its fix is manual: deploy the image again. The code does not change.
  `deployment.local_images.<image>.dockerfile` gives the path of the `Dockerfile` in the project.
- The libraries of a local image get one manual fix for each group of their Trivy type (`Type` of the result):
  - Python packages (`python-pkg`, `pip`, `pipenv`, `poetry`, `uv`): raise the pins in `requirements.txt` or
    `pyproject.toml`. The venv seed packages `pip`, `setuptools` and `wheel` get a new pin in `requirements.txt`
    instead: pip upgrades itself during the build. Key `manual:<target>:libraries:<hash>`.
  - Go binaries (`gobinary`): the steps name the files in the image and the fixed module versions. They come from the
    image build: raise their source in the `Dockerfile`. Key `manual:<target>:libraries-go:<hash>`.
  - Each other type, e.g. `node-pkg` or `jar`: the steps name the files and the fixed versions. Raise their source in
    the `Dockerfile`. Key `manual:<target>:libraries-<type>:<hash>`.
  - A file of the base image stays in the group of its type. Its steps: remove the file in the `Dockerfile`, or raise
    the base image. See "Base image".
  - A vendored package stays in the group of its type. See "Vendored packages".
  - The steps name the folder of `dockerfile`, e.g. `components/broker_service`: this folder builds the image. They
    end with `./run.sh test` in this folder, then the release.
  - The fixed version of a finding is the lowest fixed version on the major.minor line of the installed version.
    If the line has none, it is the highest fixed version. The fixed version of a package is the highest of its
    findings. A final release comes before a pre-release. `packaging.version` compares the versions.
  - The rules write the summary from the fixed versions, e.g. "Raise aiohttp to 3.14.4 in the gustaw_claude_server image".
    The plan does not change it.
  - A fix of an earlier run with another key, e.g. a fix of a mixed group, becomes Superseded.
- The library packages of the host, i.e. not from apt, get one manual fix, key `manual:<target>:libraries:<hash>`:
  - The steps name the paths of the findings. A path inside a `.venv` folder becomes the path of the venv, e.g.
    `/opt/gustaw_vaultkeeper/.venv`.
  - A venv seed package (`pip`, `setuptools`, `wheel`) of a Python type in a `.venv` folder gets a new pin in
    `requirements.txt` of the project that makes the venv. Then run the script of the project that makes the venv,
    e.g. `install.sh` or `run.sh`: it upgrades the venv when `requirements.txt` changes.
  - Each other package: update it with the tool that installed it. The steps name the installed version, the fixed
    version and the paths.
  - The fixed versions and the summary come from the same rules as for a local image. The planner gets the fact
    "build tool, not run by the service" for the venv seed packages.
  - A vendored package gets its own step. See "Vendored packages".
- A package of one kernel version, e.g. `linux-headers-7.0.0-43-generic`, never gets a newer version. A kernel fix
  upgrades the kernel meta packages of its flavour instead: `linux-generic`, `linux-image-generic`,
  `linux-headers-generic` and `linux-tools-generic`.
- After the upgrade, a kernel fix runs `apt-get autoremove --purge`. apt keeps the running kernel and the newest
  kernels. The reboot stays manual.
- The service reads the running kernel of the host with `uname -r` in its own container: a container shares the
  kernel of the host. A finding in a kernel older than the running one goes to `remove_old_kernels`, not to the
  kernel upgrade.
- A `pull_recreate` or `remove_old_kernels` fix that is done is not proposed again with the same key. apt can keep a
  kernel that the scan found: then its findings stay, and the fix does not repeat.
- A fix that waits for an approval or for a person is not proposed again. Its post stays.
- Nextcloud AIO: if the registry has a newer image of an AIO container that fixes findings, the fix is `manual`. Its
  steps: update in the AIO interface ("Stop containers", then "Start and update containers"), or let AIO update the
  containers in its daily backup. The findings of the AIO images stay in the scan.

## Upstream

For an image from a registry, with fixable findings, Nextcloud AIO included:

1. The digest of the same tag in the registry differs from the local one: Trivy scans the new digest. If it fixes
   findings, the fix is `pull_recreate`. For a Nextcloud AIO image, the fix is the manual AIO update.
2. A newer patch tag of the same form exists, e.g. `2.11.10-alpine` for `2.11.9-alpine`: Trivy scans it. If it fixes
   findings, the fix is `manual`, with the edit of the tag in the deployment project.
3. Only a newer minor or major version exists: the fix is `manual`, and its first step is a decision. The step
   names the kind of the upgrade: major if the first number of the tag changes, minor if the second number
   changes, else patch, e.g. "This is a minor upgrade (11.7 → 11.11)". A tag without numbers gets no kind.
   A major upgrade of the image `postgres` (the last part of the repository) gets two more steps. Before the
   upgrade, dump the databases with `pg_dumpall`. After the upgrade, restore the dump into the new version. The new
   major version cannot read the old data folder.
4. Else the image waits for an upstream fix.

The registry gives an anonymous token. The service reads only manifests and tag lists.

## Vendored packages

An SBOM in a package can list the copies inside it, e.g. `pip/_vendor/bom.cdx.json` of pip. Trivy reports these
copies with `AnalyzedBy` `sbom` in `Results[].Packages[]`. The service marks the finding of such a package as
vendored. It finds the package by `PkgIdentifier.UID`, else by `PkgID`, else by the name and the version.

- A pin does not change a vendored package. Only a new release of the owner package fixes it.
- A vendored package is not a venv seed package and not a file of the base image.
- Its step names the packages and their versions. If the service does not need the owner package, remove it from
  the image or the venv. A fix of a local image then gives `./run.sh test` and the release.
- The summary names the copies, e.g. "Copies of certifi and urllib3 inside another package (e.g. pip) in the x
  image".
- The planner gets the fact "vendored copy listed by an SBOM". It gets the fact "build tool" only if pip itself has
  a finding.
- The key of the fix does not change.

## Base image

A library finding of a local image is in the base image if its Trivy `Layer.DiffID` is the first entry of
`Metadata.DiffIDs`. The `Dockerfile` of a local project gives the base image as `ARG BASE_IMAGE=<name>:<tag>`. The
build gives the digest of the pulled tag, and the label `gustaw.base.image` records `<name>:<tag>@<digest>` (from
`images.list` of hostops).

For a local image with findings in its base image, the service asks the registry for the digest of `<name>:<tag>`.
Each base reference gets one request in a run. The steps of the fix:

| Registry result | Steps |
| --- | --- |
| Another digest | Deploy the image again: the build pulls the new digest (not scanned). Or remove the files |
| The same digest | No newer base image yet: remove the files, or deploy again when the publisher ships a fix |
| No label, or a registry error | Remove the files, or deploy again when the publisher ships a fix. A registry error is a warning in the log |

## Plan

An agent of the Agent Broker makes the plan. `planner.models` lists the models that the scanner can use, as
`agent:model`, e.g. `claude:sonnet` or `opencode:cloudflare/@cf/openai/gpt-oss-120b`; `planner.model` is the default.
`planner.agents` gives the tools and the effort of each agent. `scan --model <agent:model>` uses another listed model
for one run. Each batch of candidates is
one session: the service creates it with the model, the effort and the tools of `planner`, sends one command, reads
the reply, and deletes the session. The message holds the instructions and the candidates as JSON.
[planner.py](src/gustaw_security_scanner/planner.py) has the instructions.

The broker uses TLS. `planner.cert_file` is the certificate of the broker in the container. The client trusts only
this certificate. The deployment project gives the file.

- The session has only the tools of its agent in `planner.agents`, e.g. `WebSearch` and `WebFetch`: the agent can research a
  vulnerability or a fixed version, and it cannot change a file or run a command.
- The instructions allow searches only with CVE IDs, package names, image names and versions.
- The service accepts an entry only if it names a candidate, and only packages of that candidate.
- The service removes line breaks and Mattermost mentions from the texts of the agent.
- If the agent fails, or gives no entry for a candidate, the fix waits for an approval. No fix runs automatically
  without a plan of the agent.
- The agent cannot remove a fix. A skip becomes a remark, and the fix stays listed.
- The agent does not write the manual steps. The rules make them from the facts.
- The facts of a library fix say if a package is a file of the base image or of the project's build, and if it is a
  build tool that the service does not run. The agent rates the risk with them.
- The agent does not write the summary of a library fix of a local image or of the host: the request gives it.
- `results/<run>/plan-request-<batch>.txt` and `plan-reply-<batch>-<attempt>.txt` keep the requests and the replies,
  for an audit. A batch has one retry.
- The client library of the Agent Broker is the release wheel `gustaw-agent-broker-client`, pinned by URL in
  `requirements.txt`. The login of the broker comes from the credential store. See "Secrets".

## Docker and the host

The service reaches Docker and the host only through the host operation service `hostops` of the host. The client
of `hostops` is the release wheel `gustaw-hostops-client`, pinned by URL in `requirements.txt`. `docker.hostops` gives its socket, default `/run/gustaw/hostops.sock`. The image has no Docker
CLI. The container has no Docker socket and no privileged container. `hostops` writes an audit line for each
request.

| Use | hostops operation |
| --- | --- |
| Inventory | `containers.list`, `images.list` |
| Trivy | `containers.run` |
| Exposure | `containers.read_file` |
| `apt_upgrade` | `packages.upgrade`; for a kernel fix also `packages.autoremove` |
| `remove_old_kernels` | `packages.autoremove` |
| `pull_recreate` | `compose.update_services` |

[hostops-grants.yaml](hostops-grants.yaml) has the grants that do not depend on the host. The deployment project
grants `containers.read_file` of the Caddyfile in `hostops-grants.override.yaml`. `prepare.sh` stops if the process
user cannot write to `/run/gustaw/hostops.sock`.

Properties of `hostops`:

- The list of the containers gives the reference of a container only while the reference names the image of the
  container. Else the inventory takes the first tag of the image, else its digest reference, else its ID.
- `compose.update_services` runs `docker compose pull`, then `docker compose up --detach --no-deps`.
- `packages.upgrade` and `packages.autoremove` use the apt options of `hostops`. They set no lock timeout of `dpkg`
  and no `NEEDRESTART_MODE`. A fix can fail while another apt process holds the lock.
- A Trivy container has the limits of `containers.run`: memory, CPUs, processes and 3600 s.
- Known limit: `hostops` refuses the mount source `/` if `/run` is not a separate mount of the host. Then the host
  scan fails with "not granted", and the summary names the host as a failed target. The image scans and the fixes
  are not affected.

## Trivy

- Trivy runs in its own container, as the user of the service, with a read-only rootfs, no capabilities and no
  Docker socket. Its network is `bridge`.
- Host: Trivy scans the root file system of the host, mounted read-only at `/host` without the mounts below it.
  Empty tmpfs mounts hide each path of `trivy.hidden_paths`, e.g. `/home` and `/mnt`. These paths hold secrets, data
  drives, or the data of the containers.
- An image with a registry digest: Trivy reads it from the registry by its digest.
- A local image: Trivy reads it as a tar file at `/images/<target>.tar`. The mount source `image:<id>` of
  `containers.run` gives the file. The service writes no image tar file.
- The Trivy cache is the host folder `${HOST_CACHE_HOME}/gustaw_security_scanner-trivy`. The scanner container does
  not mount it: `containers.run` refuses a mount source that a container can write. `prepare.sh` makes it as the
  process user. `GUSTAW_SECURITY_SCANNER_TRIVY_CACHE_DIR` of `compose.yaml` gives its host path to the service.
- Pin `trivy.image` with its digest. Before a change of the version, check the signature:

  ```
  docker buildx imagetools inspect aquasec/trivy:<version> --format '{{json .Manifest.Digest}}'
  docker run --rm ghcr.io/sigstore/cosign/cosign:<version> verify \
      --certificate-identity-regexp 'https://github\.com/aquasecurity/' \
      --certificate-oidc-issuer https://token.actions.githubusercontent.com \
      ghcr.io/aquasecurity/trivy@<digest>
  ```

## Security

- The container has no Docker socket. The grants of `hostops` limit what the service can do on the host. The grant
  of `containers.run` can run any code of the Trivy image with its mounts: the root file system of the host
  (read-only) and the Trivy cache.
- The container has a read-only rootfs and `no-new-privileges`.
- The agent produces data, not commands. The service checks each value against the candidates.
- The agent has only web tools. A prompt injection in a CVE text could make it send data of the request to a web
  site: the package versions and the exposure of the host.
- The approval listener has no port on the host. It is in the Docker network of Mattermost. It accepts a click only
  with the token of the action and from a user of `approvers`. Mattermost does not show the token to the users.
- The service posts as the bot of `mattermost.token_secret`, through the REST API. It reads the access token from
  the credential store (`credentials`). It never writes the token into a log or a message. Without the token,
  the service does not start.

## Configuration

The configuration is `${HOST_CONFIG_HOME}/gustaw_security_scanner/config.yaml`. The deployment project of the host
holds it. The sections of this README name the settings.

- `docker.hostops`: the socket of `hostops` in the container, default `/run/gustaw/hostops.sock`. An empty value is
  an error. See "Docker and the host".

## Secrets

The secrets come from the credential store of maya-auth. The process has one store and one preload. At the start,
the preload reads each secret of `credentials.secrets`. A missing secret stops the start.

- `credentials.vault`: the name of the vault.
- `credentials.socket`: the socket of the credential daemon, e.g.
  `/run/gustaw/maya-auth-vaultkeeper-daemon.sock`. Empty or absent: no credential daemon.
- `credentials.secrets`: for each secret its `system` and `key` in the vault, and optionally the environment
  variable `env`. The store asks the credential daemon, then a vault folder, then the variable `env` or the file
  of `<env>_FILE`.
- The service needs the secrets `broker_username`, `broker_password` and the secret of `mattermost.token_secret`,
  default `mattermost_token`.
- The deployment project grants the vault in `maya-auth-vaultkeeper-daemon-grants.override.yaml`. The container has
  no vault.

## Deployment

- Service user: `SERVICE_USER` of `config/service.env` beside the override file of `--override`. The process then runs
  as this user, and the host folders are its XDG folders. `prepare.sh` makes them with `sudo -u`. The deploy folder
  stays in the home of the user that deploys.
- `prepare.sh` copies the grants files of the project and each `*-grants.override.yaml` beside the override file
  into the deploy folder. It replaces each `${NAME}` with its value in `.env`.
- The host mounts `/run/gustaw` read-only at `/run/gustaw` in its `compose.override.yaml`: the sockets of `hostops`
  and of the credential daemon.
- A tag `gustaw_security_scanner-vX.Y.Z` builds the image `ghcr.io/npstash/gustaw_security_scanner:X.Y.Z` and the
  release with the deploy bundle `gustaw_security_scanner-deploy-X.Y.Z.tar.gz` and `SHA256SUMS`. The bundle holds
  `compose.yaml` with the image of the version, `prepare.sh` and `hostops-grants.yaml`. The tag version must equal
  the version in `pyproject.toml`.

## Mounts

| Host folder | Container folder | Content |
| --- | --- | --- |
| tmpfs, owner `HOST_UID` | `gustaw_security_scanner:/home/gustaw_security_scanner` | `HOME` |
| tmpfs, owner `HOST_UID` | `gustaw_security_scanner:/tmp` | Temporary files |
| `${HOST_CONFIG_HOME}/gustaw_security_scanner` (read-only) | `.config/gustaw_security_scanner` below `HOME` | `config.yaml`, the certificate of the Agent Broker |
| `${HOST_DATA_HOME}/gustaw_security_scanner` | `.local/share/gustaw_security_scanner` below `HOME` | `state.db`, `results/` |
| `${HOST_STATE_HOME}/gustaw_security_scanner` | `.local/state/gustaw_security_scanner` below `HOME` | `gustaw_security_scanner.log` |
| `/etc/localtime` (read-only) | `gustaw_security_scanner:/etc/localtime` | The time zone of `schedule` |
| `/run/gustaw` (read-only), from `compose.override.yaml` of the host | `gustaw_security_scanner:/run/gustaw` | The sockets of the credential daemon and `hostops` |

The Trivy container mounts `${HOST_CACHE_HOME}/gustaw_security_scanner-trivy` at `/home/trivy/.cache/trivy`.

At the first start of this version, the service deletes the fixes of the old kind `aio_update` from `state.db`, once.

## Commands

| Task | Command |
| --- | --- |
| Tests | `./run.sh test` |
| Deploy a release | `deploy.sh` of the deployment project |
| Check the configuration and the secret | `docker compose run --rm gustaw_security_scanner check` in the deploy folder |
| One scan now | `docker exec -d gustaw_security_scanner python -m gustaw_security_scanner scan`; the log shows the run |
| Log | `${HOST_STATE_HOME}/gustaw_security_scanner/gustaw_security_scanner.log` |
