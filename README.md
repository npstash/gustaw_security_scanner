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
   Caddyfile), tell how each target is reachable. They are facts for the plan.
4. **Upstream.** For each registry image with fixes, the service asks the registry: is the same tag rebuilt, is
   there a newer tag? Trivy scans the new image. Only an image that fixes findings gives a fix. See "Upstream".
5. **Candidates.** The rules in [candidates.py](src/security_scanner/candidates.py) make the fix candidates from the
   findings with a fixed version. Each candidate has a kind, a risk, an impact, and for a manual fix the exact steps.
   See "Risk and impact".
6. **Plan.** An agent of the Agent Broker gets the candidates and returns declarative data: the packages of an apt fix,
   a higher risk or impact, the texts and a remark. It returns no command. See "Plan".
7. **Closed.** Each earlier fix that waits, and that this scan does not find again, closes. If this scan has another
   fix of the same kind for the same target, it is "Superseded at <time>". Else it gets ✅ and "Resolved at <time>
   (not found by the scan)". A fix of a target that this scan could not scan stays.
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

`python -m security_scanner clear` deletes each post of the bot in the channel. It does not change the state
database.

Risk and impact have a colour mark, because Mattermost cannot colour words. Risk: 🔴 critical, 🟠 high, 🟢 low.
Impact: 🔴 high, 🟠 medium, 🟢 low. A time is the local time of the host, with the zone.

The service runs a scan each day at `schedule`. The default `schedule: off` has no daily scan; the deployment project of
a host sets the time. `python -m security_scanner scan`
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
| medium | Automatic after an approval; a service stops for a time | `apt_upgrade` of the Docker engine, `pull_recreate`, `aio_update` |
| high | A reboot or a manual step is necessary | `apt_upgrade` of the kernel, `libc6`, `systemd` or `dbus`; `manual` |

- The agent can raise the risk and the impact of a candidate. It cannot lower them.
- The matrix puts a finding without a fixed version into the column `no fix`. It puts a finding that no fix covers
  into `not planned`.

## Fix kinds

[executor.py](src/security_scanner/executor.py) has one command template for each kind. The action gives only
checked values: package names, or the Compose labels of the current containers of the image.

| Kind | Commands |
| --- | --- |
| `apt_upgrade` | `apt-get update`, then `apt-get install --only-upgrade` of the packages, on the host. `NEEDRESTART_MODE=l`: no service restarts. A kernel fix then removes the old kernels. It reports if a reboot is necessary |
| `pull_recreate` | `docker compose pull` and `docker compose up -d --no-deps` of the services of the image, on the host. Only if the registry rebuilt the same tag, and the new image fixes findings |
| `remove_old_kernels` | Purge the packages of each kernel version that is not running and is not the newest installed one, on the host. For findings only in kernels older than the running kernel. It installs nothing and needs no reboot |
| `aio_update` | `/daily-backup.sh` of the Nextcloud AIO mastercontainer with `AUTOMATIC_UPDATES=1`. Only if the registry has a newer image of an AIO container that fixes findings; else the AIO images wait for an upstream fix |
| `manual` | No command. The message gives the exact steps: a newer patch tag, an upgrade that needs a decision, a newer apt snapshot or new library pins of a local image, or a reboot |
| `waiting` | No command, no message. The registry has no image that fixes the findings yet. The summary counts it |

- The host commands run in a short-lived privileged container of this image, with `nsenter` into the namespaces
  of the host.
- A dry fix runs no command (see "Dry run").
- A local image pins its base image with a digest and its OS packages with an apt snapshot in its `Dockerfile`. For
  fixed OS packages, its fix is manual: set `APT_SNAPSHOT` to the time of the scan, commit, and deploy.
  `deployment.local_images.<image>.dockerfile` gives the path of the `Dockerfile` in the project.
- A package of one kernel version, e.g. `linux-headers-7.0.0-43-generic`, never gets a newer version. A kernel fix
  upgrades the kernel meta packages of its flavour instead: `linux-generic`, `linux-image-generic`,
  `linux-headers-generic` and `linux-tools-generic`.
- After the upgrade, a kernel fix purges the packages of each kernel version that is not running and is not the
  newest installed one. It purges no other package. The reboot stays manual.
- The service reads the running kernel of the host with `uname -r` in its own container: a container shares the
  kernel of the host. A finding in a kernel older than the running one goes to `remove_old_kernels`, not to the
  kernel upgrade.
- A `pull_recreate` or `aio_update` fix that is done is not proposed again for the same image.
- A fix that waits for an approval or for a person is not proposed again. Its post stays.

## Upstream

For an image from a registry, with fixable findings, Nextcloud AIO included:

1. The digest of the same tag in the registry differs from the local one: Trivy scans the new digest. If it fixes
   findings, the fix is `pull_recreate`.
2. A newer patch tag of the same form exists, e.g. `2.11.10-alpine` for `2.11.9-alpine`: Trivy scans it. If it fixes
   findings, the fix is `manual`, with the edit of the tag in the deployment project.
3. Only a newer minor or major version exists: the fix is `manual`, and its first step is a decision.
4. Else the image waits for an upstream fix.

The registry gives an anonymous token. The service reads only manifests and tag lists.

## Plan

An agent of the Agent Broker makes the plan. `planner.models` lists the models that the scanner can use, as
`agent:model`, e.g. `claude:sonnet` or `opencode:cloudflare/@cf/openai/gpt-oss-120b`; `planner.model` is the default.
`planner.agents` gives the tools and the effort of each agent. `scan --model <agent:model>` uses another listed model
for one run. Each batch of candidates is
one session: the service creates it with the model, the effort and the tools of `planner`, sends one command, reads
the reply, and deletes the session. The message holds the instructions and the candidates as JSON.
[planner.py](src/security_scanner/planner.py) has the instructions.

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
- `results/<run>/plan-request-<batch>.txt` and `plan-reply-<batch>-<attempt>.txt` keep the requests and the replies,
  for an audit. A batch has one retry.
- The client library of the Agent Broker is a dependency: `update.sh` copies it from the clone of
  `gustaw_agent_broker` into the image. The login of the broker comes from the vault.

## Trivy

- Trivy runs in its own container, as the user of the service, with `--read-only`, `--cap-drop ALL` and no
  Docker socket.
- Host: Trivy scans the root file system of the host, mounted read-only at `/host` without the mounts below it. Empty tmpfs mounts hide each path of
  `trivy.hidden_paths`, e.g. `/home` and `/mnt`. These paths hold secrets, data drives, or the data of the containers.
- An image with a registry digest: Trivy reads it from the registry by its digest.
- A local image: the service writes it with `docker image save` into the cache folder. Trivy reads the tar
  file. The service deletes the file after the scan.
- Pin `trivy.image` with its digest. Before a change of the version, check the signature:

  ```
  docker buildx imagetools inspect aquasec/trivy:<version> --format '{{json .Manifest.Digest}}'
  docker run --rm ghcr.io/sigstore/cosign/cosign:<version> verify \
      --certificate-identity-regexp 'https://github\.com/aquasecurity/' \
      --certificate-oidc-issuer https://token.actions.githubusercontent.com \
      ghcr.io/aquasecurity/trivy@<digest>
  ```

## Security

- The service has the Docker socket. This gives root on the host. The fixes need it: an apt upgrade on the host, and
  new containers.
- The agent produces data, not commands. The service checks each value against the candidates.
- The agent has only web tools. A prompt injection in a CVE text could make it send data of the request to a web
  site: the package versions and the exposure of the host.
- The approval listener has no port on the host. It is in the Docker network of Mattermost. It accepts a click only
  with the token of the action and from a user of `approvers`. Mattermost does not show the token to the users.
- The service posts as the bot of `mattermost.token_secret`, through the REST API. It reads the access token from the
  vault. It never writes the token into a log or a message. Without the token, the service does not start.

## Configuration

[config/config.example.yaml](config/config.example.yaml) has each setting. The deployed copy is
`${HOST_CONFIG_HOME}/gustaw/security_scanner/config.yaml`.

## Mounts

| Host folder | Container folder | Content |
| --- | --- | --- |
| tmpfs, owner `HOST_UID` | `security_scanner:/home/gustaw/security_scanner` | `HOME` |
| `${DOCKER_SOCKET}` | `security_scanner:/var/run/docker.sock` | The Docker socket |
| `${HOST_CONFIG_HOME}/gustaw/security_scanner` (read-only) | `.config/gustaw/security_scanner` below `HOME` | `config.yaml` |
| `${HOST_DATA_HOME}/gustaw/security_scanner` | `.local/share/gustaw/security_scanner` below `HOME` | `state.db`, `results/` |
| `${HOST_STATE_HOME}/gustaw/security_scanner` | `.local/state/gustaw/security_scanner` below `HOME` | `security_scanner.log` |
| `${HOST_CACHE_HOME}/gustaw/security_scanner` | `.cache/gustaw/security_scanner` below `HOME` | `trivy/`, `images/` |
| `/etc/localtime` (read-only) | `security_scanner:/etc/localtime` | The time zone of `schedule` |

## Commands

| Task | Command |
| --- | --- |
| Tests | `./run.sh test` |
| Build and start | `update.sh` of the clone, through `deploy.sh` of the deployment project |
| Check the configuration and the secret | `docker compose run --rm security_scanner check` in the deploy folder |
| One scan now | `docker exec -d security_scanner python -m security_scanner scan` |
| Log | `${HOST_STATE_HOME}/gustaw/security_scanner/security_scanner.log` |
