# gustaw_security_scanner

The security scanner of a Docker host. It scans the host and the image of each container with Trivy. An opencode
agent plans the fixes. The service reports to Mattermost, runs the low-impact fixes, and runs each other fix after an
approval in Mattermost.

The decisions are in [ADL.md](ADL.md). The files of a host are in its deployment project, e.g.
`projects/deployment_nuc15/gustaw_security_scanner/`.

## Pipeline

One run does these steps:

1. **Scan.** The inventory lists the host and the image of each container, running or stopped. Trivy scans each target
   in a separate container. See "Trivy".
2. **Collect.** The Trivy reports go to `results/<run>/` of the data folder. `targets.tsv` lists the targets.
   A run deletes the reports of the earlier runs. The state database keeps the actions.
3. **Candidates.** The rules in [candidates.py](src/security_scanner/candidates.py) make the fix candidates from the
   findings with a fixed version. Each candidate has a kind, a risk and an impact. See "Risk and impact".
4. **Plan.** The opencode agent `trivy` gets the candidates and returns declarative data: which candidates to do, the
   packages of an apt fix, the risk, the impact and the texts. It returns no command. See "Plan".
5. **Summary.** Mattermost gets a matrix: the number of findings for each risk and each impact.
6. **Automatic fixes.** Mattermost gets the list of the low-impact fixes. The service runs them.
7. **Approvals.** Mattermost gets one message with an **Approve** button for each medium-impact or high-impact
   fix, and one message with **Approve all**. An approval has no timeout. The service runs a fix when it is
   approved.

The service runs a scan each day at `schedule`; `schedule: off` turns the daily scan off. `python -m security_scanner scan`
runs one scan now.

## Risk and impact

| Risk | Meaning | Rule |
| --- | --- | --- |
| low | A compromise soon is unlikely | Trivy severity LOW, MEDIUM or UNKNOWN |
| high | A compromise is likely; an immediate action is not necessary | Trivy severity HIGH |
| critical | A compromise can occur at any time | Trivy severity CRITICAL |

| Impact | Meaning | Fix kinds |
| --- | --- | --- |
| low | Automatic, no interruption of a service | `apt_upgrade` of host packages |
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
| `apt_upgrade` | `apt-get update`, then `apt-get install --only-upgrade` of the packages, on the host. `NEEDRESTART_MODE=l`: no service restarts. It reports if a reboot is necessary |
| `pull_recreate` | `docker compose pull` and `docker compose up -d --no-deps` of the services of the image, on the host. Only for an image with a moving tag, e.g. `latest` |
| `aio_update` | `/daily-backup.sh` of the Nextcloud AIO mastercontainer with `AUTOMATIC_UPDATES=1` |
| `manual` | No command. The message gives the manual steps, e.g. a new pinned tag or a rebuild of a local image |

- The host commands run in a short-lived privileged container of this image, with `nsenter` into the namespaces
  of the host.
- With `apply_fixes: false`, each fix only reports its commands.
- A `pull_recreate` or `aio_update` fix that is done is not proposed again for the same image.
- A fix that waits for an approval is not proposed again. The next run lists it with **Approve all**.

## Plan

The agent `trivy` of the opencode server makes the plan. The service runs
`docker exec -i <container> opencode run --agent trivy --format json --archived`. The message holds the instructions
and the candidates as JSON. [planner.py](src/security_scanner/planner.py) has the instructions.

- The service accepts an entry only if it names a candidate, and only packages of that candidate.
- The service removes line breaks and Mattermost mentions from the texts of the agent.
- If the agent fails, or gives no entry for a candidate, the fix waits for an approval. No fix runs automatically
  without a plan of the agent.

The agent needs this definition in the opencode configuration. Each permission is `deny`, thus the agent has no
tools. The agent must use only its own model: a fallback to another model must be off.

```json
"trivy": {
  "description": "Plans the security fixes of gustaw_security_scanner from Trivy findings. Data only, no tools.",
  "mode": "primary",
  "model": "<provider>/<model>",
  "prompt": "You are the fix planner of gustaw_security_scanner. ...",
  "steps": 1,
  "permission": "deny"
}
```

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
- The approval listener has no port on the host. It is in the Docker network of Mattermost. It accepts a click only
  with the token of the action and from a user of `approvers`. Mattermost does not show the token to the users.
- The service reads the hook URL from the vault. It never writes the URL into a log or a message.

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
