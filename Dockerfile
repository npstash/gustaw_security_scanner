# Image of the security scanner.
# The build context is .local_assets/build/ of the project: update.sh fills it with git archive of this project
# into opt/gustaw/security_scanner/, and the client library of the Agent Broker into opt/gustaw/gustaw_agent_broker/.
# The image holds no secret, no vault and no part of maya-agent-kit.
# A host with vaultkeeper mounts /run/gustaw (compose.override.yaml of the host); another host mounts the vault and the
# vault tool beside the code.
# A host with hostops needs no Docker CLI. On a host without hostops, the image uses the Docker CLI, and it runs the
# host commands of the fixes: a short-lived privileged container with nsenter.
FROM docker:29.1.3-cli@sha256:4fa0ee1f3a7e4354c4ea34558b6d4ee32859baf4973d4c8ccc8e7fe3dd730c04 AS docker-cli

# The digest pins the base image, and APT_SNAPSHOT pins the apt packages to a snapshot of the Ubuntu archive.
# Fixes of OS packages: set APT_SNAPSHOT to a newer time in UTC. A new base image: set its digest. Commit, then deploy.
FROM ubuntu:26.04@sha256:d66b366dac61b575bee2aef07e9c26e8070096fbe84a3d4d3eb0da069b5d76db

ARG APT_SNAPSHOT=20261128T000000Z

ARG SECURITY_SCANNER_COMMIT=unknown
ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 \
    PATH=/opt/venv/bin:$PATH \
    PYTHONPATH=/opt/gustaw/security_scanner/src

# Python in a venv. util-linux gives nsenter.
# ca-certificates from the live archive first: apt needs it for the HTTPS snapshot. A failed snapshot stops the build.
RUN apt-get update -q \
    && apt-get install -y -q --no-install-recommends ca-certificates \
    && apt-get update -q --snapshot "$APT_SNAPSHOT" --error-on=any \
    && apt-get upgrade -y -q \
    && apt-get install -y --no-install-recommends python3 python3-venv ca-certificates util-linux \
    && rm -rf /var/lib/apt/lists/* \
    && python3 -m venv /opt/venv \
    && command -v nsenter

# The Docker CLI and the Compose plugin. The process talks to the Docker socket of the host.
COPY --from=docker-cli /usr/local/bin/docker /usr/local/bin/docker
COPY --from=docker-cli /usr/local/libexec/docker/cli-plugins/docker-compose /usr/local/libexec/docker/cli-plugins/docker-compose

COPY opt /opt
WORKDIR /opt/gustaw/security_scanner
RUN pip install -r requirements.txt

# compose.yaml sets the user of the container and its HOME, a tmpfs.
ENV SECURITY_SCANNER_COMMIT=${SECURITY_SCANNER_COMMIT}
ENTRYPOINT ["python", "-m", "security_scanner"]
CMD ["serve"]
