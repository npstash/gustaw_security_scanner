# Image of the security scanner.
# The build context is .local_assets/build/ of the project: update.sh fills it with git archive of this project
# into opt/gustaw/security_scanner/, and the client library of the Agent Broker into opt/gustaw/gustaw_agent_broker/.
# The image holds no secret, no vault and no part of maya-agent-kit.
# A host with a vault mounts the vault and the vault tool beside the code (compose.override.yaml of the host).
# The image also runs the host commands of the fixes: a short-lived privileged container with nsenter.
FROM docker:29.1.3-cli AS docker-cli

FROM ubuntu:26.04

ARG SECURITY_SCANNER_COMMIT=unknown
ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 \
    PATH=/opt/venv/bin:$PATH \
    PYTHONPATH=/opt/gustaw/security_scanner/src

# Python in a venv. util-linux gives nsenter.
RUN apt-get update \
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
