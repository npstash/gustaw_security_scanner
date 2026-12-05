# Image of the security scanner.
# The build context is .local_assets/build/ of the project: update.sh fills it with git archive of this project
# into opt/gustaw_security_scanner/, and the client library of the Agent Broker into opt/gustaw_agent_broker/.
# The image holds no secret, no vault and no part of maya-agent-kit.
# A host with vaultkeeper mounts /run/gustaw (compose.override.yaml of the host); another host mounts the vault and the
# vault tool beside the code.
# The scanner reaches Docker and the host only through the host operation service hostops. The image has no Docker CLI.

# The base image floats: ARG BASE_IMAGE names it by tag. The build script pulls the tag and gives
# BASE_IMAGE with the digest of the pulled image, so the label gustaw.base.image records the digest.
# Each build upgrades the apt packages from the live Ubuntu archive. For fixes of OS packages, deploy again.
ARG BASE_IMAGE=ubuntu:26.04
FROM ${BASE_IMAGE}
ARG BASE_IMAGE
LABEL gustaw.base.image=${BASE_IMAGE}
# The build script sets BUILD_TIME at each build: each later step runs again, and apt upgrades the packages.
ARG BUILD_TIME=unknown
LABEL gustaw.build.time=${BUILD_TIME}

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 \
    PATH=/opt/venv/bin:$PATH \
    PYTHONPATH=/opt/gustaw_security_scanner/src

# Python in a venv.
# /usr/bin/pebble of the base image is not used: the removal removes its findings.
# The archive server can fail to deliver a file: apt retries each download.
RUN printf 'Acquire::Retries "10";\nAcquire::http::Timeout "120";\nAcquire::https::Timeout "120";\n' > /etc/apt/apt.conf.d/80-retries \
    && apt-get update -q --error-on=any \
    && apt-get upgrade -y -q \
    && apt-get install -y --no-install-recommends python3 python3-venv ca-certificates \
    && rm -f /usr/bin/pebble \
    && rm -rf /var/lib/apt/lists/* \
    && python3 -m venv /opt/venv

COPY opt /opt
WORKDIR /opt/gustaw_security_scanner
# The service does not use pip at run time: the removal removes pip and its vendored copies from the image.
RUN pip install -r requirements.txt \
    && python -m pip uninstall -y -q pip

# compose.yaml sets the user of the container and its HOME, a tmpfs.
# Declared here, not at the top: each RUN after an ARG depends on its value, and a new commit would rebuild each layer.
ARG GUSTAW_SECURITY_SCANNER_COMMIT=unknown
ENV GUSTAW_SECURITY_SCANNER_COMMIT=${GUSTAW_SECURITY_SCANNER_COMMIT}
ENTRYPOINT ["python", "-m", "gustaw_security_scanner"]
CMD ["serve"]
