#!/usr/bin/env bash
# Prepare the deployment of the security scanner for the current user.
#   prepare.sh                     make the host folders, copy compose.yaml into the deploy folder, write .env beside it
#   prepare.sh --override FILE     also copy FILE as compose.override.yaml, and write the folders of the vault into .env
#   prepare.sh --dry-run ...       print the steps; change nothing
# Run it as the user that owns the service, not as root. It changes no folder or file that exists.
# A variable of the environment gives the Docker socket: DOCKER_SOCKET (default /var/run/docker.sock).
set -euo pipefail

SERVICE="security_scanner"
APP_FOLDER="gustaw/security_scanner"
VAULT="vault-security_scanner"
MAYA="maya-agent-kit"
PROJECT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LOOKUP="$PROJECT/src/security_scanner/dependencies.py"

fail() { echo "prepare: $*" >&2; exit 1; }

dry=0 override=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --dry-run) dry=1; shift ;;
        --override) [[ $# -ge 2 ]] || fail "--override needs a file"; override="$2"; shift 2 ;;
        *) echo "usage: prepare.sh [--dry-run] [--override FILE]" >&2; exit 2 ;;
    esac
done
# Run a command that changes something. In a dry run, print it.
act() { if [[ $dry -eq 1 ]]; then echo "prepare: would run: $*"; else "$@"; fi; }

[[ "$(id -u)" != "0" ]] || fail "do not run this script as root"
id -nG | tr ' ' '\n' | grep -qx docker || fail "the user $(id -un) is not in the group docker"
[[ -z "$override" || -f "$override" ]] || fail "the file $override does not exist"

HOST_UID="$(id -u)"
HOST_GID="$(id -g)"
HOST_HOME="${HOME:?HOME is not set}"
HOST_CONFIG_HOME="${XDG_CONFIG_HOME:-$HOST_HOME/.config}"
HOST_DATA_HOME="${XDG_DATA_HOME:-$HOST_HOME/.local/share}"
HOST_STATE_HOME="${XDG_STATE_HOME:-$HOST_HOME/.local/state}"
HOST_CACHE_HOME="${XDG_CACHE_HOME:-$HOST_HOME/.cache}"
DOCKER_SOCKET="${DOCKER_SOCKET:-/var/run/docker.sock}"
DOCKER_GID="$(stat -c %g "$DOCKER_SOCKET" 2>/dev/null)" || fail "the Docker socket $DOCKER_SOCKET is not found"
DEPLOY_DIR="$HOST_HOME/containers/$SERVICE"
VARS="HOST_UID HOST_GID HOST_CONFIG_HOME HOST_DATA_HOME HOST_STATE_HOME HOST_CACHE_HOME DOCKER_GID DOCKER_SOCKET"

if [[ -n "$override" ]]; then
    VAULT_DIR="$(python3 "$LOOKUP" "$VAULT" "$PROJECT")" || fail "the vault $VAULT is not found"
    VAULT_TOOL_DIR="$(python3 "$LOOKUP" "$MAYA" "$PROJECT")/tools/auth" || fail "$MAYA is not found"
    VARS="$VARS VAULT_DIR VAULT_TOOL_DIR"
fi

act mkdir -p \
    "$HOST_CONFIG_HOME/$APP_FOLDER" \
    "$HOST_DATA_HOME/$APP_FOLDER" \
    "$HOST_STATE_HOME/$APP_FOLDER" \
    "$HOST_CACHE_HOME/$APP_FOLDER/trivy" \
    "$HOST_CACHE_HOME/$APP_FOLDER/images" \
    "$DEPLOY_DIR"

act cp "$PROJECT/compose.yaml" "$DEPLOY_DIR/compose.yaml"
if [[ -n "$override" ]]; then
    act cp "$override" "$DEPLOY_DIR/compose.override.yaml"
else
    act rm -f "$DEPLOY_DIR/compose.override.yaml"
fi
if [[ $dry -eq 1 ]]; then
    echo "prepare: would write $DEPLOY_DIR/.env:"
else
    {
        echo "# Written by prepare.sh. Do not edit: run prepare.sh again."
        for var in $VARS; do printf '%s=%s\n' "$var" "${!var}"; done
    } > "$DEPLOY_DIR/.env"
    echo "prepare: wrote $DEPLOY_DIR/.env:"
fi
for var in $VARS; do printf '  %s=%s\n' "$var" "${!var}"; done
[[ -f "$HOST_CONFIG_HOME/$APP_FOLDER/config.yaml" ]] \
    || echo "prepare: copy the config.yaml of the host to $HOST_CONFIG_HOME/$APP_FOLDER/"
