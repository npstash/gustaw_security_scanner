#!/usr/bin/env bash
# Update the security scanner on the host. Run it in the clone of the project.
#   update.sh [--override FILE]    pull the current branch, build the image from the committed code, run prepare.sh, start the container
#   update.sh --no-up ...          do all steps except "docker compose up -d"
#   update.sh --pull ...           accepted for older callers: each build pulls the base image
#   update.sh --purge ...          after the build, remove each image <service>:<commit> of an earlier build
#                                  (<service>:latest, <service>:previous and the current commit stay)
#   update.sh --dry-run ...        print the steps; run no git command and no Docker command that changes something
# The script does not switch the branch. It never prints a secret. It stops at the first error with a non-zero exit code.
set -euo pipefail

SERVICE="gustaw_security_scanner"
BROKER="gustaw_agent_broker"
BROKER_CLIENT="components/client"

main() {
    local dry=0 up=1 purge=0 project step=0
    local -a prepare_args=()
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --dry-run) dry=1; prepare_args+=("--dry-run"); shift ;;
            --no-up) up=0; shift ;;
            --pull) shift ;;
            --purge) purge=1; shift ;;
            --override) [[ $# -ge 2 ]] || { echo "update: --override needs a file" >&2; return 2; }
                prepare_args+=("--override" "$(realpath "$2")"); shift 2 ;;
            *) echo "usage: update.sh [--dry-run] [--no-up] [--pull] [--purge] [--override FILE]" >&2; return 2 ;;
        esac
    done
    project="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

    note() { step=$((step + 1)); printf 'update: step %d: %s\n' "$step" "$*"; }
    fail() { printf 'update: error: %s\n' "$*" >&2; exit 1; }
    # Run a command that changes something. In a dry run, print it.
    act() { if [[ $dry -eq 1 ]]; then printf 'update: would run: %s\n' "$*"; else "$@"; fi; }
    git_() { git -C "$project" "$@"; }

    # --purge: remove each image <service>:<commit> of an earlier build. <service>:latest and the current commit stay.
    # Docker does not remove an image that a container uses: such an image stays, with a warning.
    purge_old_images() {
        local current="$1" tag
        if [[ $dry -eq 1 ]]; then
            printf 'update: would run: docker image rm of each %s:<commit> except latest and %s\n' "$SERVICE" "$current"
            return 0
        fi
        while IFS= read -r tag; do
            [[ "$tag" == "latest" || "$tag" == "previous" || "$tag" == "$current" || "$tag" == "<none>" ]] && continue
            docker image rm "$SERVICE:$tag" \
                || printf 'update: warning: a container uses %s:%s: it stays\n' "$SERVICE" "$tag" >&2
        done < <(docker image ls "$SERVICE" --format '{{.Tag}}')
    }

    # 1. The branch and the work tree.
    note "check the clone $project"
    [[ "$(id -u)" != "0" ]] || fail "do not run this script as root"
    local branch
    branch="$(git_ symbolic-ref --quiet --short HEAD)" || fail "HEAD is detached. Check out a branch, then run the script again."
    if [[ -n "$(git_ status --porcelain --untracked-files=no)" ]]; then
        fail "the clone has local changes. Commit or discard them, then run the script again."
    fi
    printf 'update: branch %s\n' "$branch"

    # 2. Pull the current branch. The branch does not change.
    note "pull the branch $branch"
    act git -C "$project" pull --ff-only

    # 3. The Agent Broker: its client library goes into the image. dependencies.txt finds its clone.
    local broker_dir
    broker_dir="$(python3 "$project/src/gustaw_security_scanner/dependencies.py" "$BROKER" "$project")" \
        || fail "the dependency $BROKER is missing. Clone it next to the project."
    printf 'update: dependency %s: %s\n' "$BROKER" "$broker_dir"

    # 4. Build the image from the committed code, not from the work tree.
    local commit context="$project/.local_assets/build"
    commit="$(git_ rev-parse --short=12 HEAD)"
    note "build the image $SERVICE:$commit from the committed code"
    act rm -rf "$context"
    act mkdir -p "$context/opt/gustaw_security_scanner" "$context/opt/$BROKER"
    if [[ $dry -eq 1 ]]; then
        printf 'update: would run: git archive HEAD of the project into %s\n' "$context/opt/gustaw_security_scanner"
        printf 'update: would run: git archive HEAD %s of %s\n' "$BROKER_CLIENT" "$broker_dir"
    else
        # HEAD:<prefix>: only this project, also if it is a folder of a larger repository.
        git_ archive "HEAD:$(git_ rev-parse --show-prefix)" | tar -x -C "$context/opt/gustaw_security_scanner"
        git -C "$broker_dir" archive HEAD "$BROKER_CLIENT" | tar -x -C "$context/opt/$BROKER"
        # One fixed time for all files: Docker then reuses the layers of files that did not change.
        find "$context" -exec touch -h -d @0 {} +
    fi
    # The base image floats: pull its tag, then build from the digest of the pulled image.
    # The label gustaw.base.image of the image thus records the digest. BUILD_TIME runs each step again.
    local base_tag base_ref
    base_tag="$(git_ show "HEAD:Dockerfile" | sed -n 's/^ARG[[:space:]]\{1,\}BASE_IMAGE=//p' | head -n 1)"
    [[ -n "$base_tag" && "$base_tag" != *@* ]] || fail "ARG BASE_IMAGE of Dockerfile must name the base image by tag"
    note "pull the base image $base_tag"
    act docker pull -q "$base_tag"
    if [[ $dry -eq 1 ]]; then
        base_ref="$base_tag@sha256:<digest>"
    else
        base_ref="$base_tag@$(docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$base_tag" \
            | sed -n "s|^${base_tag%:*}@||p" | head -n 1)"
        [[ "$base_ref" == *@sha256:* ]] || fail "the digest of $base_tag is unknown"
    fi
    # The image of the last build stays as $SERVICE:previous for a rollback.
    if docker image inspect "$SERVICE:latest" >/dev/null 2>&1; then
        act docker tag "$SERVICE:latest" "$SERVICE:previous"
    fi
    local -a build_args=(--build-arg "BASE_IMAGE=$base_ref" --build-arg "BUILD_TIME=$(date -u +%Y-%m-%dT%H:%M:%SZ)")
    act docker build "${build_args[@]}" -t "$SERVICE:$commit" -t "$SERVICE:latest" \
        --build-arg "GUSTAW_SECURITY_SCANNER_COMMIT=$commit" \
        -f "$context/opt/gustaw_security_scanner/Dockerfile" "$context"

    if [[ $purge -eq 1 ]]; then
        note "remove the old images (--purge): keep $SERVICE:latest and $SERVICE:$commit"
        purge_old_images "$commit"
    fi

    # 5. The host folders, the deploy folder and .env.
    note "prepare the deploy folder"
    "$project/prepare.sh" "${prepare_args[@]}" || fail "prepare.sh failed"

    # 6. Create the container again from the new image.
    if [[ $up -eq 0 ]]; then
        note "skip docker compose up -d (--no-up)"
        return 0
    fi
    note "run the container"
    act docker compose --project-directory "$HOME/containers/$SERVICE" up -d
    note "done"
}

# The body is in a function, so that bash has read the whole script before the pull changes the file.
main "$@"
exit
