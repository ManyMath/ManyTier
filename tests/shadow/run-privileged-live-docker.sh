#!/bin/bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

# shellcheck source=tests/shadow/validation-paths.sh
source "$ROOT/tests/shadow/validation-paths.sh"

# Run the privileged live lane inside a known-good privileged container.
# This is useful when your current shell (e.g., a devcontainer/distrobox) cannot
# acquire CAP_NET_ADMIN even as root, causing TUNSETIFF EPERM.

IMAGE="${MANYTIER_PRIV_LIVE_IMAGE:-ubuntu:24.04}"
HOST_UID="${HOST_UID:-$(id -u)}"
HOST_GID="${HOST_GID:-$(id -g)}"
# Resolve installed tools separately from the registry/cache CARGO_HOME.
HOST_HOME="${HOME:?HOME must be set}"
HOST_CARGO_HOME="${CARGO_HOME:-$HOST_HOME/.cargo}"
HOST_RUSTUP_HOME="${RUSTUP_HOME:-$HOST_HOME/.rustup}"
HOST_RUSTUP_BIN="$(command -v rustup || true)"
if [[ -z "$HOST_RUSTUP_BIN" ]]; then
  echo "Provision rustup and its cargo/rustc proxies on PATH before running the Docker lane." >&2
  exit 1
fi
HOST_TOOL_BIN="$(cd "$(dirname "$HOST_RUSTUP_BIN")" && pwd)"
if [[ ! -x "$HOST_TOOL_BIN/cargo" || ! -x "$HOST_TOOL_BIN/rustc" ]]; then
  echo "The Docker lane requires cargo and rustc proxies beside rustup: $HOST_TOOL_BIN" >&2
  exit 1
fi
CONTAINER_PATH="/opt/manytier-shadow:/opt/manytier-cargo-bin:/usr/local/bin:/usr/bin:/bin"
TARGET_DIR_REL="$(manytier_validation_repo_relative "${CARGO_TARGET_DIR:-${MANYTIER_VALIDATION_BUILD_ROOT:-target-user}}")"
SCRATCH_ROOT_REL="$(manytier_validation_repo_relative "$(manytier_validation_scratch_root)")"
OFFICIAL_BIN_HOST="$(manytier_validation_default_official_bin)"
OFFICIAL_SOURCE="${MANYTIER_VALIDATION_OFFICIAL_SOURCE:-$(manytier_validation_official_bin_source "$OFFICIAL_BIN_HOST")}"
SHADOW_BIN_HOST="$(manytier_validation_shadow_bin)"
SHADOW_BIN_CONTAINER="/opt/manytier-shadow/shadow"
declare -a SHADOW_BIN_MOUNT=()
OFFICIAL_BIN_CONTAINER=""
declare -a OFFICIAL_BIN_MOUNT=()
if [[ -n "${MANYTIER_ARTIFACT_ROOT:-}" ]]; then
  ARTIFACT_ROOT_REL="$(manytier_validation_repo_relative "$MANYTIER_ARTIFACT_ROOT")"
elif [[ -n "${MANYTIER_VALIDATION_ARTIFACT_ROOT:-}" ]]; then
  ARTIFACT_ROOT_REL="$(manytier_validation_repo_relative "$MANYTIER_VALIDATION_ARTIFACT_ROOT")"
else
  # Always collect an evidence bundle (and its manifest), as the host lane does.
  ARTIFACT_ROOT_REL="$(manytier_validation_repo_relative "$(manytier_validation_artifact_parent)/run-$(manytier_validation_timestamp)-docker")"
fi

if [[ ! -x "$OFFICIAL_BIN_HOST" ]]; then
  echo "Official zerotier-one binary is missing or not executable: $OFFICIAL_BIN_HOST" >&2
  exit 1
fi

if [[ -z "$SHADOW_BIN_HOST" || ! -x "$SHADOW_BIN_HOST" ]]; then
  echo "Shadow binary is missing or not executable: ${SHADOW_BIN_HOST:-<missing>}" >&2
  echo "Set MANYTIER_SHADOW_BIN or install shadow on the host before using the Docker wrapper." >&2
  exit 1
fi

SHADOW_BIN_MOUNT=(-v "$SHADOW_BIN_HOST:$SHADOW_BIN_CONTAINER:ro")

if manytier_validation_path_is_repo_local "$OFFICIAL_BIN_HOST"; then
  OFFICIAL_BIN_CONTAINER="$(manytier_validation_repo_relative "$OFFICIAL_BIN_HOST")"
else
  OFFICIAL_BIN_CONTAINER="/opt/manytier-official/zerotier-one"
  OFFICIAL_BIN_MOUNT=(-v "$OFFICIAL_BIN_HOST:$OFFICIAL_BIN_CONTAINER:ro")
fi

if docker run --rm --privileged --user 0:0 --device /dev/net/tun \
  -v "$PWD":/workspace \
  -v "$HOST_CARGO_HOME:$HOST_CARGO_HOME:ro" \
  -v "$HOST_TOOL_BIN:/opt/manytier-cargo-bin:ro" \
  -v "$HOST_RUSTUP_HOME:$HOST_RUSTUP_HOME:ro" \
  "${SHADOW_BIN_MOUNT[@]}" \
  "${OFFICIAL_BIN_MOUNT[@]}" \
  -e HOST_UID="$HOST_UID" \
  -e HOST_GID="$HOST_GID" \
  -e MANYTIER_DUMP_UDP="${MANYTIER_DUMP_UDP:-}" \
  -e MANYTIER_ARTIFACT_ROOT="$ARTIFACT_ROOT_REL" \
  -e MANYTIER_SHADOW_BIN="$SHADOW_BIN_CONTAINER" \
  -e MANYTIER_ZEROTIER_ONE_BIN="$OFFICIAL_BIN_CONTAINER" \
  -e MANYTIER_VALIDATION_OFFICIAL_HOST_PATH="$OFFICIAL_BIN_HOST" \
  -e MANYTIER_VALIDATION_OFFICIAL_SOURCE="$OFFICIAL_SOURCE" \
  -e MANYTIER_VALIDATION_SCRATCH_ROOT="$SCRATCH_ROOT_REL" \
  -e MANYTIER_VALIDATION_ENVIRONMENT_SHAPE="${MANYTIER_VALIDATION_ENVIRONMENT_SHAPE:-privileged-docker}" \
  -e MANYTIER_VALIDATION_RUNNER_KIND="${MANYTIER_VALIDATION_RUNNER_KIND:-docker}" \
  -e MANYTIER_SKIP_LOCAL_MANIFEST=1 \
  -e MANYTIER_WORKSPACE_ROOT=/workspace \
  -e HOME="$HOST_HOME" \
  -e CARGO_HOME="$HOST_CARGO_HOME" \
  -e RUSTUP_HOME="$HOST_RUSTUP_HOME" \
  -e PATH="$CONTAINER_PATH" \
  -e CARGO_TARGET_DIR="/workspace/$TARGET_DIR_REL" \
  -w /workspace "$IMAGE" \
  bash -c 'set -euo pipefail
    cleanup() {
      chown -R "$HOST_UID:$HOST_GID" /workspace/tests/shadow/artifacts "$CARGO_TARGET_DIR" 2>/dev/null || true
    }
    trap cleanup EXIT
    apt-get update >/dev/null && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      ca-certificates gcc g++ make pkg-config iproute2 iputils-ping \
      libglib2.0-0 python3 curl nodejs >/dev/null && \
    command -v cargo >/dev/null 2>&1 && \
    ./tests/shadow/run-privileged-live.sh'; then
  DOCKER_STATUS=0
else
  DOCKER_STATUS=$?
fi

if [[ -n "$ARTIFACT_ROOT_REL" ]]; then
  if ! MANYTIER_ARTIFACT_ROOT="$ARTIFACT_ROOT_REL" \
       MANYTIER_ZEROTIER_ONE_BIN="$OFFICIAL_BIN_CONTAINER" \
       MANYTIER_VALIDATION_OFFICIAL_HOST_PATH="$OFFICIAL_BIN_HOST" \
       MANYTIER_VALIDATION_OFFICIAL_SOURCE="$OFFICIAL_SOURCE" \
       MANYTIER_VALIDATION_ENVIRONMENT_SHAPE="${MANYTIER_VALIDATION_ENVIRONMENT_SHAPE:-privileged-docker}" \
       MANYTIER_VALIDATION_RUNNER_KIND="${MANYTIER_VALIDATION_RUNNER_KIND:-docker}" \
       ./tests/shadow/write-self-hosted-validation-manifest.sh --artifact-root "$ARTIFACT_ROOT_REL" >/dev/null; then
    echo "WARNING: failed to generate self-hosted validation manifest on host" >&2
  fi
fi

exit "$DOCKER_STATUS"
