#!/bin/sh
# Build and start the local source checkout without changing upstream deployment.
set -eu
cd "$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)"
umask 077

if [ ! -e .env.local ]; then
  password=$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')
  printf 'POSTGRES_PASSWORD=%s\n' "$password" > .env.local
fi
mkdir -p .local-runtime .local-runtime/ice-lock data
# LIMINWALL_OFFENSIVE=1: the attack-simulation build. Agent commands run in a second container that
# sees only these folders (RFC 0004). Made here so that they belong to this user, not to root.
if [ "${LIMINWALL_OFFENSIVE:-}" = 1 ]; then
  mkdir -p data/tasks data/sessions data/.tools data/runner-ca data/cmd-output data/cmd-output/tasks data/cmd-output/sessions
fi
if [ ! -e .local-runtime/jwt.key ]; then
  od -An -N32 -tx1 /dev/urandom | tr -d ' \n' > .local-runtime/jwt.key
fi
if [ ! -s .env.local ] || [ ! -s .local-runtime/jwt.key ]; then
  printf 'Existing .env.local or JWT key is empty; restore it instead of rotating credentials.\n' >&2
  exit 1
fi
# The first-run setup page asks for this token; it only matters until the admin password is set.
if ! grep -q '^LIMINWALL_SETUP_TOKEN=' .env.local; then
  printf 'LIMINWALL_SETUP_TOKEN=%s\n' "$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')" >> .env.local
fi
chmod 600 .env.local .local-runtime/jwt.key

# The container does not run as root. Give it this user's UID so it can use data/ and the JWT key.
LIMINWALL_UID=$(id -u) LIMINWALL_GID=$(id -g)
if [ "$LIMINWALL_UID" -eq 0 ]; then
  LIMINWALL_UID=1000 LIMINWALL_GID=1000
  chown -R 1000:1000 data .local-runtime
fi
export LIMINWALL_UID LIMINWALL_GID
# Files written by the earlier root container are not writable any more; do not guess, ask.
if [ -n "$(find data ! -user "$LIMINWALL_UID" -print -quit)" ]; then
  printf 'data/ has files not owned by UID %s (written by an earlier root container).\nRun this, then start again: sudo chown -R %s:%s data\n' \
    "$LIMINWALL_UID" "$LIMINWALL_UID" "$LIMINWALL_GID" >&2
  exit 1
fi

set -- --env-file .env.local -f deploy/compose/local.yml
if [ "${LIMINWALL_OFFENSIVE:-}" = 1 ]; then
  set -- "$@" -f deploy/compose/runner.yml
  if [ -n "${LIMINWALL_RUNNER_RUNTIME:-}" ]; then
    case "$LIMINWALL_RUNNER_RUNTIME" in
      *[!A-Za-z0-9._/-]*)
        printf 'Invalid LIMINWALL_RUNNER_RUNTIME: %s\n' "$LIMINWALL_RUNNER_RUNTIME" >&2
        exit 1
        ;;
    esac
    avail_runtimes=$(docker info --format '{{range $k,$v := .Runtimes}}{{$k}} {{end}}' 2>/dev/null || true)
    case " $avail_runtimes " in
      *" $LIMINWALL_RUNNER_RUNTIME "*) ;;
      *)
        printf 'LIMINWALL_RUNNER_RUNTIME=%s is not registered in Docker daemon (available: %s).\n' \
          "$LIMINWALL_RUNNER_RUNTIME" "${avail_runtimes:-none}" >&2
        exit 1
        ;;
    esac
    set -- "$@" -f deploy/compose/runner-runtime.yml
  fi
  if [ "${LIMINWALL_BROWSER_RUNNER:-}" = 1 ]; then
    set -- "$@" -f deploy/compose/browser-runner.yml
  fi
  if [ "${LIMINWALL_TASK_CONTAINERS:-}" = 1 ]; then
    mkdir -p .local-runtime/launcher-tokens .local-runtime/launcher-auth .local-runtime/runner-auth data/cmd-output/tasks data/cmd-output/sessions
    chmod 700 .local-runtime/launcher-tokens .local-runtime/launcher-auth .local-runtime/runner-auth
    if [ ! -s .local-runtime/launcher-auth/token ]; then
      od -An -N32 -tx1 /dev/urandom | tr -d ' \n' > .local-runtime/launcher-auth/token
    fi
    if [ ! -s .local-runtime/runner-auth/token ]; then
      od -An -N32 -tx1 /dev/urandom | tr -d ' \n' > .local-runtime/runner-auth/token
    fi
    chmod 600 .local-runtime/launcher-auth/token .local-runtime/runner-auth/token
    if [ "$(id -u)" -eq 0 ]; then
      chown -R "$LIMINWALL_UID:$LIMINWALL_GID" .local-runtime/launcher-tokens .local-runtime/launcher-auth .local-runtime/runner-auth data/cmd-output
    fi
    LIMINWALL_HOST_ROOT="$(pwd)"
    if [ -z "${LIMINWALL_SANDBOX_NETWORK:-}" ]; then
      proj=$(basename "$LIMINWALL_HOST_ROOT" | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9_-')
      LIMINWALL_SANDBOX_NETWORK="${proj}_sandbox"
    fi
    if [ -z "${LIMINWALL_DOCKER_GID:-}" ]; then
      if [ -S /var/run/docker.sock ]; then
        LIMINWALL_DOCKER_GID=$(stat -c '%g' /var/run/docker.sock 2>/dev/null || stat -f '%g' /var/run/docker.sock 2>/dev/null || printf '%s' "$LIMINWALL_GID")
      else
        LIMINWALL_DOCKER_GID="$LIMINWALL_GID"
      fi
    fi
    export LIMINWALL_HOST_ROOT LIMINWALL_SANDBOX_NETWORK LIMINWALL_DOCKER_GID
    set -- "$@" -f deploy/compose/launcher.yml
    # The browser-runner sits on the same sandbox network as the task containers and mounts every
    # task's and chat's folder: give it its own dedicated relay token (distinct from runner-auth
    # because browser MCP runs without Landlock under the same UID) (#245 / #248).
    if [ "${LIMINWALL_BROWSER_RUNNER:-}" = 1 ]; then
      mkdir -p .local-runtime/browser-runner-auth
      chmod 700 .local-runtime/browser-runner-auth
      if [ ! -s .local-runtime/browser-runner-auth/token ]; then
        od -An -N32 -tx1 /dev/urandom | tr -d ' \n' > .local-runtime/browser-runner-auth/token
      fi
      chmod 600 .local-runtime/browser-runner-auth/token
      if [ "$(id -u)" -eq 0 ]; then
        chown -R "$LIMINWALL_UID:$LIMINWALL_GID" .local-runtime/browser-runner-auth
      fi
      set -- "$@" -f deploy/compose/launcher-browser-runner.yml
    fi
  fi
fi
if [ -f .local-runtime/attack-range/bridge/compose.env ]; then
  set -- "$@" --env-file .local-runtime/attack-range/bridge/compose.env -f deploy/compose/range-bridge.yml
fi
docker compose "$@" config --quiet
docker compose "$@" up -d --build --wait --wait-timeout 180
if [ "${LIMINWALL_OFFENSIVE:-}" = 1 ] && [ -n "${LIMINWALL_RUNNER_RUNTIME:-}" ]; then
  runner_cid=$(docker compose "$@" ps -q runner)
  actual_runtime=$(docker inspect -f '{{.HostConfig.Runtime}}' "$runner_cid" 2>/dev/null || true)
  if [ -z "$runner_cid" ] || [ "$actual_runtime" != "$LIMINWALL_RUNNER_RUNTIME" ]; then
    printf 'runner runtime verification failed: expected LIMINWALL_RUNNER_RUNTIME=%s, actual=%s (container=%s). Stopping the runner.\n' \
      "$LIMINWALL_RUNNER_RUNTIME" "${actual_runtime:-unknown}" "${runner_cid:-missing}" >&2
    # Do not leave commands running on a weaker runtime than the one asked for.
    docker compose "$@" stop runner >&2 || true
    exit 1
  fi
fi
printf 'First-run setup token: LIMINWALL_SETUP_TOKEN in .env.local (needed only until the admin password is set).\n'
