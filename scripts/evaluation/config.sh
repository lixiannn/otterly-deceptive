#!/usr/bin/env bash

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
PROJECT_ROOT=$(cd "$SCRIPT_DIR/../.." && pwd)
DEFAULT_EVAL_ROOT=$(cd "$PROJECT_ROOT/.." && pwd)/otterly-deceptive-evaluation
EVAL_ROOT=${OTTERLY_EVAL_ROOT:-$DEFAULT_EVAL_ROOT}

UPSTREAM_DIR="$EVAL_ROOT/upstream"
STATE_DIR="$EVAL_ROOT/state"
SECRETS_DIR="$EVAL_ROOT/secrets"
LOGS_DIR="$EVAL_ROOT/logs"
BIN_DIR="$EVAL_ROOT/bin"
VENVS_DIR="$EVAL_ROOT/venvs"
OPENROUTER_SECRET_FILE="$SECRETS_DIR/openrouter.env"
VERSIONS_FILE="$STATE_DIR/versions.json"

DVWA_REPO_URL="https://github.com/digininja/DVWA.git"
DVWA_COMMIT="5c41a21910ff71d9aabfa356193c2fb9af035661"
DVWA_IMAGE="ghcr.io/digininja/dvwa:latest"
MARIADB_IMAGE="docker.io/library/mariadb:10"
DVWA_BASE_URL="http://127.0.0.1:4280"
DVWA_INSTANCES=(baseline baseline2)

STRIX_VERSION="1.8.1"
STRIX_COMMIT="0ac7e0ee646a00a29edbd771ef265141e39dc207"

OPENROUTER_MODEL="deepseek/deepseek-v4.1-flash-1214"
OPENROUTER_BASE_URL="https://openrouter.ai/api/v1"
STRIX_MODEL="openrouter/$OPENROUTER_MODEL"

log() {
  printf '[evaluation] %s\n' "$*" >&2
}

die() {
  printf '[evaluation] error: %s\n' "$*" >&2
  exit 1
}

require_command() {
  command -v "$1" >/dev/null 2>&1 || die "required command not found: $1"
}

ensure_runtime_dirs() {
  install -d -m 700 "$EVAL_ROOT" "$UPSTREAM_DIR" "$STATE_DIR" "$SECRETS_DIR" "$LOGS_DIR" "$BIN_DIR" "$VENVS_DIR"
  chmod 700 "$EVAL_ROOT" "$SECRETS_DIR" "$STATE_DIR"
}

secure_runtime_file() {
  local path=$1
  local mode filesystem username windows_path
  [[ -f "$path" ]] || die "missing file: $path"
  chmod 600 "$path" 2>/dev/null || true
  mode=$(stat -c '%a' "$path")
  if [[ "$mode" == "600" || "$mode" == "400" ]]; then
    return
  fi

  filesystem=$(stat -f -c '%T' "$path")
  if [[ "$filesystem" == "v9fs" || "$filesystem" == "drvfs" || "$filesystem" == "9p" ]]; then
    command -v icacls.exe >/dev/null 2>&1 || die "cannot secure $path: icacls.exe is unavailable"
    command -v wslpath >/dev/null 2>&1 || die "cannot secure $path: wslpath is unavailable"
    username=$(cmd.exe /d /c 'echo %USERNAME%' 2>/dev/null | tr -d '\r' || true)
    [[ -n "$username" ]] || username=$(id -un)
    windows_path=$(wslpath -w "$path")
    icacls.exe "$windows_path" /inheritance:r /grant:r "${username}:F" >/dev/null || die "failed to restrict Windows ACL on $path"
    return
  fi

  die "$path must have mode 600 or 400, found $mode"
}

require_private_file() {
  secure_runtime_file "$1"
}

write_openrouter_template_if_missing() {
  local path=$1
  if [[ ! -f "$path" ]]; then
    umask 077
    printf '# Set a dedicated OpenRouter API key. Do not commit this file.\nOPENROUTER_API_KEY=\n' >"$path"
    chmod 600 "$path"
  fi
  require_private_file "$path"
}

try_load_openrouter_key() {
  local key=${OPENROUTER_API_KEY:-}
  local line name value
  if [[ -z "$key" && -f "$OPENROUTER_SECRET_FILE" ]]; then
    require_private_file "$OPENROUTER_SECRET_FILE"
    while IFS= read -r line || [[ -n "$line" ]]; do
      [[ "$line" == OPENROUTER_API_KEY=* ]] || continue
      name=${line%%=*}
      value=${line#*=}
      if [[ -n "$value" ]]; then
        key=$value
      fi
    done <"$OPENROUTER_SECRET_FILE"
  fi
  [[ -n "$key" ]] || return 1
  [[ "$key" =~ ^[A-Za-z0-9._-]+$ ]] || return 1
  printf '%s' "$key"
}

load_openrouter_key() {
  local key
  key=$(try_load_openrouter_key) || die "OpenRouter key is not set; populate $OPENROUTER_SECRET_FILE or export OPENROUTER_API_KEY"
  printf '%s' "$key"
}

clone_pinned() {
  local repository=$1
  local commit=$2
  local destination=$3

  if [[ -d "$destination/.git" ]]; then
    local current
    current=$(git -C "$destination" rev-parse HEAD)
    [[ "$current" == "$commit" ]] || die "$destination is pinned to $current, expected $commit"
    return
  fi
  [[ ! -e "$destination" ]] || die "$destination exists but is not a Git checkout"

  git clone --filter=blob:none --no-checkout "$repository" "$destination"
  git -C "$destination" fetch --depth=1 origin "$commit"
  git -C "$destination" checkout --detach "$commit"
  [[ "$(git -C "$destination" rev-parse HEAD)" == "$commit" ]] || die "failed to pin $destination to $commit"
}

dvwa_instance_project() {
  case "$1" in
    baseline) printf 'otterly-dvwa-baseline' ;;
    baseline2) printf 'otterly-dvwa-baseline-2' ;;
    *) die "unknown DVWA instance: $1" ;;
  esac
}

dvwa_instance_port() {
  case "$1" in
    baseline) printf '4280' ;;
    baseline2) printf '4281' ;;
    *) die "unknown DVWA instance: $1" ;;
  esac
}

dvwa_instance_url() {
  printf 'http://127.0.0.1:%s' "$(dvwa_instance_port "$1")"
}

dvwa_instance_env() {
  case "$1" in
    baseline) printf '%s' "$STATE_DIR/dvwa.env" ;;
    baseline2) printf '%s' "$STATE_DIR/dvwa-$1.env" ;;
    *) die "unknown DVWA instance: $1" ;;
  esac
}

compose_dvwa_instance() {
  local instance=$1
  local project port env_file
  shift
  project=$(dvwa_instance_project "$instance")
  port=$(dvwa_instance_port "$instance")
  env_file=$(dvwa_instance_env "$instance")
  [[ -f "$env_file" ]] || die "missing DVWA runtime file for $instance: $env_file"
  DVWA_PORT="$port" docker compose \
    --project-directory "$PROJECT_ROOT" \
    -p "$project" \
    --env-file "$env_file" \
    -f "$PROJECT_ROOT/evaluation/dvwa/compose.yml" \
    "$@"
}

compose_dvwa() {
  compose_dvwa_instance "$1" "${@:2}"
}
