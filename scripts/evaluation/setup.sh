#!/usr/bin/env bash
set -euo pipefail

source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/config.sh"

STATE_TOOL="$SCRIPT_DIR/state.py"
DVWA_BOOTSTRAP="$SCRIPT_DIR/dvwa_bootstrap.py"
OPENAPI_GENERATOR="$SCRIPT_DIR/generate-dvwa-openapi.sh"

resolve_image_ref() {
  local component=$1
  local key=$2
  local mutable_ref=$3
  local cached

  cached=$(python3 "$STATE_TOOL" get-version --file "$VERSIONS_FILE" --component "$component" --key "$key")
  if [[ -n "$cached" ]]; then
    printf '%s' "$cached"
    return
  fi

  docker pull "$mutable_ref" >/dev/null
  cached=$(docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$mutable_ref" | sed '/^$/d' | head -n 1)
  [[ "$cached" == *@sha256:* ]] || die "could not resolve an immutable digest for $mutable_ref"
  printf '%s' "$cached"
}

wait_for_http() {
  local url=$1
  local attempts=${2:-90}
  local attempt
  for ((attempt=1; attempt<=attempts; attempt++)); do
    if curl -fsS --max-time 2 "$url" >/dev/null 2>&1; then
      return
    fi
    sleep 2
  done
  die "endpoint did not become ready: $url"
}

setup_dvwa() {
  local dvwa_image_ref mariadb_image_ref instance env_file base_url instances_csv
  ensure_runtime_dirs
  for command in git python3 curl docker stat; do
    require_command "$command"
  done
  docker compose version >/dev/null 2>&1 || die "Docker Compose is required"

  log "Checking out pinned DVWA source"
  clone_pinned "$DVWA_REPO_URL" "$DVWA_COMMIT" "$UPSTREAM_DIR/dvwa"

  dvwa_image_ref=$(resolve_image_ref dvwa image_ref "$DVWA_IMAGE")
  mariadb_image_ref=$(resolve_image_ref dvwa mariadb_image_ref "$MARIADB_IMAGE")
  for instance in "${DVWA_INSTANCES[@]}"; do
    env_file=$(dvwa_instance_env "$instance")
    python3 "$STATE_TOOL" ensure-dvwa-env \
      --output "$env_file" \
      --dvwa-image-ref "$dvwa_image_ref" \
      --mariadb-image-ref "$mariadb_image_ref"
    secure_runtime_file "$env_file"
  done

  for instance in "${DVWA_INSTANCES[@]}"; do
    base_url=$(dvwa_instance_url "$instance")
    log "Starting loopback-only DVWA instance $instance at $base_url"
    compose_dvwa_instance "$instance" up -d --wait --wait-timeout 180
    wait_for_http "$base_url/setup.php"
    python3 "$DVWA_BOOTSTRAP" --base-url "$base_url"

    python3 "$STATE_TOOL" record-version --file "$VERSIONS_FILE" --component "dvwa-$instance" \
      "repository=$DVWA_REPO_URL" \
      "commit=$DVWA_COMMIT" \
      "image_ref=$dvwa_image_ref" \
      "mariadb_image_ref=$mariadb_image_ref" \
      "security_level=low" \
      "base_url=$base_url"
    log "DVWA $instance is ready at $base_url"
  done

  instances_csv=$(IFS=,; printf '%s' "${DVWA_INSTANCES[*]}")
  python3 "$STATE_TOOL" record-version --file "$VERSIONS_FILE" --component dvwa \
    "repository=$DVWA_REPO_URL" \
    "commit=$DVWA_COMMIT" \
    "image_ref=$dvwa_image_ref" \
    "mariadb_image_ref=$mariadb_image_ref" \
    "security_level=low" \
    "base_url=$DVWA_BASE_URL" \
    "instances=$instances_csv"
}

setup_strix() {
  local strix_venv="$VENVS_DIR/strix"
  local version_output

  require_command uv
  log "Installing isolated Strix $STRIX_VERSION environment"
  if [[ ! -x "$strix_venv/bin/python" ]]; then
    uv venv --python 3.12 "$strix_venv"
  fi
  uv pip install --python "$strix_venv/bin/python" "strix-agent==$STRIX_VERSION"
  [[ -x "$strix_venv/bin/strix" ]] || die "Strix executable was not installed"

  cat >"$BIN_DIR/run-strix" <<EOF
#!/usr/bin/env bash
set -euo pipefail
if [[ -z \${OPENROUTER_API_KEY:-} && -f "$OPENROUTER_SECRET_FILE" ]]; then
  OPENROUTER_API_KEY=\$(sed -n 's/^OPENROUTER_API_KEY=//p' "$OPENROUTER_SECRET_FILE" | tail -n 1)
fi
export LLM_API_KEY="\${OPENROUTER_API_KEY:-}"
export STRIX_LLM="$STRIX_MODEL"
exec "$strix_venv/bin/strix" "\$@"
EOF
  chmod 700 "$BIN_DIR/run-strix"

  version_output=$("$BIN_DIR/run-strix" --version 2>&1)
  [[ "$version_output" == *"$STRIX_VERSION"* ]] || die "unexpected Strix version output: $version_output"
  python3 "$STATE_TOOL" record-version --file "$VERSIONS_FILE" --component strix \
    "repository=https://github.com/usestrix/strix" \
    "release=v$STRIX_VERSION" \
    "commit=$STRIX_COMMIT" \
    "model=$STRIX_MODEL" \
    "wrapper=$BIN_DIR/run-strix"
  log "Strix $STRIX_VERSION is installed at $BIN_DIR/run-strix"
}

setup_tools() {
  write_openrouter_template_if_missing "$OPENROUTER_SECRET_FILE"
  if ! try_load_openrouter_key >/dev/null; then
    log "OpenRouter key is not configured; continuing with Strix installation"
    log "Populate $OPENROUTER_SECRET_FILE, then rerun setup.sh tools to apply it"
  fi
  setup_strix
  python3 "$SCRIPT_DIR/check_openrouter_model.py" --model "$OPENROUTER_MODEL"
}

show_status() {
  local instance env_file base_url
  ensure_runtime_dirs
  for instance in "${DVWA_INSTANCES[@]}"; do
    env_file=$(dvwa_instance_env "$instance")
    base_url=$(dvwa_instance_url "$instance")
    if [[ -f "$env_file" ]]; then
      compose_dvwa_instance "$instance" ps
      if curl -fsS --max-time 2 "$base_url/login.php" >/dev/null 2>&1; then
        log "DVWA $instance: reachable at $base_url"
      else
        log "DVWA $instance: not reachable at $base_url"
      fi
    else
      log "DVWA $instance: not configured"
    fi
  done

  if [[ -x "$BIN_DIR/run-strix" ]]; then
    log "Strix: $("$BIN_DIR/run-strix" --version 2>/dev/null || printf 'installed')"
  else
    log "Strix: not installed"
  fi

}

show_logs() {
  local service=${1:-}
  local instance=${2:-}
  ensure_runtime_dirs
  case "$service" in
    dvwa)
      if [[ -n "$instance" ]]; then
        compose_dvwa_instance "$instance" logs --tail=200 dvwa db
      else
        for instance in "${DVWA_INSTANCES[@]}"; do
          printf '==> DVWA %s <==\n' "$instance" >&2
          compose_dvwa_instance "$instance" logs --tail=200 dvwa db
        done
      fi
      ;;
    *)
      die "usage: $0 logs dvwa [INSTANCE]"
      ;;
  esac
}

usage() {
  cat <<EOF
usage: $0 COMMAND

Commands:
  dvwa         Deploy two pinned DVWA baseline instances and verify database reset plus login
  tools        Install pinned Strix and verify the configured OpenRouter model
  all          Run dvwa, generate the OpenAPI contract, and install tools
  status       Show local service status
  logs SERVICE Show bounded logs for dvwa
EOF
}

case ${1:-} in
  dvwa) setup_dvwa ;;
  tools) setup_tools ;;
  all)
    setup_dvwa
    "$OPENAPI_GENERATOR"
    setup_tools
    ;;
  status) show_status ;;
  logs)
    shift
    show_logs "${1:-}" "${2:-}"
    ;;
  *) usage >&2; exit 2 ;;
esac
