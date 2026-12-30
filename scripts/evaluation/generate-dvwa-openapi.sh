#!/usr/bin/env bash
set -euo pipefail

source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/config.sh"

OUTPUT_DIR="$PROJECT_ROOT/evaluation/dvwa"
OPENAPI_VALIDATOR_VERSION="0.9.0"
VALIDATOR_VENV="$VENVS_DIR/openapi"

ensure_runtime_dirs
for command in python3 uv curl; do
  require_command "$command"
done

[[ -d "$UPSTREAM_DIR/dvwa/.git" ]] || die "DVWA source is not provisioned; run setup.sh dvwa first"
[[ "$(git -C "$UPSTREAM_DIR/dvwa" rev-parse HEAD)" == "$DVWA_COMMIT" ]] || die "DVWA source commit does not match the configured pin"

log "Collecting benign DVWA traffic and generating the OpenAPI contract"
python3 "$SCRIPT_DIR/dvwa_openapi.py" generate \
  --source-dir "$UPSTREAM_DIR/dvwa" \
  --source-inventory "$STATE_DIR/dvwa-source-inventory.json" \
  --observed-inventory "$STATE_DIR/dvwa-observed-routes.json" \
  --output "$OUTPUT_DIR/openapi.json" \
  --auxiliary-output "$OUTPUT_DIR/auxiliary-routes.json" \
  --checksum-output "$OUTPUT_DIR/openapi.sha256" \
  --source-commit "$DVWA_COMMIT" \
  --base-url "$DVWA_BASE_URL"

log "Validating the contract against OpenAPI 3.2.1"
if [[ ! -x "$VALIDATOR_VENV/bin/python" ]]; then
  uv venv --python 3.12 "$VALIDATOR_VENV"
fi
uv pip install --python "$VALIDATOR_VENV/bin/python" "openapi-spec-validator==$OPENAPI_VALIDATOR_VERSION"
"$VALIDATOR_VENV/bin/openapi-spec-validator" "$OUTPUT_DIR/openapi.json"
python3 "$SCRIPT_DIR/dvwa_openapi.py" validate \
  --spec "$OUTPUT_DIR/openapi.json" \
  --source-inventory "$STATE_DIR/dvwa-source-inventory.json" \
  --observed-inventory "$STATE_DIR/dvwa-observed-routes.json"

log "OpenAPI contract, auxiliary route inventory, and checksum are ready under $OUTPUT_DIR"
