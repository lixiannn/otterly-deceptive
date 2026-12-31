#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
GO_BIN=${GO:-go}
IMAGE=${IMAGE:-otterly-deceptive:local}

if [[ $# -ne 1 || -z "${1:-}" ]]; then
  echo "usage: $0 /path/to/approved-bundle" >&2
  exit 2
fi
BUNDLE_DIR=$1

if [[ ! -d "$BUNDLE_DIR" ]]; then
  echo "bundle directory not found: $BUNDLE_DIR" >&2
  exit 1
fi
BUNDLE_ABS=$(cd "$BUNDLE_DIR" && pwd)

for required in plan.json config.json discovery.json activation.json; do
  if [[ ! -f "$BUNDLE_ABS/$required" ]]; then
    echo "bundle is missing $required" >&2
    exit 1
  fi
done

(
  cd "$ROOT_DIR"
  "$GO_BIN" run ./cmd/otterlydeceptive serve --bundle "$BUNDLE_ABS" --check
)

STAGE_DIR=$(mktemp -d)
trap 'rm -rf "$STAGE_DIR"' EXIT

mkdir -p "$STAGE_DIR/bundle"
cp "$ROOT_DIR/go.mod" "$ROOT_DIR/go.sum" "$ROOT_DIR/Dockerfile" "$STAGE_DIR/"
cp "$ROOT_DIR/LICENSE" "$ROOT_DIR/THIRD_PARTY_NOTICES.md" "$STAGE_DIR/"
cp -R "$ROOT_DIR/cmd" "$ROOT_DIR/internal" "$STAGE_DIR/"
cp -R "$ROOT_DIR/third_party" "$STAGE_DIR/"
cp \
  "$BUNDLE_ABS/plan.json" \
  "$BUNDLE_ABS/config.json" \
  "$BUNDLE_ABS/discovery.json" \
  "$BUNDLE_ABS/activation.json" \
  "$STAGE_DIR/bundle/"

docker build \
  --file "$STAGE_DIR/Dockerfile" \
  --build-arg BUNDLE_DIR=bundle \
  --tag "$IMAGE" \
  "$STAGE_DIR"

echo "built $IMAGE from reviewed bundle $BUNDLE_ABS"
