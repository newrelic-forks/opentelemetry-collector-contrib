#!/usr/bin/env bash
# Renders cmd/nrcollector/builder-config.yaml into <out-file>: fills the
# collector versions from the repo and replaces every local module with its
# checkout. Run from the repo root. Prints core_version=<v> as its last line.
set -euo pipefail

OUT="${1:?usage: render-config.sh <out-file>}"
VERSIONS_FILE="${VERSIONS_FILE:-versions.yaml}"
CORE_CONFIG="${CORE_CONFIG:-cmd/otelcontribcol/builder-config.yaml}"

CONTRIB_VERSION=$(awk '/^  contrib-base:/{f=1} f&&/version:/{print $2; exit}' "$VERSIONS_FILE")
CORE_VERSION=$(awk '/collector\/receiver\/otlpreceiver /{print $4; exit}' "$CORE_CONFIG")
[ -n "$CONTRIB_VERSION" ] || { echo "cannot read contrib-base version from $VERSIONS_FILE" >&2; exit 1; }
[ -n "$CORE_VERSION" ] || { echo "cannot read otlpreceiver version from $CORE_CONFIG" >&2; exit 1; }
export CONTRIB_VERSION CORE_VERSION

envsubst '${CONTRIB_VERSION} ${CORE_VERSION}' < cmd/nrcollector/builder-config.yaml > "$OUT"

# Paths resolve from the generated module dir (_build/nrcollector), two levels below the repo root.
while IFS= read -r gomod; do
  dir=$(dirname "$gomod")
  mod=$(awk '/^module /{print $2; exit}' "$gomod")
  echo "  - ${mod} => ../..${dir#.}" >> "$OUT"
done < <(find . -name go.mod -not -path './_build/*' | sort)

echo "core_version=${CORE_VERSION}"
