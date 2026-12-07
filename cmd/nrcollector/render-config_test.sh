#!/usr/bin/env bash
# Tests for render-config.sh. Run from the repo root.
set -euo pipefail

SCRIPT=cmd/nrcollector/render-config.sh
OUT=$(mktemp)
trap 'rm -f "$OUT"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }

core_line=$(bash "$SCRIPT" "$OUT" | tail -1)
[[ "$core_line" =~ ^core_version=v0\.[0-9]+\.[0-9]+ ]] || fail "bad core_version line: $core_line"
grep -qF "otlpreceiver ${core_line#core_version=}" "$OUT" || fail "core version not applied to otlpreceiver"

grep -q '\${' "$OUT" && fail "unsubstituted placeholder left in output"

want=$(awk '/^  contrib-base:/{f=1} f&&/version:/{print $2; exit}' versions.yaml)
[ -n "$want" ] || fail "could not parse contrib-base version"
grep -q "receiver/mysqlreceiver $want" "$OUT" || fail "contrib version $want not applied"

for r in otlpreceiver hostmetricsreceiver nrmysqlreceiver nroracledbreceiver nrpostgresqlreceiver \
  nrsqlserverreceiver mysqlreceiver oracledbreceiver postgresqlreceiver sqlserverreceiver; do
  grep -q "/$r " "$OUT" || fail "receiver $r missing"
done

NR=github.com/newrelic-forks/opentelemetry-collector-contrib
grep -qF "$NR/internal/nrsqlquery => ../../internal/nrsqlquery" "$OUT" || fail "nrsqlquery replace missing"
grep -qF "$NR/receiver/nroracledbreceiver => ../../receiver/nroracledbreceiver" "$OUT" || fail "nroracledb replace missing"

EMPTY=$(mktemp)
if VERSIONS_FILE=$EMPTY bash "$SCRIPT" "$OUT" >/dev/null 2>&1; then
  rm -f "$EMPTY"; fail "expected non-zero exit with empty versions file"
fi
rm -f "$EMPTY"
echo PASS
