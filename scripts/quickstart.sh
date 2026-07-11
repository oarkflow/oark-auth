#!/usr/bin/env sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"
CONFIG=${AUTHX_CONFIG:-config.json}
if [ ! -f go.sum ]; then
  echo "Resolving pinned Oarkflow dependencies..."
  ./scripts/bootstrap.sh
fi
go run ./cmd/authctl init -config "$CONFIG"
printf '\nAuthX frontend: http://localhost:8080/\n'
printf 'Stop the server with Ctrl+C.\n\n'
exec go run ./cmd/authd -config "$CONFIG"
