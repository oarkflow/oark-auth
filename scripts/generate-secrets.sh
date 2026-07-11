#!/usr/bin/env sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"
CONFIG=${1:-config.json}
if [ ! -f go.sum ]; then
  echo "Resolving pinned Oarkflow dependencies..."
  ./scripts/bootstrap.sh
fi
# config.Load creates/repairs .env atomically and never prints secret values.
go run ./cmd/authctl init -config "$CONFIG"
printf 'Secrets are ready in %s/.env (mode 0600). Existing valid values were preserved.\n' "$ROOT"
