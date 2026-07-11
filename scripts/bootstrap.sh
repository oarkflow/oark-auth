#!/usr/bin/env sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

required=$(awk '/^go / { print $2 }' go.mod)
current=$(GOTOOLCHAIN=local go env GOVERSION 2>/dev/null | sed 's/^go//')

version_at_least() {
	awk -v current="$1" -v required="$2" 'BEGIN {
		split(current, c, "."); split(required, r, ".")
		for (i = 1; i <= 3; i++) {
			cv = (c[i] == "" ? 0 : c[i] + 0)
			rv = (r[i] == "" ? 0 : r[i] + 0)
			if (cv > rv) exit 0
			if (cv < rv) exit 1
		}
		exit 0
	}'
}

printf 'Using Go %s; module requires Go %s\n' "$current" "$required"
if ! version_at_least "$current" "$required"; then
	cat >&2 <<MSG
AuthX requires Go $required or newer because the pinned Oarkflow dependencies use that toolchain.
Install a current Go release, or enable Go toolchain downloads and run this script again.
MSG
	exit 1
fi

GOTOOLCHAIN=local go get github.com/oarkflow/fh@a582026d3996d182089a646a650c70045372621b
GOTOOLCHAIN=local go get github.com/oarkflow/squealx@6a2265a46886624f17d5a3a1ee3a9984800c89bc
GOTOOLCHAIN=local go get github.com/oarkflow/securetoken@9f3110be9fd30c83dacbe7c652c778e1a416a0cf
GOTOOLCHAIN=local go get github.com/oarkflow/tcpguard@e5fbb17fdfbceaee0eab44da8f0548d99d1b5d45
GOTOOLCHAIN=local go mod tidy
GOTOOLCHAIN=local go mod verify
