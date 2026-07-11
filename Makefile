SHELL := /bin/sh
GO ?= go
CONFIG ?= config.json

.PHONY: deps setup quickstart doctor fmt fmt-check test race vet bench run build clean package

deps:
	./scripts/bootstrap.sh

setup: deps
	$(GO) run ./cmd/authctl init -config $(CONFIG)

quickstart:
	./scripts/quickstart.sh

doctor:
	$(GO) run ./cmd/authctl doctor -config $(CONFIG)

fmt:
	gofmt -w $$(find . -name '*.go' -type f)

fmt-check:
	@test -z "$$(gofmt -l $$(find . -name '*.go' -type f))" || { gofmt -l $$(find . -name '*.go' -type f); exit 1; }

test:
	$(GO) test ./...

race:
	$(GO) test -race ./...

vet:
	$(GO) vet ./...

bench:
	$(GO) test ./authx -run '^$$' -bench=. -benchmem

build:
	mkdir -p bin
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags='-s -w' -o bin/authd ./cmd/authd
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags='-s -w' -o bin/authctl ./cmd/authctl

run:
	$(GO) run ./cmd/authd -config $(CONFIG)

clean:
	rm -rf bin dist authx.db authx.db-shm authx.db-wal

package:
	mkdir -p dist
	zip -qr dist/authx.zip . -x 'dist/*' 'bin/*' '*.db' '*.db-shm' '*.db-wal'
