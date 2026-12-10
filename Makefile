.DEFAULT_GOAL := build
.PHONY: build build-all check check-fast vet test race sign-keygen run

GO ?= go
VERSION ?=
# Without OUTPUT binaries go to /dev/null: a compile check that leaves no artifacts behind.
# OUTPUT=<dir> keeps them, e.g. `make build-all OUTPUT=/tmp/shion-agent`.
OUTPUT ?=
LDFLAGS := -s -w$(if $(strip $(VERSION)), -X github.com/sokach7c/shion-agent/internal/version.Version=$(VERSION))
out = $(if $(OUTPUT),$(OUTPUT)/$(1),/dev/null)
compile = CGO_ENABLED=0 GOOS=linux $(1) $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o $(call out,$(2)) ./cmd/shion-agent

build:
	$(if $(OUTPUT),@mkdir -p $(OUTPUT))
	$(call compile,,shion-agent)

build-all:
	$(if $(OUTPUT),@mkdir -p $(OUTPUT))
	$(call compile,GOARCH=amd64,shion-agent-linux-amd64)
	$(call compile,GOARCH=arm64,shion-agent-linux-arm64)

check:
	./scripts/check.sh --ci

check-fast:
	./scripts/check.sh --fast

vet:
	$(GO) vet ./...
	cd tools/sign && GOWORK=off $(GO) vet ./...

test:
	$(GO) test -count=1 ./...

# Race instrumentation needs CGO and a native toolchain.
race:
	CGO_ENABLED=1 $(GO) test -race ./...

sign-keygen:
	cd tools/sign && GOWORK=off $(GO) run . --generate-key

run:
	$(GO) run ./cmd/shion-agent
