GO ?= go
EMDASH := $(shell printf '\342\200\224')

.PHONY: test lint check build

build:
	$(GO) build -o bin/tessera-server ./cmd/tessera-server

test:
	$(GO) test ./...

lint:
	$(GO) vet ./...
	@test -z "$$(gofmt -l cmd internal)" || { gofmt -l cmd internal; echo "run gofmt"; exit 1; }
	@if grep -rnI --exclude-dir=.git --exclude-dir=data --exclude-dir=bin "$(EMDASH)" . ; then echo "em dash found"; exit 1; fi

check: lint test
