GO ?= go
EMDASH := $(shell printf '\342\200\224')

PLATFORMS ?= linux/amd64,linux/arm64
BUILDER ?= tessera-check
CHECK_PORT ?= 8484
CHECK_NET ?= 10.213.87
# A separate project, so that a real deployment on this machine is not touched.
CHECK_COMPOSE := TESSERA_PORT=$(CHECK_PORT) TESSERA_NET=$(CHECK_NET) \
	docker compose --env-file /dev/null -p tessera-check -f deploy/compose.proxy.yml

CREATE_BUILDER = docker buildx inspect $(BUILDER) >/dev/null 2>&1 || docker buildx create --name $(BUILDER) --driver docker-container
BUILD_IMAGE = docker buildx build --builder $(BUILDER) --platform $(PLATFORMS) --output type=cacheonly .

.PHONY: test lint check build docker-build docker-check

build:
	$(GO) build -o bin/tessera-server ./cmd/tessera-server

test:
	$(GO) test ./...

lint:
	$(GO) vet ./...
	@test -z "$$(gofmt -l cmd internal)" || { gofmt -l cmd internal; echo "run gofmt"; exit 1; }
	@if grep -rnI --exclude-dir=.git --exclude-dir=data --exclude-dir=bin "$(EMDASH)" . ; then echo "em dash found"; exit 1; fi

check: lint test

# Builds the image for both architectures, without loading or pushing it.
docker-build:
	$(CREATE_BUILDER)
	$(BUILD_IMAGE)

# Also runs the proxy recipe and asks for its health. The containers, their
# data and the builder are removed afterwards, also when a step fails.
docker-check:
	@trap '$(CHECK_COMPOSE) down -v --rmi local; docker buildx rm $(BUILDER)' EXIT; \
	set -e; \
	$(CREATE_BUILDER); \
	$(BUILD_IMAGE); \
	$(CHECK_COMPOSE) up -d --build; \
	curl -fsS --retry 30 --retry-delay 1 --retry-all-errors http://127.0.0.1:$(CHECK_PORT)/api/v1/health; \
	echo; \
	$(CHECK_COMPOSE) exec -T -u 65532:65532 server tessera-server backup /data/check.db
