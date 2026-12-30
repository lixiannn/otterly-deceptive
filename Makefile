GO ?= go
IMAGE ?= otterly-deceptive:local
DOCKER_CONFIG_FALLBACK ?= /tmp/otterly-docker-config

.PHONY: build fmt test race vet e2e management-up management-down image management-image

build:
	$(GO) build -trimpath -o bin/otterlydeceptive ./cmd/otterlydeceptive
	$(GO) build -trimpath -o bin/otterly-management ./cmd/otterly-management

fmt:
	$(GO) fmt ./...

test:
	$(GO) test ./...

race:
	$(GO) test -race ./...

vet:
	$(GO) vet ./...

e2e:
	$(GO) test -tags e2e ./tests/e2e

management-up:
	@if [ -z "$${DOCKER_CONFIG:-}" ]; then mkdir -p "$(DOCKER_CONFIG_FALLBACK)" && printf '{}\n' > "$(DOCKER_CONFIG_FALLBACK)/config.json"; fi
	DOCKER_CONFIG="$${DOCKER_CONFIG:-$(DOCKER_CONFIG_FALLBACK)}" docker compose up --build management

management-down:
	docker compose down

image:
	@if [ -z "$(BUNDLE_DIR)" ]; then \
		echo "BUNDLE_DIR is required, for example: make image BUNDLE_DIR=/path/to/approved-bundle" >&2; \
		exit 2; \
	fi
	@if [ -z "$${DOCKER_CONFIG:-}" ]; then mkdir -p "$(DOCKER_CONFIG_FALLBACK)" && printf '{}\n' > "$(DOCKER_CONFIG_FALLBACK)/config.json"; fi
	GO=$(GO) IMAGE=$(IMAGE) DOCKER_CONFIG="$${DOCKER_CONFIG:-$(DOCKER_CONFIG_FALLBACK)}" ./scripts/build-image.sh "$(BUNDLE_DIR)"

management-image:
	@if [ -z "$${DOCKER_CONFIG:-}" ]; then mkdir -p "$(DOCKER_CONFIG_FALLBACK)" && printf '{}\n' > "$(DOCKER_CONFIG_FALLBACK)/config.json"; fi
	DOCKER_CONFIG="$${DOCKER_CONFIG:-$(DOCKER_CONFIG_FALLBACK)}" docker build -f Dockerfile.management -t otterly-deceptive-management:local .
