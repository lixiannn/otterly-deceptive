# Repository Guidelines

## Project Structure & Module Organization

OtterlyDeceptive is a Go 1.22+ POC for OpenAPI-driven API deception. The module path is `github.com/lixiannn/otterly-deceptive`.

- `cmd/otterlydeceptive/`: CLI entrypoint for `plan`, `validate`, `digest`, `approve`, `serve`, and `healthcheck`.
- `cmd/otterly-management/`: management dashboard server.
- `internal/`: reusable packages. `openapi`, `routes`, `schema`, and `model` handle contracts; `planner` calls the BYO OpenAI-compatible model; `config`, `validation`, and `approval` implement deterministic gates; `runtime`, `shadow`, `evidence`, `canary`, `discovery`, `webhook`, and `telemetry` implement proxy behavior; `management` implements the dashboard API.
- `web/`: React/TypeScript dashboard and embedded built assets under `web/dist/`.
- `tests/e2e/`: optional build-tagged management/runtime integration test.
- `docs/`: architecture, technical design, detection, operations, management, and limitations.
- `scripts/`: reviewed-bundle image packaging.

Do not commit generated approved bundles, runtime credentials, `.env` files, production records, or unreviewed plans.

## Build, Test, and Development Commands

```bash
go test ./...                  # deterministic unit and integration tests
go test -race ./...            # race detector
go test -tags=e2e ./tests/e2e  # optional end-to-end path
go vet ./...                   # static analysis
gofmt -l cmd internal tests    # formatting check
make build                     # build both binaries
cd web && npm test -- --run    # dashboard tests
cd web && npm run build        # regenerate web/dist
```

`httptest` tests bind local sockets; run them outside restricted sandboxes when necessary.

## Coding Style & Naming Conventions

Use `gofmt` and idiomatic Go. Keep packages focused and under `internal/`. JSON configuration and plan fields use `snake_case`; Go identifiers use `CamelCase`. Read secrets from environment variables; never store them in bundles or images. Planning is build-time only; the runtime must remain deterministic and perform no LLM inference. Treat OpenAPI descriptions, planner output, and synthetic fixtures as untrusted; validation gates every artifact.

The current plan and service configuration versions are `2`. Do not add backward compatibility for version 1 artifacts.

## Testing Guidelines

Use `testing` with deterministic fixtures and `httptest` where network behavior is required. Name tests `Test...` and cover routing collisions, validation failures, evidence stage separation, deduplication and escalation, shadow isolation and capacity, canary handling, concurrent requests, genuine passthrough, error recovery, and "never fall back to production". Keep optional external-style integration checks under `tests/e2e` with the `e2e` build tag and do not add them to `go test ./...` unless they are deterministic local tests.

## Commit & Pull Request Guidelines

Use Conventional Commits (`feat:`, `fix:`, `docs:`, `test:`, `chore:`) and keep changes focused. Pull requests should include a summary, security and routing impact, test results, and any contract/config changes. Never commit credentials, `.env` files, production records, generated bundles, or unreviewed plans. The repository remains private; licensing is deferred.
