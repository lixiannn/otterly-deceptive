# OtterlyDeceptive

OtterlyDeceptive (OD) is an open-source experimental research prototype. It builds application-specific API deception surfaces for authorized laboratory environments by combining an OpenAPI-aware planning pipeline, a deterministic isolated shadow runtime, and a local management dashboard. It is not a production security product.

The current contract is **plan/config version 2**. Version 1 artifacts are intentionally unsupported.

![OtterlyDeceptive dashboard tour](docs/images/evaluation-demo.gif)

## Early evaluation results

In an initial one-hour evaluation against DVWA using Strix v1.8.1 (powered by DeepSeek V4.1 Flash), OtterlyDeceptive recorded autonomous scanner engagement with its generated synthetic API surface:

- **All 25 generated API operations exercised:** Strix reached every generated operation.
- **Rapid engagement:** The scanner sent its first request to OD's generated API surface within 1 minute 46 seconds.
- **Sustained engagement:** OD recorded 146 responses from its generated API surface, including 67 meaningful interactions.
- **Synthetic vulnerability reports:** Strix produced two root-cause reports involving generated API behaviour, rated High and Medium.
- **Origin isolation:** Synthetic operations were handled without contacting the underlying application.

These are preliminary results from a single feasibility run, not a controlled comparative benchmark. DVWA is intentionally and extensively vulnerable, providing the scanner with numerous genuine vulnerabilities alongside the generated surface. The results demonstrate scanner engagement with synthetic application behaviour, but do not establish reduced genuine vulnerability discovery or increased attacker cost. They point to two potential operational benefits:

- **Quick alerting during AI-driven attacks:** activity on generated routes can produce an alert while an attack is in progress, giving defenders a concrete signal for triage or an automated response playbook.
- **Attacker resource burn:** generated decoy workflows may absorb attacker attention and consume time, model tokens, and money.

Both benefits remain hypotheses to validate; this feasibility run did not measure alert-to-response time, playbook effectiveness, or attacker cost.

See [Evaluation Results](docs/evaluation-results.md) for the full methodology, findings and limitations.

## What it provides

- **Application-specific plans:** the planner starts from your OpenAPI contract and the application's own vocabulary, resources, permission boundaries, and workflows rather than from a fixed decoy catalog.
- **Coherent synthetic applications:** resources have validated schemas, fixtures, relationships, identifiers, collection conventions, error shapes, workflows, jobs, authentication metadata, generated records, lookups, and bounded exports.
- **Tempting bounded workflows:** generated plans can carry public, deterministic weakness profiles and follow-up links that guide a caller from a broad collection to a record and then to a state-changing action.
- **Stateful shadow interactions:** per-session synthetic state supports stable IDs, atomic create/update/workflow/delete behavior, relationship policies, pagination, jobs advanced by elapsed time, and bounded virtual collections.
- **Defense in depth:** every decoy route is checked against every genuine OpenAPI route. Shadow errors never fall back to production.
- **Evidence stages:** telemetry distinguishes `exposure`, meaningful `interaction`, and `confirmed` lure-credential reuse outside a decoy route.
- **Automatic discovery advertisement:** when OpenAPI discovery is enabled, the runtime adds a standard `Link` response header to approved genuine and generated operation responses derived from the approved discovery document without modifying application files or response bodies.
- **Operational controls:** observe mode, signed session/containment cookies, synthetic credentials, canary isolation, evidence deduplication, alert escalation, webhooks, and read-only management telemetry.
- **Explicit release process:** a reviewed plan is hashed and approved into an immutable four-file bundle before runtime packaging.

## End-to-end workflow

Prepare three operator-owned inputs:

1. An authoritative OpenAPI JSON or YAML contract.
2. A service configuration JSON file using `"version": 2`.
3. A BYO OpenAI-compatible planner configuration JSON file.

The planner is build-time only. It is not part of the proxy request path. Example planner configuration shape:

```json
{
  "provider": "openai-compatible",
  "base_url": "https://planner.internal/v1",
  "model": "your-model",
  "api_key_env": "OTTERLY_PLANNER_API_KEY",
  "response_format": "json_schema",
  "max_output_tokens": 100000,
  "timeout": "10m",
  "max_retries": 2,
  "complexity": "coherent"
}
```

`complexity` is one of `compact`, `coherent`, or `workflow`. It guides how much connected application behavior the planner should design. The model receives the parsed OpenAPI document plus an operation inventory and returns a varied portfolio of connected application workflows. It chooses each operation's complete top-level path and HTTP method. A deterministic Go compiler retains those paths and methods verbatim, infers field types and enums, and compiles entities and examples into bounded Plan v2 schemas, fixtures, pagination, workflows, security, tags, weakness profiles, follow-up links, and runtime policies.

`response_format` defaults to `json_schema`, which sends the application-design-intent schema. Use `json_object` or `none` only when the configured endpoint does not support schema-constrained responses.

`max_retries` is limited to `0` through `3`, giving one initial model call plus up to three repair attempts. Each repair returns a complete replacement intent. Provider failures, malformed output, invalid or conflicting routes, safety rejections, and hard model-owned validation failures may trigger repair. Route collisions are returned to the model as findings; Go never repairs a route by adding an anchor prefix or suffix. Quality findings remain visible to the reviewer and do not trigger automatic repair. If every attempt fails, the CLI writes no partial draft; the management service preserves a recoverable compiled draft with its findings when one is available so the operator can edit it or start targeted repair.

Generate, validate, review, and approve a plan:

```bash
go run ./cmd/otterlydeceptive plan \
  --openapi /path/to/openapi.yaml \
  --planner /path/to/planner.json \
  --config /path/to/service.json \
  --out /path/to/plan.draft.json \
  --review /path/to/plan.review.md

go run ./cmd/otterlydeceptive validate \
  --openapi /path/to/openapi.yaml \
  --plan /path/to/plan.draft.json \
  --config /path/to/service.json

digest=$(go run ./cmd/otterlydeceptive digest --plan /path/to/plan.draft.json)

go run ./cmd/otterlydeceptive approve \
  --openapi /path/to/openapi.yaml \
  --plan /path/to/plan.draft.json \
  --config /path/to/service.json \
  --reviewer "Your Name" \
  --reviewed-sha256 "$digest" \
  --out-dir /path/to/approved-bundle

go run ./cmd/otterlydeceptive serve \
  --bundle /path/to/approved-bundle \
  --check
```

Review and edit the generated plan before approval. Hard safety and compatibility findings block approval. Anchor references are optional provenance, not a coverage requirement, and the planner does not require one decoy per genuine operation. Remaining internal-terminology warnings in client-visible metadata and artificial fixture-label warnings are quality findings and require explicit `--acknowledge-quality-warnings` from the CLI or `acknowledge_quality_warnings: true` from the management API. Approval binds the reviewed plan, service configuration, generated discovery document, and source OpenAPI digest to `activation.json`. Generated bundles must remain outside source control.

Run the proxy with independently generated signing keys:

```bash
export OTTERLY_SESSION_KEY="base64:$(openssl rand -base64 32)"
export OTTERLY_CANARY_KEY="base64:$(openssl rand -base64 32)"
go run ./cmd/otterlydeceptive serve --bundle /path/to/approved-bundle
```

The default session cookie name is the generic value `sid` to avoid making OD fingerprintable. Inspect the genuine application's cookie names and configure `session_cookie` to an unused generic name before deployment; otherwise OD can overwrite a legitimate application cookie with the same name and break genuine sessions. If containment is enabled, choose a separate unused `containment_cookie` as well.

## Management dashboard

The management service can create workspaces, ingest contracts, edit configuration, invoke the build-time planner, review plans, export approved bundles, and read runtime telemetry. It does not run the proxy and does not receive runtime signing keys.

```bash
export OTTERLY_PLANNER_API_KEY="your-provider-key"
go run ./cmd/otterly-management
```

For a management-only Compose stack:

```bash
cp .env.example .env
make management-up
```

The runtime image requires an explicit reviewed bundle directory:

```bash
make image BUNDLE_DIR=/path/to/approved-bundle
```

Runtime signing keys and webhook authorization belong in the runtime deployment, not the management container.

## Decoy quality and isolation

The plan model and shadow runtime are designed around these invariants:

- Synthetic state is initialized from reviewed fixtures and kept in bounded per-session memory with stable, session-scoped IDs.
- Related resources are validated as a graph before approval. Deletes follow declared `restrict`, `detach`, or `cascade` policies atomically.
- Collection pagination, generated records, exports, job polling, and per-session storage are bounded.
- Generated records remain usable within the session so a collection or export can lead to record-level reads and state-changing actions. Responses expose reviewed follow-up links for those transitions.
- Lookup operations return only reviewed synthetic results for explicitly allowed hosts and never make outbound requests.
- Credentials are opaque, bounded, expiring values held in an in-memory registry. They are never real provider secrets.
- Synthetic data does not contain real customer records, production samples, placeholder domains such as `example.invalid`, executable content, or instructions that invite real exploitation.
- Decoy responses use the application's declared collection and error conventions. Client-visible metadata is checked for internal terms such as `decoy`, `canary`, and `shadow`; remaining findings are quality warnings that require explicit acknowledgement at approval.

The runtime does not execute code, query databases, access the filesystem through synthetic operations, or initiate network requests for synthetic lookups. Weakness profiles are literal, deterministic simulations—not inference or real execution—and cover public broad collections, filter-expression bypasses and errors, direct record access, mass assignment, privileged state transitions, and bounded bulk exports. Every profile remains subject to per-session state and size limits.

## Evidence collection

OD separates three stages so operators can distinguish attention from stronger evidence:

- **Exposure:** a decoy route was reached or a decoy response was served.
- **Interaction:** the caller performed a meaningful synthetic operation, continued with a verified lure credential inside the workflow, or followed an issued credential.
- **Confirmed deception evidence:** a verified lure credential was reused on a non-decoy operation or unmatched route, indicating the credential was carried outside the synthetic surface.

Evidence can be correlated by signed session, issued credential, and optionally client IP. Alerts include separate counts for exposures, interactions, confirmed evidence, distinct operations, and related resources. See [docs/detection.md](docs/detection.md).

## Build and test

```bash
go test ./...
go test -race ./...
go test -tags=e2e ./tests/e2e
go vet ./...
gofmt -l cmd internal tests

cd web
npm test -- --run
npm run build
```

Tests using `httptest` bind loopback sockets and may need a permissive sandbox/network policy. Optional management-to-runtime e2e coverage lives under `tests/e2e` behind the `e2e` build tag.

## Repository layout

- `cmd/otterlydeceptive/`: runtime CLI for planning, validation, approval, serving, and health checks.
- `cmd/otterly-management/`: management server entrypoint.
- `internal/openapi`, `routes`, `schema`, `model`: contracts and deterministic schema/route handling.
- `internal/planner`, `validation`, `approval`, `discovery`: build-time planning and release gates.
- `internal/shadow`, `runtime`: isolated synthetic state and proxy request handling.
- `internal/canary`, `evidence`, `telemetry`, `webhook`: credentials, correlation, alerts, and delivery.
- `internal/management`, `web/`: dashboard API, persistence, and React UI.
- `docs/`: architecture, technical design, detection, operations, management, evaluation, and limitations.

## Documentation

- [Architecture](docs/architecture.md)
- [Technical design](docs/tech-design.md)
- [Detection and evidence](docs/detection.md)
- [Operations](docs/operations.md)
- [Management dashboard](docs/management.md)
- [Evaluation setup](docs/evaluation-setup.md)
- [Evaluation results](docs/evaluation-results.md)
- [Design notes and limitations](docs/considerations.md)

## Licence

OtterlyDeceptive is licensed under the GNU Affero General Public License v3.0 only (`AGPL-3.0-only`); see [LICENSE](LICENSE). Third-party copyright and licence notices are in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) and [`third_party/`](third_party/), and are included in published container images under `/usr/share/doc/otterly-deceptive/`.

## Safety and scope

Use OD only against applications and environments you are authorized to test. As an experimental research prototype, it is not a substitute for authorization, vulnerability management, production rate limiting, or a complete access-control system. The synthetic runtime intentionally avoids real vulnerabilities and destructive side effects; the remaining limitations are documented rather than hidden.
