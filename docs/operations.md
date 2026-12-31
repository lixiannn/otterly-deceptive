# Operations

## Inputs

Prepare these operator-owned files outside the repository:

1. an OpenAPI 3.x JSON or YAML document for the genuine application;
2. a service configuration JSON document with `"version": 2`;
3. a planner configuration JSON document with an OpenAI-compatible base URL and model;
4. secrets supplied through environment variables referenced by the configuration.

The planner has no request-path role. Its output is a draft that must pass deterministic validation and explicit operator approval.

## Planner configuration

Planner configuration uses an OpenAI-compatible chat-completions endpoint. Common fields are:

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

`complexity` is `compact`, `coherent`, or `workflow`. The model receives a minimal application-design-intent schema, a compact application overview, and the selected reference operations. It chooses the proposed routes, HTTP methods, entities, fields, and application behavior. The deterministic Go compiler retains the chosen paths and methods verbatim and owns schemas, fixtures, pagination, workflows, security, tags, IDs, and other runtime mechanics.

`response_format` defaults to `json_schema`, which sends the application-design-intent schema. Use `json_object` or `none` only when the configured endpoint does not support schema-constrained responses; degraded modes remain visible in attempt telemetry.

`timeout` is the per-request timeout and defaults to ten minutes. Provider-reported cost and token usage are retained in attempt telemetry when available. Legacy budget fields are accepted for configuration compatibility but do not add planning orchestration.

`max_retries` is limited to `0` through `3`: one initial model call plus up to three repair attempts. A repair returns a complete replacement design intent. Provider failures, malformed output, invalid or conflicting routes, safety rejections, and hard model-owned validation failures may trigger repair. Quality findings remain visible to the reviewer and do not trigger automatic repair. If attempts remain unsuccessful, the management job fails, but any recoverable compiled draft is installed with its validation findings so the reviewer can edit it instead of regenerating from scratch. Malformed output or output with no recoverable resources or operations does not replace the workspace plan. Full classified findings and every attempt's latency, status, request ID, finish reason, usage, cost source, and outcome are retained in job telemetry.

Keep provider credentials in the deployment environment. The planner does not receive runtime traffic, session state, or runtime signing keys.

## Build-time workflow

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
```

The `plan` command writes a review report and prints the canonical plan SHA-256. The review report includes validation findings and classified per-attempt diagnostics: outcome, latency, token and cost usage, HTTP/request IDs, finish reason, validation categories, and corrected versus newly introduced findings. If generation cannot produce a hard-valid plan, it fails without writing a partial draft. Quality warnings may remain in a hard-valid draft and must be acknowledged during approval with `--acknowledge-quality-warnings`.

Before approval, review:

- every decoy path is outside the genuine API and normal UI navigation;
- synthetic records and names read like the application rather than a test fixture;
- apparent weaknesses are simulated, bounded, and non-destructive;
- credentials are marked with the intended lure or containment purpose;
- workflows, relationships, jobs, and lookups have believable outcomes and limits;
- the service configuration has safe listen, origin, inspection, state, and telemetry values.

Calculate the canonical digest and approve explicitly:

```bash
digest=$(go run ./cmd/otterlydeceptive digest --plan /path/to/plan.draft.json)

go run ./cmd/otterlydeceptive approve \
  --openapi /path/to/openapi.yaml \
  --plan /path/to/plan.draft.json \
  --config /path/to/service.json \
  --reviewer "Your Name" \
  --reviewed-sha256 "$digest" \
  --out-dir /path/to/approved-bundle
```

Use a fresh output directory. Approval creates exactly four reviewed files:

- `plan.json` — canonical plan;
- `config.json` — reviewed service configuration;
- `discovery.json` — genuine OpenAPI plus client-safe approved decoy metadata;
- `activation.json` — digests and reviewer attestation.

`serve --check` verifies the activation digests and can construct a test runtime without requiring live signing secrets:

```bash
go run ./cmd/otterlydeceptive serve \
  --bundle /path/to/approved-bundle \
  --check
```

## Runtime configuration

At minimum, a v2 service configuration selects `origin`, `mode`, and the two signing-key environment variable names. `mode` defaults to `deceive` when omitted. A complete local deployment should also set listeners, cookie names, telemetry paths, and bounded resources. Unknown fields are rejected, so keep the file exact to the v2 schema.

Important sections and constraints:

| Section | Purpose | Notes |
| --- | --- | --- |
| `mode` | `observe` or `deceive` | defaults to `deceive`; observe records hypothetical decisions and forwards traffic |
| `listen`, `control_listen` | proxy and health listeners | must differ; bind privately unless a trusted frontend is required |
| `origin` | genuine upstream URL | absolute HTTP(S), no user info/query/fragment |
| `session_key_env`, `canary_key_env` | signing key env names | must differ; each supplied value must be at least 32 bytes |
| `session_cookie_*`, `containment_cookie*` | internal cookie controls | session defaults to enabled; containment is opt-in |
| `request_inspection` | bounded credential scanning | body inspection defaults on; `inspection_limit_bytes` is bounded |
| `discovery` | client-visible OpenAPI route and automatic Link advertisement | the management UI starts a new workspace with discovery enabled at `/openapi.json`; when parsing a raw service config, `enabled` defaults to false and must be set explicitly. When enabled, approved genuine and generated operation responses advertise the route through `Link: ...; rel="service-desc"` headers, and the discovery route must not be ambiguous with genuine or decoy operations |
| `evidence`, `alerts`, `webhook` | correlation, cooldowns, delivery | session, canary, and client IP correlation default on and can each be disabled explicitly; thresholds and queue sizes are range-checked |
| `telemetry` | JSONL paths and optional dashboard source | setting `dashboard_source` derives and enforces `/var/log/otterly/<source>/audit.jsonl` and `/var/log/otterly/<source>/alerts.jsonl` |
| `shadow_max_records`, `evidence_max_sessions` | memory bounds | hard runtime limits |
| `decoy_coverage_percent` | advisory planning target | used to tell the model the minimum proposal count; not enforced as a deterministic validation quota |
| `planning` | trusted planning inputs | optional operation-filter inputs, approved data domains and lookup hosts, and optional locale/timezone/currency defaults |
| `credentials` | registry and TTL | oldest records are evicted at capacity |
| `synthetic_auth` | synthetic scheme definitions | required when operations reference `security` or credential schemes |

`planning.anchor_strategy` may narrow the operation inventory sent to the model. `all` is the default and uses the complete inventory; `json_first` prefers operations with JSON request or response media types; `explicit` uses `anchor_include_operation_ids`. Exclusions always win, and all operations remain in the collision inventory regardless of strategy. These filters do not impose an anchor quota.

Signing values can be supplied as base64 (`base64:...`) or a supported raw key representation accepted by `internal/canary`. Generate independent values:

```bash
export OTTERLY_SESSION_KEY="base64:$(openssl rand -base64 32)"
export OTTERLY_CANARY_KEY="base64:$(openssl rand -base64 32)"
```

### Cookie name collisions

The default `session_cookie` is the generic name `sid`. This avoids making OD fingerprintable, but it can collide with a legitimate cookie used by the genuine application. OD sets its cookie with `Path=/`; if both use the same name, a decoy response can overwrite the application's session cookie and break legitimate users' sessions. Before deployment, inspect the genuine application's cookie names and configure `session_cookie` to an unused generic name. If containment is enabled, configure a separate unused `containment_cookie` as well. OD validates that enabled internal cookie names differ from each other, but it cannot detect origin cookie names.

## Running the proxy

```bash
go run ./cmd/otterlydeceptive serve --bundle /path/to/approved-bundle
```

The runtime exposes:

- the configured proxy listener;
- a separate control listener with `GET /healthz` and `GET /` summary metrics;
- an optional discovery route when `discovery.enabled` is true, automatically advertised through `Link` response headers on approved genuine and generated operations and directory aliases of `index.php` responses.

The control handler returns counters such as request, origin, shadow, unsupported, and webhook/telemetry status. Keep it on a private interface in deployments.

Graceful shutdown handles `SIGINT` and `SIGTERM`, stops the webhook dispatcher, and closes telemetry files. Runtime state is in memory; a restart starts with empty session state and a new cursor key.

## Observe to deceive

Recommended rollout:

1. Start in `observe` mode with an approved bundle and telemetry destinations.
2. Confirm genuine traffic remains byte-equivalent and no internal cookie reaches the origin.
3. Inspect `would_shadow_decoy` and `would_shadow_canary` audit events and evidence counts.
4. Verify discovery/metadata does not reveal internal terminology.
5. Change `mode` to `deceive` through a reviewed config change and rebuild/redeploy the bundle.
6. Monitor shadow errors, unsupported requests, telemetry write failures, webhook drops, and evidence escalation.

Do not infer production readiness from a single decoy hit. The stage model in [detection.md](detection.md) is intended to prevent that mistake.

## Packaging

Build a runtime image only from an explicitly supplied approved bundle:

```bash
make image BUNDLE_DIR=/path/to/approved-bundle
```

`scripts/build-image.sh` verifies the four bundle files, runs `serve --check`, copies only the reviewed files into the image build context, and rejects missing or incomplete bundles. The image does not include examples, planner credentials, or runtime signing keys.

The management stack is independent:

```bash
cp .env.example .env
make management-up
make management-down
```

It serves the local dashboard and management API only. Runtime deployments supply their own origin, bundle, signing keys, webhook configuration, and optional read-only telemetry mount.

## Telemetry and webhook operations

When `telemetry.audit_path` and `telemetry.alert_path` are set, OD appends one JSON object per line. The files should be on durable storage if an audit trail is required. There is no built-in rotation; rotate or ship them with the deployment platform.

For webhook delivery:

- enable `webhook.enabled` and set an absolute HTTP(S) URL;
- configure `min_severity`, timeout, attempts, and queue capacity;
- set `auth_header_env` if the receiver needs a secret header;
- keep the authorization value in the runtime environment, never in the bundle;
- monitor the control counters for dropped or failed deliveries.

Webhook delivery is best effort and bounded. A full queue drops alerts rather than blocking proxy requests. Use the JSONL alert file as the durable inspection source when delivery matters.

## Troubleshooting

**Bundle check fails:** run `serve --check` and verify all four filenames and digests. Re-approve after any edit; never hand-edit `activation.json`.

**Traffic keeps going to origin:** confirm `mode` is `deceive`, the path matches the approved template/method, and the configuration was rebuilt after approval. In `observe` mode this is intentional.

**A canary is not detected:** verify the token was issued by this runtime instance, the registry has not evicted or expired it, the request is within `inspection_limit_bytes`, and body inspection is enabled if the token is only in the body. A forged or old token must remain inert.

**A session resets:** sessions are per proxy process and evicted at `evidence_max_sessions`. Restarts, capacity eviction, or a different runtime instance lose state by design.

**Telemetry is missing:** check parent-directory permissions for the configured JSONL paths and the control status for telemetry write failures. Telemetry failure does not stop shadow handling, but evidence may be lost.

**The dashboard has no telemetry:** enable **Dashboard telemetry** in application settings, approve and deploy the new bundle, and mount the shared `otterly-telemetry` volume at `/var/log/otterly` in the runtime and at `/var/lib/otterly-telemetry` in management. The dashboard reads `<source>/audit.jsonl` and `<source>/alerts.jsonl`.

**A generated plan is rejected:** run `validate` and inspect the finding paths. Do not weaken the gate to accept placeholders, route collisions, unsafe metadata, or unsupported schema constructs; edit the plan or configuration instead.
