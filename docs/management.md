# Management Dashboard

## Purpose and boundary

The management service is a local operator workspace for preparing and reviewing deception bundles. It can:

- store OpenAPI, service configuration, planner configuration, and draft plans;
- invoke the configured planner asynchronously;
- run the same deterministic validation used by the CLI;
- record explicit approvals and export approved bundles;
- read runtime audit and alert JSONL files from a mounted telemetry directory.

It does **not** run the proxy, receive runtime signing keys, issue runtime credentials, or modify runtime evidence. The management lookup of telemetry is read-only by file-system permission.

## Trust boundary

The dashboard is intended for a trusted local operator, normally bound to `127.0.0.1`. It has no authentication layer of its own. Do not expose it directly to an untrusted network. If a reverse proxy is used, restrict origins and hosts at that proxy as well as through `OTTERLY_MANAGEMENT_ALLOWED_HOSTS`.

The management API enforces:

- allowed-host checks for HTTP `Host`;
- same-origin checks on mutation requests;
- optimistic revisions (`X-Otterly-Revision`) to prevent stale edits;
- bounded JSON/OpenAPI request bodies;
- strict decoding and validation of stored contracts;
- planner API keys only from environment variables;
- local storage under `OTTERLY_MANAGEMENT_DATA_DIR` with restrictive modes.

The management service never puts planner credentials in a workspace response or approved bundle.

## Local startup

```bash
export OTTERLY_MANAGEMENT_DATA_DIR=./management-data
export OTTERLY_PLANNER_API_KEY=your-provider-key
go run ./cmd/otterly-management
```

Environment variables:

| Variable | Default | Meaning |
| --- | --- | --- |
| `OTTERLY_MANAGEMENT_LISTEN` | `127.0.0.1:8081` | HTTP listen address |
| `OTTERLY_MANAGEMENT_DATA_DIR` | `./management-data` | persistent workspace/job directory |
| `OTTERLY_TELEMETRY_DIR` | unset | root containing read-only source directories |
| `OTTERLY_MANAGEMENT_ALLOWED_HOSTS` | `localhost,127.0.0.1,::1` | comma-separated accepted `Host` values |
| `OTTERLY_PLANNER_API_KEY` | unset | secret read by planner configs referencing it |

The built-in web UI is served at `/`. Run the built frontend before building the binary (`cd web && npm run build`); the Go package embeds `web/`.

For the management-only Compose stack:

```bash
cp .env.example .env
make management-up
```

The Compose file mounts the shared `otterly-telemetry` volume read-only at `/var/lib/otterly-telemetry`. Runtime deployments are not part of this stack, but should mount that same volume at `/var/log/otterly` and configure a dashboard telemetry source in the bundle so their logs appear under `/var/log/otterly/<source>/`.

## Workspace model

Each workspace stores:

- a name and monotonically increasing `revision`;
- the last uploaded OpenAPI metadata and raw source;
- service configuration JSON;
- planner configuration JSON;
- optional draft plan and validation record;
- summaries of approved bundles.

A workspace can be in `none`, `draft`, `validated`, `invalid`, or `approved` plan state. A validation record is current only when its input hash matches the current OpenAPI, service config, and plan. Changing an input invalidates the displayed validation.

Generation jobs are serialized per workspace: a second active job returns a conflict. On service restart, queued/running jobs are marked `interrupted`; a job that finishes after its input revisions changed is marked `stale` and does not overwrite the newer workspace. Successful generation returns the model, aggregate usage, final validation report, and per-attempt generation telemetry. Telemetry records request latency, total duration, HTTP status, provider request ID, finish reason, token and cost usage, response-format mode, validation codes/categories, corrected and newly introduced findings, and a classified outcome such as provider failure, malformed output, semantic failure, compiler defect, safety rejection, quality shortfall, or budget exhaustion. Prompts and provider credentials are not included.

When generation fails but returns a recoverable compiled plan, the plan is preserved as the workspace draft together with its validation findings. The plan workspace can start a targeted repair job against that exact saved draft: the repair prompt includes the current design and hard findings, while the returned replacement still passes through the compiler and deterministic validation. A repair that fails before returning a usable plan leaves the original draft unchanged; a repair that returns another invalid draft preserves that newer draft for review. The failed source job remains in history. Prompts and provider credentials are not included.

The plan workspace groups decoys with optional genuine anchors, allows side-by-side contract comparison, and can run a saved decoy through the real runtime in isolated memory. Preview runs never contact the configured origin, write telemetry, or change deployment state. Deleting an application requires an explicit confirmation and a matching revision; it permanently removes its workspace data, generation jobs, and approved bundle directories.

## HTTP API

The management routes are under `/api/v1`. JSON fields use `snake_case`.

| Method and path | Purpose |
| --- | --- |
| `GET /healthz` | storage writability check |
| `GET /api/v1/workspaces` | list summaries |
| `POST /api/v1/workspaces` | create a workspace from `{ "name": ... }` |
| `GET /api/v1/workspaces/{id}` | fetch workspace, normalized spec, and current validation |
| `DELETE /api/v1/workspaces/{id}` | delete a workspace and its stored jobs and bundles |
| `PUT /api/v1/workspaces/{id}/openapi` | upload OpenAPI 3.x JSON/YAML |
| `PUT /api/v1/workspaces/{id}/service-config` | replace strict v2 service config |
| `PUT /api/v1/workspaces/{id}/planner-config` | replace validated planner config |
| `PUT /api/v1/workspaces/{id}/plan` | replace draft plan and canonicalize it |
| `POST /api/v1/workspaces/{id}/operations/{operationID}/preview` | preview a saved operation in an isolated in-memory runtime |
| `POST /api/v1/workspaces/{id}/validate` | run deterministic validation |
| `POST /api/v1/workspaces/{id}/plan-jobs` | start build-time planner generation |
| `POST /api/v1/workspaces/{id}/plan-jobs/{jobID}/repair` | start a targeted repair of a failed job's preserved draft |
| `GET /api/v1/workspaces/{id}/plan-jobs` | list generation jobs |
| `GET /api/v1/workspaces/{id}/plan-jobs/{jobID}` | get one job |
| `POST /api/v1/workspaces/{id}/approvals` | approve a reviewed plan and create a bundle |
| `GET /api/v1/workspaces/{id}/bundles/{bundleID}/download` | download the bundle ZIP containing the four runtime artifacts and deployment instructions |
| `GET /api/v1/workspaces/{id}/bundles/{bundleID}/instructions` | download deployment instructions |
| `GET /api/v1/telemetry/sources` | list available telemetry source directories |
| `GET /api/v1/telemetry/alerts` | filter and page alert JSONL records |
| `GET /api/v1/telemetry/audit-events` | filter and page audit JSONL records |
| `GET /api/v1/management-audit` | inspect management-side mutations |

Mutating routes require the expected workspace revision. A stale revision returns HTTP 409 rather than overwriting another operator's changes. Cross-origin browser mutations are rejected with HTTP 403.

Approval requires both a reviewer name and the exact canonical plan digest returned by validation:

```json
{
  "reviewer": "Your Name",
  "reviewed_sha256": "<64 lowercase hex characters>",
  "acknowledge_quality_warnings": false
}
```

The service revalidates the stored inputs, builds discovery metadata, writes the four immutable bundle artifacts, verifies them, and records the approval. Hard validation findings cannot be acknowledged or waived. If a hard-valid plan still has quality findings, approval returns HTTP 422 until the same request sets `acknowledge_quality_warnings` to `true`; the approval remains bound to the exact reviewed digest. A failed validation or digest mismatch creates no bundle.

## Telemetry mounting

Configure **Dashboard telemetry** in the application settings before approving a bundle. The generated paths place runtime output in the shared volume under the selected source:

```text
<OTTERLY_TELEMETRY_DIR>/
  <source-name>/
    audit.jsonl
    alerts.jsonl
```

Each source directory is a separate logical runtime or environment. The reader scans files on request, skips malformed lines, filters by source/severity/decision/evidence stage/search text, and returns newest-first paginated results. It does not modify or delete files.

Mount the telemetry directory read-only in the management container. The generated runtime deployment instructions mount `otterly-telemetry` at `/var/log/otterly`; the management Compose stack mounts the same volume at `/var/lib/otterly-telemetry`, making the selected source visible in Security Activity. Do not mount the management data directory into the proxy runtime.

## Bundle export and image handoff

The ZIP download contains `bundle/plan.json`, `bundle/config.json`, `bundle/discovery.json`, `bundle/activation.json`, and `DEPLOYMENT.md`. The four files inside `bundle/` are required by the runtime CLI and image builder. Keep the bundle outside source control; approval details and reviewed fixtures are still sensitive operational metadata even though they contain no production data.

Build a runtime image with the downloaded directory explicitly:

```bash
mkdir -p /tmp/od-bundle
unzip /path/to/download.zip -d /tmp/od-bundle
make image BUNDLE_DIR=/tmp/od-bundle/bundle
```

The runtime image does not depend on the management service, and the management service never needs runtime signing keys.

## Operational caveats

- Telemetry scanning is intentionally simple and file-based; large historical JSONL files increase request latency. Rotate or archive old files according to deployment policy.
- The dashboard is not an authorization system. Host/origin checks are not a replacement for network isolation or operator authentication.
- Management JSON files and bundles may contain sensitive planned routes and synthetic credentials. Protect the data directory and backups with restrictive permissions.
- Provider failures, malformed output, semantic failures, safety rejections, quality shortfalls, compiler defects, and budget exhaustion are distinguished in the job telemetry. Provider credentials and prompt bodies are not returned by the API.
