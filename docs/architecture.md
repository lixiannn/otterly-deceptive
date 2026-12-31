# Architecture

## Purpose

OtterlyDeceptive is an experimental research prototype that creates an application-specific synthetic API surface beside a genuine application and records how callers interact with it. The design goal is not to maximize endpoint count. It is to make a small number of connected decoy workflows coherent enough that an unauthorized investigator can spend meaningful time exploring them, while normal application traffic continues through the proxy unchanged.

The current contract is plan/config version 2. There is no compatibility layer for version 1 plans or configuration files.

## System context

```text
OpenAPI contract ─┐
Service config ───┼─► plan/validate/approve ─► immutable bundle ─► proxy image
Planner config ───┘                                      │
                                                           ▼
Client ─► OtterlyDeceptive proxy ─┬─► genuine origin application
                                   └─► isolated shadow runtime
                                           │
                                           └─► evidence/audit ─► alerts/webhook
                                                                  └─► management dashboard
```

The planner is used only at build time. The runtime is deterministic and performs no model inference.

## Build-time pipeline

1. **OpenAPI normalization:** `internal/openapi` parses JSON or YAML and produces a sanitized operation inventory. Descriptions and source metadata are treated as untrusted.
2. **Planning context preparation:** `internal/planner` applies trusted configuration and retains the complete existing operation inventory for collision prevention. Optional filters may narrow the operation summary sent to the model. The model also receives the total inventory size and an advisory minimum proposal count derived from the configured percentage; this is not a deterministic validation gate.
3. **Feature intent generation:** the model receives the parsed OpenAPI document, application overview, and operation inventory. It proposes connected feature workflows meeting the advisory count target and chooses each operation's complete top-level path and HTTP method. `source_operation_id` is optional provenance rather than a required anchor.
4. **Deterministic compilation:** Go retains model-selected paths and methods verbatim, reports collisions as repair findings, derives operation behavior from the method and route shape, and compiles entity/field intent and examples into bounded schemas, fixtures, response bodies, pagination, workflows, security, tags, IDs, and application conventions. It does not rename or relocate routes. Repairs replace the complete intent rather than merging components.
5. **Deterministic validation:** `internal/validation` separates hard safety/compatibility findings from quality findings. Hard checks cover contract and runtime limits, graph/schema/reference correctness, route collisions, discovery-document compatibility, trusted data domains, credential safety, outbound actions, and unsafe client-visible content. Quality findings cover internal deception terminology in client-visible operation metadata and artificial fixture labels. They do not trigger automatic repair, but remaining quality findings require explicit acknowledgement at approval.
6. **Discovery generation and advertisement:** `internal/discovery` emits a service-description document containing only approved public operation metadata, including generated operations. When discovery is enabled, the runtime derives advertised response routes from every operation in that approved document and adds standard `Link` headers without rewriting application responses or files.
7. **Approval:** `internal/approval` binds the canonical plan, configuration bytes, discovery document, and OpenAPI digest into an immutable four-file bundle (`plan.json`, `config.json`, `discovery.json`, `activation.json`). Hard findings cannot be waived.

## Plan model

A compiled version 2 plan contains an application profile, resources, and operations. It remains the reviewed runtime artifact even though the planner model now writes only the smaller intent representation described above.

### Application profile

The profile supplies the conventions that make responses feel like one application rather than unrelated fixed JSON blobs:

- locale, timezone, and currency defaults from trusted service configuration;
- operator-approved business data domains and lookup hosts;
- collection envelope field names;
- error envelope style (`nested`, `flat`, or `problem`) and field names.

### Resources

Resources define:

- a schema using the bounded declarative schema subset;
- reviewed synthetic fixtures;
- relationships with `many`, `on_delete` (`restrict`, `detach`, or `cascade`), and optional owner fields;
- optional job policies with status transitions driven by elapsed time and polling.

Related fixture IDs are validated before approval. A resource graph cannot reference missing records.

### Operations

Operations are either `decoy` or `genuine_shadow`. Actions include `fixed`, `list`, `get`, `create`, `update`, `delete`, `action`, `lookup`, and `download`.

Operations may declare:

- optional `anchor_operation_id` provenance referencing a genuine operation, and `tags` (inherited from the anchor when tags are omitted);
- request and response schemas;
- response body modes (`resource`, `collection`, `fixed`, `empty`, `csv`) and content types;
- query/path parameters and filters;
- pagination (`offset`, `page`, or signed `cursor`), generated items, and series fields;
- finite workflows (`require`, `set`, and related `create` steps);
- synthetic authentication schemes and issued credential fields;
- allowlisted synthetic lookup results;
- bounded CSV columns and row limits.
- an optional deterministic `weakness` profile and up to four reviewed `follow_ups` that connect a public collection or record to another generated operation in the same resource.

Every decoy operation is checked against every genuine OpenAPI operation using route-template and method-overlap semantics. A plan with a collision is rejected. A decoy may optionally identify an existing `anchor_operation_id` as provenance, but no anchor or coverage quota is required. Validation does not impose REST-style action naming, path-shape, or follow-up graph conventions. Follow-up links are advisory metadata; unresolved targets are ignored at runtime. Client-visible internal-terminology and artificial-fixture-label warnings remain quality signals that require operator acknowledgement when they remain; they do not override hard safety or runtime compatibility gates.

## Runtime request pipeline

`internal/runtime` owns the HTTP boundary and all routing decisions.

1. The proxy assigns a request ID, reads bounded configuration from the approved bundle, and performs discovery handling if enabled. Approved genuine and generated operation responses receive a standard `Link` header pointing to the discovery document; existing `Link` values are preserved.
2. It scans credential-bearing headers, path, query, and optionally the bounded request body for verified internal credentials. Body inspection is enabled by default and can be disabled explicitly.
3. It matches the request against the approved operation set. A match is classified as genuine, genuine-with-shadow, or decoy.
4. If a valid lure credential is reused on a non-decoy operation or an unmatched route, the request is fenced into the shadow path. A decoy route is always served by shadow in `deceive` mode. A verified persistent containment cookie can also keep a session away from origin.
5. Synthetic authentication is resolved only against the internal credential registry and configured scheme metadata. There are no outbound calls to an identity provider.
6. Shadow state is selected by a verified session, a credential's issuing session, or a new random session when the client first reaches a decoy. Internal cookies are `HttpOnly` and restricted when the request is safe to set them.
7. The shadow runtime validates parameters and request bodies, performs the operation against an isolated session world, and writes a response using the application profile's collection and error conventions.
8. Evidence is recorded and the audit event is written before returning. If the decision is origin, the reverse proxy forwards the request; in `deceive` mode verified internal cookies are removed first, while `observe` mode leaves the request to origin unchanged.

## Shadow state model

`internal/shadow` is a bounded in-memory synthetic world:

- A session is lazily created from reviewed resource fixtures. Fixtures are cloned so one session never mutates another or the approved plan.
- New IDs are deterministic within the session, use the resource prefix, and remain stable across requests.
- Mutations operate on a cloned world and commit only after schema, relationship, workflow, and capacity checks pass. Failed multi-step writes are atomic.
- Each session has a mutex, so concurrent writes within a session are serialized without blocking unrelated sessions.
- `shadow_max_records` bounds records per resource and session. `evidence_max_sessions` bounds evidence buckets. The shadow runtime also has a bounded session cache and evicts least-recently-used sessions.
- Job records advance from initial to running to completed status from elapsed time and poll count. They do not require background workers.
- Generated virtual records are materialized only for supported list and download operations, cached per session, and capped. Linked record and action operations can read and mutate those same session records. Collection records and item responses include reviewed follow-up link maps; CSV exports expose the first record through a bounded `Link` header. CSV exports are capped by row count and a 2 MiB output limit.
- A plan may request one of five strict weakness profiles on a public generated operation. `filter_injection` simulates common tautology bypasses and malformed-filter errors; `direct_object` permits identifier-based access; `mass_assignment` exposes the declared writable fields; `privileged_action` executes a finite workflow without additional ceremony; and `bulk_export` writes the bounded virtual collection. None of these profiles access origin or execute attacker-controlled expressions.
- Lookup operations read only reviewed lookup cases whose hosts are approved in the application profile. They never perform DNS, HTTP, filesystem, or command execution.

The runtime never falls back to origin after a shadow error. Internal failure details stay in telemetry; clients receive a coherent application-style error.

## Credentials and isolation

`internal/canary` manages opaque credentials, session cookies, and optional persistent containment cookies in a bounded registry.

- Session and canary signing keys must be different environment-supplied values of at least 32 bytes.
- Session cookies are enabled by default with the generic name `sid` to avoid fingerprinting. Operators must inspect the genuine application's cookie names and configure an unused generic `session_cookie`; setting `Path=/` with a colliding name can overwrite a legitimate application cookie. Choose a separate unused `containment_cookie` when containment is enabled.
- Issued credentials are random-looking opaque values. They do not encode application identifiers or API keys.
- Registry capacity is bounded and evicts the oldest issued record rather than failing unboundedly.
- Credentials carry internal purpose metadata (`lure` or `containment`) and an operation source ID. This metadata is used only for telemetry and routing.
- A lure credential reused inside a decoy workflow is an interaction. Reusing a lure credential on a non-decoy operation or unmatched route is confirmed deception evidence.
- A forged, expired, evicted, or disabled credential behaviorally passes through as an ordinary application value unless a different rule fences the request.

Synthetic data and runtime state are isolated from origin data. The proxy does not persist synthetic records to the origin and, in `deceive` mode, strips verified internal cookies before forwarding genuine requests.

## Evidence and telemetry

`internal/evidence` maintains bounded correlation buckets for sessions, issued credentials, and optionally client IPs. It deduplicates repeated observations, counts exposures, interactions, confirmed events, distinct operations, and related resources, and applies cooldown-aware severity escalation.

Audit records expose:

- evidence stage (`exposure`, `interaction`, `confirmed`, or empty);
- whether a decoy was exposed, whether the interaction was meaningful, and whether deception was confirmed;
- credential purpose and source operation;
- canary IDs and linked issuing session;
- decision, route, operation, method, and hypothetical observe-mode status.

The management dashboard reads audit and alert JSONL files from configured deployment sources. It never mutates evidence.

## Trust and privilege boundaries

- **Operator inputs** (OpenAPI, plans, configs, planner output, fixtures) are untrusted until deterministic validation and explicit approval.
- **Planner provider** receives sanitized OpenAPI metadata and never receives runtime traffic or runtime signing keys.
- **Management service** can invoke the planner and export bundles, but does not need runtime signing keys.
- **Runtime bundle** is read-only and verified against `activation.json` before startup.
- **Shadow runtime** has no database, process, filesystem-operation, or outbound network capability in the synthetic path.
- **Genuine origin traffic** is forwarded only when no decoy or containment rule applies.

## Package map

| Package | Responsibility |
| --- | --- |
| `internal/openapi`, `routes`, `schema`, `model` | Contract parsing, route matching, declarative schema checks, v2 plan types |
| `internal/planner` | Build-time OpenAI-compatible generation |
| `internal/validation`, `approval`, `discovery` | Deterministic release gates and bundle artifacts |
| `internal/config` | Version 2 service configuration and defaults |
| `internal/shadow` | Coherent stateful synthetic application runtime |
| `internal/runtime` | Proxy routing, inspection, authentication, containment, and response writing |
| `internal/canary`, `evidence`, `telemetry`, `webhook` | Credential registry, correlation, logs, and alert delivery |
| `internal/management` | Workspace storage, APIs, bundle export, telemetry reader |
| `web/` | Local management dashboard |

## Deployment topology

The runtime image contains only the reviewed bundle and proxy binary. It is deployed in front of the intended origin with private control and telemetry paths.

The management dashboard is a separate, optional service. `compose.yaml` runs the management stack only; it does not include a demo origin, webhook sink, or proxy. Runtime deployments are supplied with their own origin, bundle, signing keys, and telemetry mount.

## Design invariants and limitations

- Decoys are disjoint from genuine OpenAPI routes and should also be disjoint from normal UI navigation; the latter is operator review responsibility.
- The runtime remains deterministic and no model waits occur on the proxy request path.
- State is per session, not a shared multi-tenant database. A session restart, registry eviction, or proxy restart can discard synthetic records or credentials.
- The runtime does not attempt to prove intent. Confirmed evidence means observed reuse of an issued lure credential outside the decoy route, not attribution to a particular person.
- The system deliberately provides no unbounded tarpit or resource-exhaustion mechanism. Synthetic work is bounded to keep the proxy safe under hostile traffic.
