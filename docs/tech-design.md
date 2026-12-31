# Technical Design

## Contract boundary

OtterlyDeceptive has two reviewed artifacts:

- a **plan** (`version: "2"`) describing the synthetic application surface;
- a **service configuration** (`version: 2`) describing runtime policy.

Both are strict JSON documents. Unknown fields, trailing JSON, version 1 artifacts, and unsupported values are rejected. Plan generation happens before approval; inference is never part of the request path.

## Plan model

The reviewed runtime artifact remains an application profile, resources, and operations. The model does not write that artifact directly.

### Minimal application design intent

The planner is framed as an application design task. It receives the parsed OpenAPI document, application overview, trusted planning defaults, the operation inventory, and an advisory minimum proposal count. Its structured response contains a feature summary, business entities with illustrative values and explicit relationships, and proposed operations with model-selected paths and HTTP methods. `source_operation_id` is optional provenance. The model does not contain technical Plan v2 IDs, response codes, duplicated schemas, fixtures, pagination, workflows, security declarations, tags, or capacity mechanics.

`internal/planner` compiles that intent deterministically with the normalized contract and trusted service configuration. Scalar field types are inferred from illustrative values, enum options come from `allowed_values`, and explicit relationships become reference fields and resource links. Unambiguous singular/plural entity aliases are normalized before compilation. A relationship targeting an application resource that exists in the supplied OpenAPI inventory but is not proposed as a new entity becomes a scalar reference field with safe illustrative IDs rather than a shadow relationship. Entity fields become bounded schemas and fixtures while safe model-generated illustrative values are retained. The compiler determines JSON request/response shape and state mechanics from the chosen method and route shape; the model does not classify operations. It also assigns a reviewed weakness profile to each generated behavior and links operations on the same resource into a bounded collection-to-record-to-action follow-up graph. Model-selected paths and methods are retained verbatim; collisions are reported for repair rather than rewritten. IDs, references, pagination/query parameters, collection/error conventions, and optional locale defaults are derived by Go. Unsupported semantic references and host-using lookups without an explicit allowlist are semantic failures.

The compiler retains the complete existing route inventory for collision prevention. It does not enforce a deterministic operation-count or operation-to-anchor coverage gate and does not require one proposal per existing operation.

Generation uses one initial model call plus up to three repair attempts. A repair returns a complete replacement intent; there is no component-level revision or merge state. Quality findings do not trigger repair. The same intent, specification, trusted configuration, and compiler version produce the same compiled plan.

### Application profile

`application` makes otherwise unrelated operations behave like one product. It may declare:

- `locale`, `timezone`, and `currency` metadata;
- `data_domains` for synthetic business addresses;
- `allowed_hosts` for synthetic URL values and lookup targets;
- `collection` envelope names (`items_field`, `total_field`, page/offset/limit/has-more/cursor fields);
- `errors` shape (`nested`, `flat`, or `problem`) and field names.

The profile is optional at the JSON level so a compact plan can use runtime conventions. A coherent plan normally supplies the conventions inferred from the genuine API.

### Resources

A resource defines an `id`, labels, an optional `id_prefix`, a declarative JSON schema, reviewed `fixtures`, relationships, and an optional job policy.

Relationships identify a field, a target resource, whether the value is a collection, an `on_delete` policy (`restrict`, `detach`, or `cascade`), and an optional owner field. Fixture references are validated against target fixture IDs.

Jobs are synthetic state machines. The first and last configured statuses are established by `initial_status`, `running_status`, and `completed_status`; elapsed time and reads advance the record. A session may start only a bounded number of jobs, polls are limited, and completed records expire. No background worker exists.

### Operations

An operation is either:

- `decoy`: a route that exists only in the synthetic application and must not be ambiguous with any genuine operation. Literal path segments take precedence over parameter segments;
- `genuine_shadow`: an explicitly selected genuine method/path that receives the same synthetic state model when the shadow path is selected.

A decoy may declare an optional `anchor_operation_id` referencing a genuine OpenAPI operation as provenance. If present, the value must identify an operation in the supplied contract. A decoy may also declare `tags`; when tags and an anchor are present, discovery inherits the anchor operation's tags. Internal anchor metadata is never emitted in client discovery output.

Supported actions are `fixed`, `list`, `get`, `create`, `update`, `delete`, `action`, `lookup`, and `download`.

Operations can carry only the contracts relevant to their action:

- request and response schemas, status, content type, and fixture;
- path and query parameters with scalar declarative schemas;
- list filters, generated records, monotonic series fields, and offset/page/signed-cursor pagination;
- finite workflows made of `require`, `set`, and related `create` steps;
- allowlisted synthetic lookup cases keyed by host;
- bounded CSV columns and row count;
- synthetic-auth security names and optional injected credential fields.
- optional weakness profiles and bounded follow-up links to other generated operations on the same resource.

Response body modes are `resource`, `collection`, `fixed`, `empty`, and `csv`. Unsupported client content types, non-success final response statuses, 204 responses with bodies, and credential injection outside a fixed response are rejected.

### Schema subset

The runtime uses a deterministic subset rather than an external JSON Schema evaluator. Accepted keywords cover object properties, required fields, `additionalProperties`, arrays/items, enums, numeric and string bounds, arrays bounds, `pattern`, and email/UUID/date formats. References, composition, conditionals, recursion, and polymorphism are unsupported.

The subset has two purposes: it can be checked without an interpreter or network access, and it gives response validation a stable security boundary.

## Deterministic validation

`internal/validation` is the release gate. It fails closed on:

- wrong contract versions, missing resources, invalid schemas, unsupported keywords, and excessive plan size or operation count;
- broken fixture graphs, duplicate fixture IDs, unknown relationship targets, and invalid job transitions or limits;
- route-template ambiguity with genuine operations, another decoy, or the discovery route; literal segments beat parameters, while identical literal/parameter shapes still collide;
- invalid weakness profiles and secured or genuine operations carrying a weakness profile;
- unknown optional `anchor_operation_id` values;
- invalid HTTP methods, parameter declarations, pagination limits, workflows, lookups, responses, or synthetic auth references;
- discovery-document generation failures, including collisions from explicit client-facing operation IDs; compiler-generated IDs are deterministically disambiguated;
- placeholder domains and values such as reserved example/test domains, dummy markers, HTML/code/template syntax, private-key/API-key shapes, payment-card-like and phone-like values;
- unsafe metadata and credentials in required request fields.

Validation reports stable codes and separates hard safety/compatibility findings from quality findings. Planning requests an advisory minimum proposal count based on `decoy_coverage_percent` (and adds a JSON Schema `minItems` constraint when schema-constrained responses are used), but validation does not enforce an operation-count, anchor, or application-area coverage quota. Remaining quality findings are limited to internal deception terminology in client-visible metadata and artificial fixture labels; they do not trigger automatic repair and do not invalidate an otherwise hard-valid plan. Approval requires explicit acknowledgement of remaining quality warnings; hard safety boundaries cannot be waived. Validation is intentionally structural and pattern-based and cannot prove business prose consistency, so operators still review the resulting plan.

Validation does not enforce REST-style action naming or route-shape conventions. The compiler derives those details from the selected HTTP method and path for generated plans, while manually edited plans remain the operator's responsibility. Follow-up links are advisory response metadata: unresolved or cross-resource targets are ignored at runtime and do not block validation.

## Shadow runtime

`internal/shadow` is an in-memory, per-session synthetic application. It never connects to the origin, a database, the filesystem, or the network for a synthetic operation.

### State model

Each session starts from a deep copy of the approved fixtures. Records without an ID receive a deterministic session-scoped ID derived from the session, resource, and sequence. New records use the same derivation, so identifiers are stable across a session but unrelated to origin identifiers.

State includes:

- per-resource record collections and sequence counters;
- a per-session cache of generated virtual records used by linked record and action operations;
- time-based synthetic jobs;
- no shared cross-session records.

Mutations clone the affected world first. Schema, relationship, workflow, capacity, and delete-policy checks run against the clone; only a successful request commits it. Multi-step writes are therefore atomic.

### Limits and resource behavior

The runtime is deliberately bounded:

- sessions are limited by `evidence_max_sessions` and evict the least recently used session;
- records per resource/session are limited by `shadow_max_records` (1–1000);
- generated list materialization is capped at 10,000 records and per-page limits at 1,000;
- synthetic jobs are capped per session and each job has a poll limit and retention window;
- CSV exports are capped at 5,000 rows and 2 MiB.

These bounds allow realistic paging, polling, retry, and dead-end behavior without giving remote callers an unbounded resource-exhaustion primitive.

### Relationships and deletes

Relationship validation runs after create, update, workflow, and restore operations. Deletes are recursive graph operations with cycle protection:

- `restrict` returns a conflict when dependants exist;
- `detach` clears the relationship value on dependants;
- `cascade` removes dependants recursively.

All deletions in one request are evaluated on a cloned world and committed together or not at all.

### Generated collections and pagination

Lists can project reviewed fixtures into larger virtual collections. Generated values are deterministic for the session and resource and remain addressable by linked record, update, action, and delete operations. Ordinary filters compare only declared resource fields, and unknown query keys are ignored. The explicit `filter_injection` weakness profile additionally recognizes a small fixed set of SQL-like tautologies to return the bounded collection and returns a coherent application error for obvious malformed expressions; no expression is parsed or executed. Pagination supports offset, page, and cursor styles. Cursors are authenticated with a per-runtime random HMAC key and bound to the session, resource, and active filters, preventing cross-session cursor reuse.

### Lookups and exports

Lookup operations parse the target as an HTTP(S) URL, require its hostname to appear in the operation or application allowlist, and return a reviewed fixture. The handler performs no DNS lookup, socket connection, or redirect. Unknown hosts receive the declared/default error.

Downloads write declared columns from session and generated records as CSV. Values are plain data; no formula execution is attempted. The response is bounded and served as an attachment. When the source operation has follow-up links, the export includes a bounded `Link` header for the first exported record.

### Shadow errors

Every shadow failure uses the plan's configured error convention. Internal details are kept in runtime telemetry and are never sent to the client. A failure in shadow always terminates as a coherent application error; it never falls back to the origin.

## Runtime routing and identity

`internal/runtime` is the HTTP boundary.

1. A request is assigned a request ID and checked for a configured discovery route. When discovery is enabled, approved genuine and generated operation responses advertise it with a `Link` header; directory requests corresponding to an `index.php` operation are included without rewriting application content.
2. Bounded body inspection and token scanning run when requested. The default inspection limit is 1 MiB and body credential inspection is enabled by default.
3. The request is matched against the approved operation set using route-template and method semantics. More-specific literal routes win over parameter routes; equal-specificity matches remain ambiguous.
4. Valid signed session/containment cookies, verified lure credentials, approved decoys, and containment state determine whether the request goes to shadow, observe-only passthrough, or the genuine origin.
5. Verified internal cookies are removed before a genuine request is forwarded. All untrusted forwarding headers are stripped, then the configured reverse proxy applies its own origin-side headers.

In `deceive` mode, a decoy operation, verified containment cookie, or verified lure credential is fenced to shadow. In `observe` mode, everything remains on the genuine origin; telemetry records the hypothetical decision and evidence stage. A forged, expired, or evicted credential behaves as ordinary input unless another rule applies.

`internal/routes` implements path-template parsing, matching, specificity, ambiguity, and method-overlap checks, including HEAD/GET semantics. This is the deterministic defense against a decoy ever shadowing a genuine route.

## Credentials and canaries

`internal/canary` stores issued tokens in a bounded in-memory registry. Tokens are random opaque values, not JWTs or provider-shaped secrets. A record contains only internal session/ID/scheme/purpose/source metadata and expiry.

Session and canary protection use separate environment-supplied keys of at least 32 bytes. Session cookies are enabled by default with the generic name `sid` to avoid making OD fingerprintable; containment cookies are opt-in and can be made persistent. OD validates that enabled internal cookie names differ from each other, but it cannot detect names used by the genuine application. Operators must inspect the origin's cookies and configure an unused generic `session_cookie` (and a separate `containment_cookie` if enabled). A collision is operationally significant: OD sets its cookie with `Path=/`, so a decoy response can overwrite a legitimate application cookie of the same name and break genuine sessions.

The credential purpose is:

- `lure`: intended to attract reuse outside the synthetic route;
- `containment`: intended to keep an identified caller inside synthetic state without being counted as lure reuse.

Registry capacity is enforced by evicting the oldest issued record. This keeps hostile requests bounded, but an evicted credential becomes inert. Expiry and capacity behavior are part of the detection model, not an exception path.

## Evidence and telemetry

`internal/evidence` keeps bounded correlation buckets for sessions, canary IDs, and optionally client IPs. Each observation is fingerprinted within the dedupe window. Buckets track non-duplicate exposures, interactions, confirmed evidence, distinct operations, and distinct resources.

Audit events are append-only JSONL. They include decision, mode, route/operation metadata, evidence stage, exposure/interaction/confirmed booleans, credential purpose/source, canary IDs, scan completeness, and whether the result was hypothetical. `internal/telemetry` writes audit and alert files atomically per call; `internal/webhook` uses a bounded queue and retry policy.

Evidence and alert details are documented in [detection.md](detection.md).

## Defaults

The v2 service configuration applies these defaults when fields are omitted:

| Setting | Default |
| --- | --- |
| listeners | `127.0.0.1:8080`, control `127.0.0.1:9090` |
| mode | `deceive` (serve reviewed decoys); `observe` records hypothetical decisions |
| session/containment cookies | session enabled as `sid`; containment disabled |
| session TTL | 24 hours |
| request inspection | 1 MiB, body credential inspection enabled |
| shadow record cap | 100 per resource/session |
| evidence/session cap | 4,096 |
| credential registry / canary TTL | 8,192 entries / 24 hours |
| evidence window / dedupe | 10 minutes / 1 minute |
| correlation thresholds | low 2, medium 2 distinct, high 3 distinct |
| alert cooldown | 5 minutes |
| webhook | disabled; 5s timeout, 3 attempts, 128-entry queue when enabled |
| containment TTL / absolute TTL | 15 minutes / 2 hours when persistent |
| discovery | disabled when omitted from a raw config; the management UI prefills enabled at `/openapi.json` |

All values are validated for safe ranges before the runtime starts.

The table describes defaults applied by `config.Parse` when fields are omitted. The management UI prefills new workspaces with explicit values in several places so the generated configuration is self-contained, including `listen: 0.0.0.0:8080`, discovery enabled at `/openapi.json`, longer containment TTLs, and a `runtime` dashboard telemetry source.

## Test coverage

Deterministic package tests cover:

- OpenAPI normalization and reference rejection;
- route collisions and method overlap;
- schema validation/restriction and plan validation;
- approval digests, tamper detection, discovery generation, and legacy rejection;
- stateful create/update/workflow/delete/pagination/job behavior and relationship policies;
- compiler weakness assignment and follow-up links, filter-profile behavior, and collection-to-item-to-action chains;
- session isolation, concurrency, canary fencing, evidence deduplication, and no fallback to origin;
- genuine passthrough byte equivalence and internal-cookie stripping;
- management persistence, revision conflicts, bundle export, and telemetry filtering;
- bounded performance benchmarks in `internal/runtime`.

Management-to-runtime integration coverage is optional and isolated behind the `e2e` build tag in `tests/e2e`.
