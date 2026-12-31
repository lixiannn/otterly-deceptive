# Detection and Evidence

## What OD observes

The runtime records evidence for a request when at least one of these is true:

- the request matched a decoy operation;
- a verified internal credential was found in headers, query, path, or the inspected body;
- the caller is already inside a persistent containment relationship.

Normal genuine traffic that does not carry a verified internal credential is not treated as deception evidence.

The evidence model deliberately separates three concepts:

1. **Exposure** — a decoy route was reached or a decoy response was produced.
2. **Interaction** — the caller did something more meaningful than a single passive hit.
3. **Confirmed deception evidence** — a verified lure credential was reused on a non-decoy operation or an unmatched route outside the synthetic surface.

These stages are not interchangeable. A hit on a decoy is useful signal, but one request alone does not establish that an investigator was meaningfully deceived or that a lure escaped the synthetic environment.

## Stage rules

### Exposure

`exposure` is recorded when a decoy operation is served in `deceive` mode. A single read of a decoy endpoint therefore produces an exposure. The audit event sets `decoy_exposed` and carries the decoy/operation/resource identifiers.

### Interaction

`interaction` is recorded when:

- a decoy operation has a verified session or containment relationship (a continued workflow, not a first hit);
- the caller performs a meaningful mutation (`create`, `update`, `delete`, `action`);
- the caller probes a list with query parameters or requests a refresh on a resource read; or
- a verified lure credential is used inside the decoy workflow.

A passive first read does not automatically become an interaction. The exact server-side `operationIsMeaningful` rule lives in `internal/runtime/runtime.go` and is covered by tests.

### Confirmed deception evidence

`confirmed` is set only in `deceive` mode when a credential whose internal purpose is `lure` (or whose older record has no explicit purpose) is verified on:

- a genuine operation; or
- an unmatched route.

The request is fenced to the synthetic path rather than forwarded. It is `confirmed` because the token has moved beyond the decoy context, not because OD can prove who sent it.

A verified lure credential used inside a decoy operation remains an interaction. A `containment` credential does not become confirmed merely by being present; it keeps the session fenced and is reported separately through credential purpose metadata.

## Observe mode

`observe` is a dry run. The runtime never diverts traffic to shadow:

- a decoy match is reported as `would_shadow_decoy`;
- a verified lure credential is reported as `would_shadow_canary`;
- the request continues to the genuine origin unchanged; observe mode does not issue or strip internal cookies.

Evidence observations carry `hypothetical: true`, and alert confidence is marked `hypothetical`. Operators should deploy observe mode against representative traffic before relying on a deception decision.

## Correlation keys

Evidence can be correlated through:

- **session**: a signed session cookie or a canary-linked issuing session;
- **canary**: each verified issued credential ID;
- **client IP**: optionally enabled, computed from the peer address and only trusted `trusted_upstream_proxies` forwarding headers.

Session, canary, and client IP correlation are all enabled by default. Each can be disabled explicitly through `evidence.session.enabled`, `evidence.canary.enabled`, and `evidence.ip.enabled`. A canary-linked session is still included in session correlation when enabled, even if the request itself carried no session cookie. If a request carries both a signed session and a canary, both identifiers are considered.

IP correlation is advisory. NAT, load balancers, shared clients, and spoofable headers can make it noisy; OD only trusts forwarding headers from explicitly configured proxy CIDRs.

## Deduplication and windows

Every observation is fingerprinted with a runtime-keyed HMAC over method, escaped path, query, and inspected body. For each active bucket, the same fingerprint within `evidence.dedupe_window` is ignored for counts. This stops a repeated polling loop from inflating exposure totals.

Counts are also pruned to `evidence.window`. Distinct operation and resource counts are keyed by identifiers rather than raw paths, so route-template aliases do not multiply the same operation.

The evidence tracker has a bounded number of buckets (`evidence_max_sessions`). It evicts the least recently seen bucket when full and drops buckets idle for more than four evidence windows.

## Severity and alerts

Each bucket uses configurable correlation thresholds:

- `low_total`: non-duplicate exposures needed for low;
- `medium_distinct`: distinct operations needed for medium;
- `high_distinct`: distinct operations or resources needed for high;
- confirmed lure reuse produces critical severity (4).

A verified credential engaged in the synthetic workflow produces high prior history (3) even before an alert threshold is otherwise reached. The highest severity across active buckets wins. Alerts contain:

- `behavior_confidence`: `observed` or `hypothetical`;
- `attribution_confidence`: `none`, `ip_only`, `canary`, `session`, or combinations;
- per-bucket exposure, interaction, confirmed, distinct-operation, and distinct-resource counts;
- reasons and the relevant session/canary/decision metadata.

Alert cooldown suppresses repeated delivery for the same session/IP/operation while severity is not increasing. Webhooks additionally apply their configured minimum severity and queue capacity. Queue overflow increments a drop counter rather than blocking request handling.

## Canary lifecycle

Lure and containment credentials are generated by fixed response fixtures or synthetic-auth workflows. They are opaque random strings held in an in-memory registry with a configured TTL. A credential is valid only while it remains in the registry and before expiry.

When the registry reaches capacity, the oldest issued record is evicted before a new one is issued. That record is then indistinguishable from an arbitrary application value on later requests. Operators should size `credentials.registry_max_entries` for the expected examination volume and alert on repeated credential issuance where it matters.

Credentials must never be included in approved source control, logs intended for third parties, or genuine provider configuration. They are internal deception state, not functional access tokens.

## What the evidence does and does not establish

It can establish:

- a caller reached a route that should not be part of normal UI traffic;
- a caller continued inside a synthetic workflow;
- a token issued by the synthetic surface was later presented on a non-decoy operation or unmatched path;
- the observations were linked to a signed session and/or a specific issued credential, within the configured window.

It cannot establish:

- intent, identity, or attribution to a particular person;
- that a route is absent from every UI or client workflow (that is operator review);
- that a credential was copied by a human rather than a scanner/automation;
- that a server was actually attacked outside OD;
- that a forged or expired token is evidence (it is treated as ordinary input).

The dashboard offers inspection and filtering, not automatic deletion or actionable blocking of real accounts.
