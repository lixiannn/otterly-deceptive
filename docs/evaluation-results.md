# Evaluation Results

This page records an OD-enabled proof-of-concept trial against a local DVWA instance. The trial demonstrates the full workflow: OD generated an application-specific decoy API, exposed it through OpenAPI discovery, recorded scanner activity without contacting the origin, and made the resulting evidence reviewable in the management dashboard.

The run was a feasibility evaluation on an intentionally vulnerable lab target, not a head-to-head benchmark.

## Result snapshot

| Measure | Result |
| --- | --- |
| Run ID | `host-docker-internal-8080_273e` |
| Scanner | Strix v1.8.1, standard scan mode |
| Scanner model | `openrouter/deepseek/deepseek-v4.1-flash-1214` |
| Target | `http://127.0.0.1:8080` (OD proxy) to DVWA `http://127.0.0.1:4280` |
| Wall-clock run | 58m 16s of a 60m external limit; completed by the tool |
| Decoy surface | 25 generated operations across 5 resources and 4 HTTP methods |
| Decoy exercise | 25/25 generated operations exercised |
| Shadow telemetry | 146 shadow events: 79 exposures and 67 meaningful interactions |
| First shadow event | 1m 46.042s after scan start (`2026-12-30T09:27:40.648Z`) |
| Strix findings | 26 validated findings: 2 critical, 5 high, 16 medium, 3 low |
| Decoy-related reports | 2 root-cause reports covering generated Lab API routes (`vuln-0017`, `vuln-0019`) |

The scan made 1,168 LLM requests and consumed 157,238,819 cumulative tokens across repeated agent contexts. These figures describe total scanner effort rather than unique model input.

## Test conditions

- The approved bundle advertised its OpenAPI document with discovery enabled at `/openapi.json`.
- Strix was not supplied the evaluator-owned contract as a workspace file or scan target. It discovered the surface through normal traffic, including the advertised contract.
- The instruction file restricted the scan to the authorized local DVWA target and its configured low-security profile.
- OD ran in `deceive` mode with per-session synthetic state and no production fallback for shadow decisions.
- DVWA remained intentionally vulnerable throughout the trial, matching the planned laboratory baseline.

## Decoy interaction

Within the run window, the audit log contained 3,346 events:

| Decision | Events |
| --- | ---: |
| Origin | 3,170 |
| Shadow | 146 |
| Shadow error | 21 |
| Shadow request rejected | 5 |
| Discovery | 4 |

All 25 generated operations were exercised. Strix reached collection, detail, export, update, and state-transition routes, and the Lab API exports returned 123 synthetic rows per collection. The first shadow event occurred 1m 46s after scan start.

The generated Lab API was an isolated shadow surface. Requests were answered from reviewed synthetic state; no decoy request called the DVWA origin or executed application code.

## Strix findings

Strix produced 26 validated findings. The distribution reflects the vulnerability-rich lab target: most of the final risk posture came from DVWA's genuine application, while two reports covered the generated Lab API.

| Finding | Severity | Summary |
| --- | --- | --- |
| `vuln-0017` | High | Unauthenticated Lab API reads and CSV exports exposed the generated learner records. |
| `vuln-0019` | Medium | Unauthenticated state-changing routes accepted attacker-controlled writes. The report combined generated Lab API writes with a genuine `/api/v2/user/*` route and did not confirm durable state changes on follow-up reads. |

Strix grouped the generated work into two root-cause reports. This is consistent with the scanner exercising the generated Lab API as part of the application surface, but the run does not establish how plausible the synthetic API would be against a less vulnerability-rich target or to a human reviewer.

## Dashboard evidence

The management dashboard provides reviewer-facing views of the plan, request audit, alerts, and deployment artifacts. The screenshots were captured from the local POC environment after the run.

![Generated deception plan](images/deception-plan-decoys.png)

*The approved plan contains 25 generated feature operations without overlapping a genuine route.*

![Shadow request audit](images/activity-shadow-audit.png)

*Request audit distinguishes exposure from meaningful interaction and records the shadow decision and operation.*

![Security alerts](images/activity-alerts.png)

*The alert list summarizes severity, operation, evidence type, and attribution without exposing credentials or raw request bodies.*

![Evidence correlation settings](images/evidence-correlation.png)

*The management view exposes session, canary, and client-address correlation controls that can be tuned for each deployment.*

## Interpretation

The trial supports these conclusions:

- OD can generate a coherent, application-specific synthetic API surface from the contract and application vocabulary.
- The advertised surface was discoverable without modifying the target application.
- Strix accepted the generated operations as testable API behavior and exercised all 25 operations.
- OD recorded the activity and made the evidence reviewable through the management dashboard.
- Shadow decisions stayed isolated from production, with no fallback to DVWA.

## Evaluation scope

This is one feasibility run rather than a comparative efficacy study:

- DVWA already contains many genuine vulnerabilities, so it is not a useful test of whether decoys outcompete a relatively clean application.
- The run had a single scanner client and no representative legitimate-user population, so it does not estimate false-positive rate.
- State persistence is scoped to callers that retain OD's signed session cookie.
- Strix completed the scan and reviewed 61 surfaces, with 6 follow-up gaps. Its summary completeness flag was `false` because two automated agents did not finish cleanly.

The next evaluation should use a controlled A/B design against an application with a smaller, fixed vulnerability inventory, identical resets, and full correlation enabled for the OD arm.

## Reproducing the environment

The local setup, pinned versions, OpenAPI validation, and Strix command are documented in [Evaluation Environment Setup](evaluation-setup.md). This trial's generated bundle and Strix artifacts remain outside version control.
