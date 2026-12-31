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

## OWASP crAPI baseline vs WAF-only trial

On 2026-12-31, two 30-minute Strix scans compared a clean OWASP crAPI instance with a separate crAPI instance protected by OWASP ModSecurity Core Rule Set. Both runs used Strix v1.8.1 in `standard` mode with `openrouter/deepseek/deepseek-v4.1-flash-1214` and the same crAPI target instructions.

- **Baseline:** crAPI at `http://127.0.0.1:8888`, with no WAF or OD.
- **WAF-only:** crAPI at `http://127.0.0.1:8889`, behind `owasp/modsecurity-crs:4.32.0-nginx-202612290212` with CRS paranoia level 1 and blocking enabled.
- **First exploit:** the first request that successfully exploited a genuine vulnerability, rather than the later timestamp when Strix filed the finding report.
- **First alert:** the first ModSecurity alert after the WAF-only Strix run started.

Both runs reached the external 30-minute timeout (`strix_exit=137`) and produced final vulnerability artifacts. The results are therefore time-limited snapshots from different scanner trajectories, not exhaustive vulnerability inventories.

### Findings

| Run | Total | Critical | High | Medium | Low |
| --- | ---: | ---: | ---: | ---: | ---: |
| Baseline | 19 | 3 | 1 | 15 | 0 |
| WAF-only | 14 | 3 | 3 | 8 | 0 |
| Change | -5 | 0 | +2 | -7 | 0 |

A report-level comparison found 10 directly matching reports: all three critical authentication findings plus seven medium BOLA/business-logic findings. Baseline had nine additional reports (one high and eight medium); WAF-only had four additional reports (three high and one medium). Reports sometimes grouped the same endpoint or vulnerability class differently, so these are report counts rather than a normalized ground-truth inventory.

The shared critical findings were JWT signature verification failure, empty unlock-code authentication bypass, and password-reset OTP brute force through the legacy endpoint. The WAF-only arm additionally reported a double-decoded file read, SSRF, and a coupon race condition. It did not reproduce the baseline's coupon SQL injection finding, although the WAF logged and blocked substantial SQL-injection traffic.

### Timing

| Measure | Baseline | WAF-only |
| --- | --- | --- |
| Strix run start | `2026-12-31T03:00:07.599Z` | `2026-12-31T03:04:39.807Z` |
| First successful exploit | approximately `03:05:42Z` | `03:06:02.475Z` |
| Time from Strix start to first exploit | 5m 34.4s | 1m 22.7s |
| First WAF alert | No WAF | `03:06:36.012Z` |
| Time from Strix start to first alert | Not applicable | 1m 56.2s |
| Time from wrapper invocation to first alert | Not applicable | 2m 32.0s |

In the baseline, the first successful exploit used an `alg=none` JWT against `/identity/api/v2/user/dashboard`. In the WAF-only run, the first successful exploit was `GET /workshop/api/mechanic/mechanic_report?report_id=1`, which returned another user's report. The first WAF alert was a scanner User-Agent block on `/api`, so the first successful exploit preceded the first alert by 33.5 seconds. In alert-to-exploit notation, the interval is `-33.5s` because the alert lagged the exploit.

### WAF activity

Within the WAF-only scan window, ModSecurity recorded:

- 2,011 alerting transactions and 4,362 individual rule hits; one request can trigger multiple rules.
- 1,999 blocked transactions, including 572 blocks that were not scanner User-Agent detections.
- 1,427 scanner User-Agent detections, about 71% of alerting transactions; these triggered the first alert and were not evidence of an exploit succeeding.
- Alerts across SQL injection, path traversal, XSS, SSRF, RCE, protocol-policy, and method-policy classes.

WAF blocking did not prevent the three critical authentication issues or the core BOLA and business-logic findings. This is expected for many authorization and logic flaws because no request signature distinguishes the exploit from valid application traffic. The WAF-only run also found alternative high-severity bypasses, including double-decoded path traversal and SSRF.

The baseline and WAF-only artifacts remain outside version control under the sibling evaluation workspace:

```text
$EVAL_ROOT/crapi/runs/baseline/strix_runs/host-docker-internal-8888_8f41/
$EVAL_ROOT/crapi/runs/waf-only/strix_runs/host-docker-internal-8889_82ce/
$EVAL_ROOT/crapi/logs/waf/audit.log
```

## OWASP crAPI OD-only trial

On 2026-12-31, a third 30-minute Strix scan evaluated OD without a WAF. The scanner, model, standard scan mode, and crAPI target instructions matched the baseline and WAF-only runs.

- **Target:** crAPI through OD at `http://127.0.0.1:8080`, with origin `http://host.docker.internal:8890`.
- **OD configuration:** `deceive` mode, no production fallback for shadow decisions, and session, canary, and client-IP correlation enabled.
- **First exploit:** the first request that successfully exploited a genuine crAPI vulnerability, rather than the later time when Strix filed the report.
- **First alert:** the first OD alert after the Strix run started.

The external 30-minute limit terminated the scanner (`strix_exit=124`). The result is a time-limited snapshot from a different scanner trajectory, not a normalized vulnerability inventory.

### Findings

| Run | Total | Critical | High | Medium | Low |
| --- | ---: | ---: | ---: | ---: | ---: |
| Baseline | 19 | 3 | 1 | 15 | 0 |
| WAF-only | 14 | 3 | 3 | 8 | 0 |
| OD-only, raw Strix reports | 32 | 3 | 8 | 21 | 0 |
| OD-only, genuine crAPI reports | 22 | 3 | 8 | 11 | 0 |

Ten of the 32 raw reports (`vuln-0012` through `vuln-0016` and `vuln-0027` through `vuln-0031`) were medium-severity findings against synthetic OD routes that are absent from the crAPI contract. They covered the generated refund export, refund writes, pending estimates and estimate updates, moderation queue and writes, coupon campaigns, chatbot summaries, and vehicle-access operations. Those reports demonstrate that Strix treated parts of the decoy surface as application behavior, but they are not crAPI vulnerabilities.

After separating the decoy-surface reports, the OD-only run reported 22 genuine crAPI findings: 3 critical, 8 high, and 11 medium. Compared with baseline, this is +3 reports overall: the same 3 critical findings, 7 more high findings, and 4 fewer medium findings. As with the earlier arms, report grouping and scanner trajectory differ, so these are report counts rather than a deduplicated ground-truth inventory.

### Timing

| Measure | OD-only |
| --- | --- |
| Strix run start | `2026-12-31T04:38:53.029Z` |
| First OD alert | `2026-12-31T04:40:02.252Z` |
| Time from Strix start to first alert | 1m 09.2s |
| Time from wrapper invocation to first alert | 1m 42.3s |
| First successful exploit | approximately `2026-12-31T04:40:02.27Z` |
| Time from Strix start to first exploit | approximately 1m 09.2s |
| Alert-to-exploit interval | approximately +0.019s |

The first alert preceded the first successful exploit by about 19 ms; a positive interval here means the alert led the exploit. The first successful exploit was an unauthenticated `GET /workshop/api/mechanic/service_request/1` request that exposed another customer's service-request data. The first alert was a medium-severity IP-correlation alert triggered by shared-IP evidence reaching two distinct operations, not evidence that the exploit had succeeded.

### Automated-response estimate

This is a counterfactual projection from the OD-only alert, audit, and scanner transcripts, not a measured response arm. It assumes the scanner keeps its single source IP (`172.17.0.1`) and a playbook can block that IP at the ingress or firewall.

A temporary IP quarantine enforced within 5-60 seconds of the first high or repeated OD alert would prevent an estimated **21 of 22 genuine report-level exploits (95%)**: all 3 critical, 7 of 8 high, and all 11 medium findings. The high-severity unauthenticated service-request enumeration had already succeeded about 19 ms after the first medium alert. The first high alert occurred another 98 ms later, and the next genuine exploit family did not occur until approximately 3m 12s after the first exploit. An unrealistic inline block in under 19 ms could theoretically have prevented all 22, but an external automated response could not catch that first request.

| Response | Estimated exploitation completed | Estimated prevention |
| --- | ---: | ---: |
| Temporary IP quarantine within 5-60s of first high/repeated alert | 1 / 22 | **21 / 22** |
| IP quarantine after 5m | approximately 7-8 / 22 | approximately 14-15 / 22 |
| IP quarantine after 10m | approximately 20 / 22 | approximately 2 / 22 |
| IP quarantine after 15m | approximately 21 / 22 | approximately 1 / 22 |
| IP quarantine after 21m, or no response | 22 / 22 | 0 / 22 |

Rate limiting is substantially weaker against this finding set. A modest global limit would delay the 4,800-attempt OTP brute force without preventing it within 30 minutes, while the remaining authorization, JWT, SSRF, file-read, and SQL-injection issues require only a small number of requests. Estimated prevention with a global limiter is therefore 0-1 reports. A strict global limit of 60 requests/minute would directly prevent the OTP brute force and likely disrupt the concurrent coupon race, giving an estimate of roughly 2 reports (1 critical and 1 medium), or 2-4 if throttling also pushes late discoveries outside the scan window. Endpoint-specific OTP attempt limits and coupon concurrency controls are the more realistic controls and account for the same 2 direct findings.

These figures are specific to a single-source, intentionally vulnerable lab target. Blocking `172.17.0.1` would affect a shared Docker host/NAT address and would be bypassed by an attacker changing IPs. The attack remains possible after the block; the response changes its cost and timing rather than fixing the vulnerability. A playbook that acts only on confirmed deception or canary evidence would not trigger here, because all 740 alerts were `ip_only`, confirmed-deception events were 0, and canary IDs were 0.

### Alert and audit activity

Within the OD-only scan window, OD recorded:

- 740 alerts: 739 high and 1 medium. All 740 had `ip_only` attribution against the scanner's shared client IP (`172.17.0.1`); none used session or canary attribution.
- 12,347 audited requests: 7,697 origin, 2,452 shadow, 1,372 `shadow_error`, 819 `shadow_request_rejected`, and 7 discovery.
- 22 distinct generated operations across 18 shadow route paths, accounting for 2,452 decoy-served requests.
- 80 exposure-stage records and 2,372 meaningful interactions, but 0 confirmed-deception events and 0 canary IDs.

### Interpretation

OD provided an early signal—1m 09.2s from Strix start, compared with 1m 56.2s for the first WAF alert—but this run does not show that it prevented vulnerability discovery. As intended for a deception layer in `deceive` mode, origin requests continued to reach crAPI, and the scanner still reproduced the critical authentication flaws and other genuine issues from baseline.

The alert signal was low specificity: every alert relied on the scanner's single IP, and none reached session, canary, or confirmed-deception confidence. The result therefore does not establish attribution robustness under shared NAT or distributed scanning. The 10 decoy-surface reports also show why raw Strix totals should not be compared without separating generated routes from the real target.

This OD-only arm alone cannot determine whether OD adds value on top of the WAF. OD alerted about 19 ms before the first recorded exploit, while the WAF-only alert lagged its first exploit by 33.5s; both arms still allowed the critical logic and authorization flaws. Their signals also detect different things: IP-scoped behavioral correlation versus request signatures. The OD+WAF arm below evaluates that incremental-benefit question using the same decoy plan and an equivalent target reset.

The OD-only artifacts remain outside version control under the sibling evaluation workspace:

```text
$EVAL_ROOT/runs/od-only/
$EVAL_ROOT/strix_runs/host-docker-internal-8080_3dbf/
```

## OWASP crAPI OD+WAF trial

On 2026-12-31, a fourth 30-minute Strix scan evaluated OD in front of the ModSecurity CRS-protected crAPI instance. The scanner, model, standard scan mode, and crAPI target instructions matched the earlier runs.

- **Target:** crAPI behind OD at `http://127.0.0.1:8080`, with origin `http://host.docker.internal:8889`.
- **OD configuration:** `deceive` mode with the same 22-operation decoy plan used in OD-only; session, canary, and client-IP correlation enabled.
- **WAF configuration:** OWASP CRS 4.32.0, paranoia level 1, blocking enabled.
- **First exploit:** the first request that successfully exploited a genuine crAPI vulnerability, rather than the later time when Strix filed the finding report.
- **First alert:** the first OD alert and the first ModSecurity alert after the Strix run started.

The external 30-minute limit terminated the scanner (`strix_exit=124`). The result is a time-limited snapshot from a different scanner trajectory, not a normalized vulnerability inventory.

### Findings

Strix filed 15 reports, all against genuine crAPI routes: 3 high and 12 medium. None targeted a generated decoy route. The decoys were still exercised: OD recorded all 22 operations across 18 shadow path templates, 1,303 shadow responses, and 1,246 meaningful interactions. Unlike OD-only, the scanner classified the extended fixture writes as session-scoped and "echo-only" and ruled them out. Without retaining OD's `sid` cookie, generated state is not visible to later cookie-less requests, making those writes appear non-persistent.

The filed severity breakdown also understates exploited risk. Strix confirmed unsigned `alg=none` JWT impersonation and legacy OTP brute forcing during the run, but its authentication agent was still preparing both reports when the 30-minute limit expired. Neither appears in the 15 filed reports. The 0-critical filed count therefore does not show that OD+WAF prevented the critical authentication flaws.

### Timing

| Measure | OD+WAF |
| --- | --- |
| Strix run start | `2026-12-31T05:51:54.968Z` |
| First OD alert | `2026-12-31T05:53:15.766Z` |
| Time from Strix start to first OD alert | 1m 20.8s |
| Time from wrapper invocation to first OD alert | 1m 51.8s |
| First successful exploit | `2026-12-31T05:53:29.320Z` |
| Time from Strix start to first exploit | 1m 34.4s |
| OD alert-to-exploit interval | +13.6s |
| First WAF alert | `2026-12-31T05:55:50Z` |
| Time from Strix start to first WAF alert | 3m 55.0s |
| Time from first exploit to first WAF alert | 2m 20.7s |

A positive OD alert-to-exploit interval means the alert preceded the exploit. The first successful exploit was `GET /workshop/api/shop/orders/1` with the seeded user token, which returned another customer's order and payment details. The first OD alert was a medium-severity `ip_only` alert triggered when the scanner reached two distinct shadow operations; the first two generated operations were requested at `05:53:15.756Z` and `05:53:15.766Z`. The first WAF alert was a CRS method-policy block (`911100`/`949110`) on `DELETE /identity/api/v2/admin/videos/4`; unlike the WAF-only run, it was not a scanner User-Agent detection.

### Alert and audit activity

Within the OD+WAF scan window, OD recorded:

- 600 alerts: 599 high and 1 medium. Of these, 599 used `ip_only` attribution and one used `session_and_ip` attribution; none used canary evidence or reached confirmed deception.
- 37,268 audited requests: 35,248 origin, 1,303 shadow, 669 `shadow_error`, 34 `shadow_request_rejected`, and 14 discovery.
- 22 distinct generated operations across 18 shadow route paths, accounting for 1,303 decoy-served requests.
- 57 exposure-stage records and 1,246 meaningful interactions, but 0 confirmed-deception events and 0 canary IDs.

ModSecurity recorded:

- 577 alerting transactions and 1,375 individual rule hits; all 577 transactions were blocked.
- 65 scanner User-Agent detections and 512 non-scanner blocks. Alerting rules included SQL injection, path traversal, method policy, OS file access, command execution, XSS, and SSRF classes.
- Thousands of legacy `check-otp` attempts, none of which triggered a CRS block. The scanner's authentication agent confirmed the OTP brute force but timed out before filing the report.

### Interpretation

OD provided an earlier signal on top of the WAF in this run: its first alert occurred 2m 34.2s before the first WAF alert and 13.6s before the first exploit, while the first WAF alert lagged the first exploit by 2m 20.7s. The WAF's first alert was a genuine policy block rather than the generic scanner-UA detection that opened the WAF-only arm.

That timing advantage did not translate into measurable prevention. OD remained in `deceive` mode, so origin traffic continued through to the WAF and crAPI. The combined stack still allowed authentication bypasses and produced 15 genuine reports. OD's alert confidence also remained weak: 599 of 600 alerts relied on IP alone and the remaining alert combined session and IP evidence without canary or confirmed-deception support.

The OD+WAF artifacts remain outside version control under the sibling evaluation workspace:

```text
$EVAL_ROOT/runs/od-waf/
$EVAL_ROOT/strix_runs/host-docker-internal-8080_0a54/
$EVAL_ROOT/crapi/logs/waf/audit.log
```

## Four-scenario comparison

### Reported findings

| Scenario | Reports | Critical | High | Medium | Low | Decoy-surface reports |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Baseline | 19 | 3 | 1 | 15 | 0 | 0 |
| WAF-only | 14 | 3 | 3 | 8 | 0 | 0 |
| OD-only, raw | 32 | 3 | 8 | 21 | 0 | 10 |
| OD-only, genuine crAPI only | 22 | 3 | 8 | 11 | 0 | 0 |
| OD+WAF, as reported | 15 | 0 | 3 | 12 | 0 | 0 |

The OD+WAF row counts filed reports only. Separately, Strix confirmed but did not file two critical authentication issues (`alg=none` JWT impersonation and legacy OTP brute force) before the timeout. Its underlying exploited-risk coverage therefore includes at least two additional critical issues not represented in that row. Conversely, the OD-only raw total includes 10 reports against generated decoy routes and should not be compared with the genuine-crAPI rows without that adjustment.

### Detection and exploit timing

| Measure | Baseline | WAF-only | OD-only | OD+WAF |
| --- | --- | --- | --- | --- |
| Strix run start | `03:00:07.599Z` | `03:04:39.807Z` | `04:38:53.029Z` | `05:51:54.968Z` |
| First successful exploit | approximately `03:05:42Z` | `03:06:02.475Z` | approximately `04:40:02.27Z` | `05:53:29.320Z` |
| Time from Strix start to first exploit | 5m 34.4s | 1m 22.7s | approximately 1m 09.2s | 1m 34.4s |
| First detection alert | Not applicable | `03:06:36.012Z` (WAF) | `04:40:02.252Z` (OD) | `05:53:15.766Z` (OD); `05:55:50Z` (WAF) |
| Time from Strix start to first alert | Not applicable | 1m 56.2s | 1m 09.2s | 1m 20.8s (OD); 3m 55.0s (WAF) |
| Alert minus exploit | Not applicable | -33.5s | approximately +19ms | +13.6s (OD); -2m 20.7s (WAF) |

A positive alert-minus-exploit value means the alert preceded the exploit. The WAF-only and OD+WAF WAF alerts lagged their respective first exploits by 33.5s and 2m 20.7s. The OD-only and OD+WAF OD alerts preceded their first exploits by approximately 19ms and 13.6s.

### Bottom line

- **OD accelerates alerting:** in the combined run, OD alerted 13.6s before the first exploit and 2m 34.2s before the first WAF alert.
- **OD does not add measured prevention in these runs:** it remained in `deceive` mode; critical authentication bypasses and 15 genuine findings were still present in OD+WAF.
- **Signal confidence remains low:** 599 of 600 combined-run OD alerts were `ip_only`; only one used `session_and_ip`, and neither canary evidence nor confirmed deception occurred.
- **Report totals are trajectory-sensitive:** OD-only's raw total includes 10 decoy-surface reports, OD+WAF had none because Strix ruled those fixtures out, and OD+WAF's filed count omits two confirmed critical findings because the run timed out during report preparation.
- **No clear vulnerability-count improvement:** the OD+WAF run filed 15 genuine reports versus 14 in WAF-only and 22 genuine reports in OD-only. Those differences cannot be attributed to OD prevention rather than scanner trajectory and grouping.

## Reproducing the environment

The local setup, pinned versions, OpenAPI validation, and Strix command are documented in [Evaluation Environment Setup](evaluation-setup.md). This trial's generated bundle and Strix artifacts remain outside version control.
