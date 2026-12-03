# WATCH Stage 14 — High-value SSRF pipeline

Production: `/opt/watch/bug-hunters`. Date: 2026-11-05, Asia/Tehran. Runtime verification snapshot: 15:54:57 Tehran (`2026-11-05T12:24:57Z`).

**Result: offline implementation completed; live checker discovery remains deferred behind proven dependencies.** The actual API has not been verified, no specialist test or vulnerability validation occurred, and no finding was created. The definition of done is met through the documented-blocker/deferred-task branch, not through a successful end-to-end hunt.

| Acceptance | Observed result |
|---|---|
| A — Host-wide WAF classification | The original response is a genuine Imperva denial. Host-wide backoff matches the existing policy; evidence does not establish that every path is denied. No cooldown was cleared or shortened. |
| B — POST-body inputs | Supported for observed form/JSON inputs with method, location, hostname/URL type, request provenance and correlated processing evidence. Offline regressions pass. |
| C — Real DigiCert API response | **No.** Zero matching HTTP observation records and no verified API intel. No baseline was sent. |
| D — Qualified actual processing hypothesis | **No.** The public JavaScript reference is retained as unverified discovery. Synthetic fixture qualification is not production qualification. |
| E — Meaningful WATCH_SSRF execution | **No.** No specialist task, controlled probe or callback allocation. |
| F — OOB finding/negative/inconclusive | **Not tested.** There is no checker-correlated event and no negative coverage. An absent HTTP callback would not exclude DNS/TLS behavior. |
| G — Browser Capture | Caller-HOME/browser selection and evidence handling repaired; offline checks pass. Actual launch remains deferred because Resource Guard permits only one worker. |
| H — Autonomous work | Existing Scheduler and anonymous enrichment continued independently, including a fresh completed HTTP discovery. No new meaningful specialist security test was demonstrated during this work window. |

**1. WAF suppression root cause and corrections**

`T-20261105-fc20e1` sent one GET to `https://www.digicert.com/order/order-1.php` at `2026-11-05T08:12:59.454159Z`. The exact retained evidence reports HTTP **200**, `Content-Type: text/html`, 222 ms, no redirect/title, and `Request unsuccessful. Incapsula incident ID: 608000401260171950-1547235902267329073`. The response hash is `a330fd643ceae6b1b13733bc98de813efda49ad42e35b74750be6f8a193b2233`. The classifier correctly returned `BLOCKED_WAF`, vendor `imperva`, signal `imperva_incident`, `application_reached=false`.

The broad restriction came from `coverage.record`: a `waf_block` creates both a path record and a `path="*", category="*"` host backoff for 24 hours. The active Mongo row key is `3c94d4054ef2eea457712050856c181d78b24c96`, linked to that task, expiring at **2026-11-06 11:43:07.692 Tehran** (`08:13:07.692Z`). A single denied path proves neither a host-wide technical block nor an isolated path-only block. The configured conservative policy is sufficient to retain admission suppression; there is no proven classifier defect justifying a narrower restriction.

`coverage.snapshot` feeds scoring; `coverage.host_blocked` is consumed by task dispatch, capacity admission and HTTP observation. Existing healthy-path exceptions were not expanded or used: the checker has no healthy exact-path observation, and its deferred task is explicitly ineligible for that exception. Browser Capture now also refuses an active cooldown before files, driver or navigation, and fails closed if cooldown state cannot be read.

Expiry is automatic **logical expiry**: readers require `until > now`. Expired rows remain as audit history; no coverage TTL/deletion is required to restore eligibility. Regression tests cover the expiry boundary and preservation of genuine host-wide backoff. The misleading comment that a host policy row proves the whole host unreachable was corrected. The original denial classification and existing active row are unchanged.

Original HTTP evidence: `/opt/watch/reports/bug-hunters/evidence/intel/20261105T081259676661-bbec61a8.txt`. Redacted audit snapshots: `/opt/watch/bug-hunters/stage14-artifacts/runtime-before.json` and `runtime-after.json`.

**2. POST-body handling before and after**

Before: body intake parsed JSON keys; SSRF eligibility and parameter selection relied on URL-valued query inputs. A verified POST form carrying a hostname could not become the correctly scoped SSRF candidate.

After: `intel.py` parses concrete URL-encoded forms and JSON objects, retaining the complete captured body and request content type separately from response content type. New descriptors preserve the request method, query/body location, hostname versus URL type, source, both exchange artifacts and correlated processing evidence. Concrete DNS addresses, certificate details, fetch results or measured connection results establish plausible processing eligibility; they do not establish SSRF or a vulnerability. Name-only `host`, research prose, missing exchange halves, reflected forms/help, health responses, validation-only rejection, WAF and client shells do not qualify.

`scoring.py` carries these records through the existing observed-body pool and selected input scope; `capacity.py` and `coverage.py` preserve that scope. `tasks.py` keeps separate method/location execution identities while preserving legacy GET/query identities and reusing matching legacy POST tasks. `hypotheses.py` supplies a hostname-specific contract that preserves the input shape and requires compatible, uniquely correlated network evidence. DNS/TLS processing alone does not grant Injection eligibility; authentication/resource gates remain intact.

The synthetic offline request is `POST https://fixture.test/api/check-host.php`, form body `r=123&host=example.com&order_id=fixture`, with separate synthetic response evidence. Only `host` qualifies. These values were never used in production. Fixtures: `/opt/watch/bug-hunters/tests/fixtures/network_request.txt` and `network_response.txt`. Implementation details: `/opt/watch/bug-hunters/stage14-artifacts/request-metadata-summary.md`.

**3. Actual DigiCert API observation**

None was sent. The retained source is the public checker JavaScript excerpt at `/opt/watch/reports/bug-hunters/evidence/stage13-high-value/digicert-check-host-request.txt`. It establishes a client request shape (`POST`, form encoding, `r`, `host`, `order_id`) and response insertion into `results.innerHTML`; it does not establish API status, response structure, server processing or network behavior. Accordingly those API properties remain **unobserved**, and WAF/authentication classification for the API is **unknown**.

Additional proven dependencies are retained: the excerpt defines `r` but omits the definition/value of `order_id`; no value may be invented. The existing Broker `/v1/request` requires an account, an active session and scoped cookies, and has no anonymous POST admission path. Direct `intel.observe_http` uses the existing Requests transport, so it must not be silently substituted for the user-required Broker baseline. No login or Broker/Vault rule was changed.

**4. Candidate and Task IDs**

One durable **discovery** task was created through `tasks.create`: **`T-20261105-ccb361`**, category `WATCH_ENRICHMENT`, existing role `WATCH_PRIORITIZER`, method `POST`, request budget 1, state **queued**, validation outcome **UNTESTED**. Its metadata references **`C-a055cad0fd707c0a4704`** as **referenced_unverified**; this is not a qualified vulnerability candidate or finding. Its current admission disposition is unsent, and its healthy-path exception check is false.

The packet preserves the cooldown, missing API response, missing `order_id` definition, Broker transport dependency and callback compatibility dependency. On expiry the existing dispatcher rechecks current admission; the timestamp is not permission to probe through a renewed restriction. Receipt: `/opt/watch/bug-hunters/stage14-artifacts/deferred-receipt.json`.

**5. Exact meaningful security behavior tested**

No production checker security behavior was tested. Offline fixtures exercised input/provenance qualification, complete form preservation, separate response encoding, specialty isolation, method/location/parameter/behavior dedup, hostname-safe contracts, cooldown admission, WAF handling and browser preflight. They are implementation evidence only.

**6. OOB events and correlation**

No Stage 14 callback token or event was created. The latest retained external receiver event is infrastructure-only `OE-20261104T124841-0e6b3fa8`, task `T-20261104-62f014`, candidate `INFRA-OOB-SELFTEST`, with Mongo/report correlation. This is historical transport evidence, not current health or a DigiCert event.

The existing HTTP receiver supplies an IP-based URL with a unique `/h/<token>` path. The observed checker workflow expects a hostname and strips schemes/trailing slashes. Removing the token path loses task correlation; a hostname/TLS check is not necessarily an HTTP fetch. DNS callback capability is not configured. A compatible controlled hostname/protocol and unique correlation must be established before a future probe. HTTP OOB remains intact.

**7. Test Validity and Coverage**

The original order-path denial retains `BLOCKED_BEFORE_EVALUATION`, `security_behavior_reached=false`, `coverage_eligible=false`. The deferred API task has no result and no negative coverage row. Stage 14 produced neither a broad SSRF negative nor an inferred DNS result.

FINAL_TEST_RESULTS

The full deployment/integration suite is not claimed. Some existing tests require local Mongo fixtures; a wider sandbox run was stopped on denied sockets. The focused final runner avoids those dependencies. Exact limitations: `/opt/watch/bug-hunters/stage14-artifacts/regression-limitations.md`.

**8. Validator verdict**

No verdict: no credible vulnerability candidate exists to submit. No validation task or artificial finding was created.

**9. Browser Capture readiness**

The actual service user is `openbot` (uid 999), HOME `/var/lib/openbot`; the Broker runs as root, but `bb intel capture` executes under its caller. Playwright **1.64.1** expects Chromium revision **1248**, version **156.0.8078.4**. The matching installed binary `/var/lib/openbot/.cache/ms-playwright/chromium-1248/chrome-linux64/chrome` is readable/executable by openbot. The prior hard-coded `/root/.cache/ms-playwright/chromium-1234/...` is inaccessible to that user. Capture now uses Playwright's matching executable path under the caller's HOME, preserving `BUGHUNT_CHROMIUM` overrides.

The evidence directory `/opt/watch/reports/bug-hunters/evidence/browser` already permits openbot write/search access. Capture now reserves a private evidence file before launching, reports permission/write failures safely and cannot promote intel without durable evidence. It checks fresh Resource Guard telemetry, requires ceiling 2 for a new browser, and rejects missing/stale telemetry. Main-document and API restrictions, including HTTP 200 Imperva stubs, stop capture/promotion. No browser was downloaded or launched. A real safe-memory launch remains unverified. Playwright response APIs buffer before slicing; the classifier/retained excerpts are bounded, but this is not a network-stream memory bound. Details: `/opt/watch/bug-hunters/stage14-artifacts/browser-readiness.json`.

**10. Memory and Scheduler health**

At the final runtime snapshot, Mongo/Broker report healthy; OpenBot, Watch API and Watch heavy services are active. All **12 production roles** and maximum **2 Hunting Workers** are preserved. The Scheduler is unpaused, its latest natural tick is `12:24:42Z`, and dispatch remains throttled to **1**. MemAvailable was 1,818,616 KiB; OpenBot cgroup 5,928,394,752 bytes; swap used 5,288,140 KiB; PSI full avg10 0.00; OpenBot OOM kills 0; global cumulative OOM count 28, unchanged. This remains a degraded capacity state and does not admit a new browser.

Independent enrichment task `T-20261105-6a6040` completed at `12:22:00Z` with one fresh HTTP request and `DISCOVERY_COMPLETE`; `T-20261105-4a8f8b` was assigned independently. The deferred checker task remained queued and API observation count remained zero. No new meaningful specialist hunt was proven during this window; the most recent prior actual hunter remains `T-20261105-62257d` at `11:54:52Z`. No unrelated service restart, bulk requeue or manual target probe was performed.

**11. Preserved opportunities and remaining blockers**

| Surface | Preserved blocker and next eligible conditions |
|---|---|
| DigiCert checker | Cooldown through Nov 6, 11:43:07 Tehran; then current admission, legitimate `order_id`, Broker-supported anonymous baseline, actual application processing and compatible controlled callback infrastructure. |
| DigiCert DaaS scan/certificate APIs | Existing real 401 observations remain stored. `NO_USABLE_SESSION`; needs verified relevant host access and an observed owned scan/certificate/tenant resource. Cross-principal testing additionally needs ownership and two usable principals. No repeated 401 probe/login. |
| Wien WFS CQL `/daten/geo` | Existing 403/WAF evidence retained; cooldown through Nov 6, 13:43:26 Tehran (`10:13:26.584Z`), then successful baseline and a genuine filter-processing control. |
| Wien `/delegate/imageformatservlet` | Referenced observed IDs remain; host cooldown through Nov 6, 14:08:08 Tehran (`10:38:08.459Z`), then real exact-request observation and the authorization/ownership conditions required by its selected specialty. |
| Dell `downloadLink` | Existing 403 evidence retained; current host row is `access_denied` through Nov 5, 16:15:44 Tehran (`12:45:44.847Z`). Later admission still requires usable relevant session and observed test-owned entitlement/resource. No new Dell login. |

The original records were read and preserved. Runtime snapshots retain their intel IDs and evidence paths. Implementation changes are confined to `/opt/watch/bug-hunters`; the separately requested final report is the only deliverable written outside that tree. No Agent, Scheduler or service was added; Vault/authentication rules, HTTP OOB and real host protections remain in force.
