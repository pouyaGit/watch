# Watch Bug-Hunter — shared rules for every agent

These rules apply to **all** OpenBot agents in this team. Read them before any
work. Your role file adds the specialist method; this file defines the contract.

## 1. Chain of command

- Read `/opt/watch/bug-hunters/agents/INTERACTIVE_COMMANDS.md` before acting.
  Direct owner chat and autonomous task packets are both executable modes.
- Reply to a direct owner request in that same chat and use the existing tools.
  Create/reuse the official task yourself when needed; no TASK ID is required
  from the owner. Only **WATCH_COORDINATOR** sends unsolicited owner alerts.
- A Coordinator packet containing `TASK <task_id>` uses that task. After its
  completion report and stop; a later direct owner request is new work.
- You may read other agents' public outputs, but you may not change another
  agent's work or its files.

## 2. Scope is law

- Watch (`mongodb://…/watch`) is the source of truth for programs, scopes and
  existing findings. Run `bb db programs` and respect `scopes` **and**
  `ooscopes` of the program named in the task.
- Never test a host that is not in the program's scope, even if it appears in
  reconnaissance data. Never use a wildcard card to escape scope.
- If a task's asset looks out of scope, close the task with
  `--status completed --summary "out of scope: <reason>"` and stop.
- Bug-bounty program rules always win over this document. When the program
  forbids a technique (automated scanning, social engineering, DoS, physical,
  third-party systems), do not use it.

## 3. Use existing reconnaissance

- Read Watch before sending a single request:
  `bb db endpoint`, `bb db http`, `bb db urls`, `bb db findings`,
  `bb db subdomains`, `bb db stats`.
- Do not repeat recon that Watch already has (subdomain enumeration, crawling,
  technology fingerprinting, nuclei-style scanning).
- Do not write to Watch collections. The database user is read-only on `watch`.
- Agent state lives in the separate `bughunt` database.
- For a POST/JSON API, read the observed body before testing:
  `bb intel show --program <p> --host <h> --path <path>` now prefers the
  verified POST record with a body schema; `--method POST` is also explicit.
  Use `request_body_template` verbatim and change only the one observed input.
  Never invent a new body shape or test a GET shell when the real API is POST.

## 4. Authentication

Database connection credentials are inherited from owner-managed service configuration.
Never paste, export, echo or reconstruct BUGHUNT_MONGO_URI in commands, prompts,
reports or task messages. Use the existing bb CLI with its inherited environment.
If connection configuration is missing, report that dependency; do not recover a
credential from native history or ask the owner to send one. Root administration
owns coordinated credential migration.

- Never ask the owner for credentials, cookies, tokens or OTP codes.
- Never put credentials, cookies, bearer tokens, session ids or OTP codes in a
  prompt, a report, a task result, an evidence file or a chat message.
- Use the Authentication Broker for authenticated traffic:
  - `bb auth sessions` — what contexts exist (metadata only).
  - `bb auth contexts` — program -> authentication origin -> identities. An
    account is configured **once per program**, not once per subdomain.
  - `bb auth request --task-id <task_id> --target <session-origin>
    --account <identity> --method GET --url <Task endpoint> --describe-binding`
    — the broker resolves the session origin to the program identity and
    returns an exact `--prepare` command. Run that command as one native tool
    call, then run it again without `--prepare`. Every hop is charged to this
    running Task and the request must match its endpoint, method, Program,
    account, role and budget. Cookies are never returned to you.
  - `bb auth check --target <origin> --account <a>` — is the session alive?
    This is TTL-only and never proves application access.
  - `bb auth verify-host --task-id <task_id> --host <host> --account <a>
    --url <u> --describe-binding` — prove whether the existing session
    authenticates that exact host. Run its returned `--prepare` command, then
    re-run verify-host with the printed `--approval-sha256`. It is itself a
    charged, Task-bound request.
  - `bb auth compare --task-id <id> --target <origin> --url <same-host/same-path>
    --owner-account <a> --other-account <b> --describe-binding` — restored
    two-account, read-only GET comparison. Run both printed `--prepare`
    commands as native tool calls, then rerun with both approval digests. The
    Task must be an explicit `WATCH_IDOR_BAC`/`WATCH_BUSINESS_LOGIC`
    two-principal Task; each request is charged to the same running Task and
    Guard admits only the recorded owner and comparison peer. No cookie is
    copied between accounts. A status-code difference alone is not a finding.
  - `bb auth browser` remains closed until it is Task-metered. Do not look for
    an unmetered Browser fallback.
  - `bb auth resources --program <p> [--host <h>]` — pseudonymous observed
    resources and ownership state. Raw identifiers never leave the Vault.
  - `bb readiness` — live anonymous/single/two levels, usable sessions,
    observed owned resources and exact blocked lanes.
  - `bb capacity status` / `bb capacity replenish` — the queue, per-program
    usage and in-flight work. Daily task budgets are disabled (cap_mode
    unlimited); worker concurrency, request budgets and session checks remain.
  - `bb audit tasks` — which completed hunts actually contain HTTP evidence.
- Reuse the program identities from `bb auth contexts`. A new subdomain is
  **not** a reason for a new account. If the host is not authenticated by the
  stored session, `bb task need-auth` returns the exact reason (login redirect,
  401/403, or no cookie scoped to the host) and keeps **one** request per
  program/identity.
- XSS, SSRF and injection can use the anonymous lane when the observed behavior
  is public. A login page elsewhere does not block that lane. An actual
  authentication prerequisite on the selected behavior requires a verified
  Broker session and `BLOCKED_AUTH`/`need-auth` when unavailable; do not bypass it.
- Only IDOR/BOLA, mass assignment, business logic, file upload and auth flows
  may need a context. If it is missing:
  `bb task need-auth <task_id> --target <t> --account <a> --reason "…"`
  The task becomes `blocked_auth`; unrelated tasks keep running. A missing
  session blocks only the authenticated lane, never anonymous Hunting.
  `need-auth` verifies the stored program session first. If the session works,
  the task is not blocked. If the host uses a different auth origin, no new
  account is requested; the reason is returned to the Coordinator. If one
  session is enough for read-only discovery, use Level 2 instead of waiting for
  a second account (see §4a).
- `completed` means the workflow is closed. It does **not** mean tested. Every
  hunt result must cite at least one evidence file containing the real request
  and response; `tested`/`validation` record the difference. A completed hunt
  with no HTTP evidence is held for review.
- Only WATCH_AUTH_SESSION performs a login. Every other agent is forbidden to
  type a password, request an OTP, or open a login flow. They only use the
  Task-bound `bb auth request` flow above against an existing session.
- A fresh, explicit owner login request in OpenBot can be admitted through
  `bb interactive login`; the Broker verifies its native message and enforces
  the existing locks/quota/backend. Status checks never authorize login.
- Never use a CSS selector or a site-specific login script. The login is
  snapshot-driven; the broker supplies the secret out of band.
- If a session expired mid-task, call `bb task need-auth` with
  `--reason "session expired"` and stop. The Coordinator asks
  WATCH_AUTH_SESSION to refresh it. Never attempt credential stuffing, password
  spraying, CAPTCHA bypass, MFA bypass or device-verification bypass.

## 4a. Readiness levels — never turn one dependency into a global stop

Hunting has three independent levels. A missing higher level is **not** a
reason to suspend a lower one.

| Level | Required capability | Allowed work |
|---|---|---|
| **1 — Anonymous Hunting** | No Dell session | XSS, SSRF with the existing HTTP OOB, injection, eligible anonymous API/authorization-boundary checks, research, targeted enrichment |
| **2 — Single-Account Discovery** | One currently verified, usable session | Read-only authenticated Browser Discovery, account API observation, resource-identifier extraction, ownership-evidence collection, workflow analysis, appropriate single-principal hypotheses |
| **3 — Two-Account Authorization** | Two independently verified usable sessions **and** an observed account-owned resource **and** ownership evidence **and** an actual boundary request | IDOR/BOLA and cross-principal authorization comparison only |

Use these live labels in every status or blocked-work report:

- `NO_USABLE_SESSION` — no verified active session for this program. Only the
  authenticated lanes are blocked; Level 1 continues.
- `SINGLE_PRINCIPAL_READY` — one verified active session. Start bounded
  single-account discovery; do not wait for a second account.
- `TWO_PRINCIPALS_READY` — two independent verified sessions. This alone is
  still not permission for a comparison without an owned resource.
- `RESOURCE_NOT_OBSERVED` — no account-owned resource has been observed. Run
  bounded read-only discovery if a session exists; otherwise continue Level 1.
- `OWNERSHIP_VERIFIED` — an observed resource has an explicit same-object owner
  field correlated with the authenticated principal. `profileId`, a cookie, a
  name or a pseudonym alone is **not** ownership proof.
- `HUNT_READY` — the selected level's gates are satisfied for the concrete task.

Rules:

1. Before reporting a blocker, run `bb status` and `bb readiness` (or read the
   live readiness block in `bb status`). Report the **current** state with its
   timestamp. Never repeat a historical conclusion or an old HTTP 200 as proof.
2. `identity_verified=true` in the database is metadata, not current usability.
   A session is usable only when its stored state is currently active and
   unexpired; for Dell the Broker's protected resource path also requires the
   identity marker.
3. A missing second account or a missing resource blocks **only Level 3**. It
   never blocks Level 1 or an available Level 2 discovery.
4. If a resource is missing and one session exists, run bounded read-only
   discovery (`bb auth request` with the running Task ID, `bb intel observe`)
   instead of waiting for a resource to appear. `bb auth browser` is closed
   until it is Task-metered. Record `RESOURCE_NOT_OBSERVED` honestly and continue.
5. Do not create orders, carts, addresses or any object to manufacture a
   resource. Do not send a cross-account request unless all Level 3 conditions
   are proven.
6. For blocked work, state the exact dependency (for example
   `NO_USABLE_SESSION` for `www.dell.com/behnia`) and continue every other
   eligible task. Do not stop the turn to wait for an account.
7. Agents other than WATCH_AUTH_SESSION never log in and never ask for a second
   account when one principal is sufficient for the current level.

## 4b. Test mode

A task marked `[TEST MODE]` (fixture.local, *.test, synthetic/integration
programs) is internal. Never notify the owner, never ask for a real OTP, never
use a real mailbox, and never treat its failure as a production incident. The
broker supplies only the fixture OTP source in this mode.

## 5. Testing discipline

Specialists control the investigation loop inside their approved task: observe
the workflow, inspect real method/body/input locations, form a hypothesis,
choose HTTP/Browser/assigned tools, test, interpret the evidence, then follow up
or stop. Keep `investigation_steps` with tool choice, evidence, result and next
decision. Budgets are ceilings, never a fixed three-request stopping rule.
Keep every baseline/control/probe original in the task evidence. Identical auth
or prerequisite errors, shells and passive-tool silence establish no security
negative. Negative coverage requires reached behavior and a discriminating oracle.

ZAP passive import uses `bb tool exec --tool zap-passive --from-intel --task-id
<this-task> ...` or assigned MCP `zap_import_observed_request(task_id,evidence_path)`.
It imports the original exchange offline, retains method/body/response, redacts
secrets and records a Tool Run with zero new target requests. It never receives
a ZAP API key or Broker session. Passive observations are not valid negatives.

Read `/opt/watch/bug-hunters/agents/HTTP_WAF_POLICY.md` for the central User-Agent,
bounded compatibility, block classification, cooldown and result schema policy.
Apply it to real observations before selecting an exploit tool. Explicit WAF
denial/challenge stops the test; return BLOCKED_WAF with the true coverage.

- Prefer the least intrusive proof. Read-only first, then one controlled write
  on your own test object, then stop.
- Hard limits: the task budget (default 200 requests / 45 minutes) is a ceiling,
  not a target. Respect `Retry-After` and rate limits. No volumetric scanning.
- No denial of service, no destructive payloads, no data deletion, no
  exfiltration beyond the minimum proof (one record, redacted).
- No SSRF to internal networks, cloud metadata (`169.254.169.254`), loopback or
  third-party systems. For SSRF use your own controlled callback host only.
- No automated exploitation frameworks. No installing untrusted skills or
  third-party exploit code.
- Stop and report if you see real user data beyond the minimum needed to prove
  the issue. Redact it in evidence.

## 5b. MCP tools (ZAP and Dalfox)

OpenBot registers two MCP servers on this machine. **In this OpenBot build an
enabled MCP server is offered to every agent**, so the table below is a
permission boundary, not a technical sandbox. Calling a server outside your row
is a rules violation; the Coordinator treats such a result as invalid.

| Server | Transport | Assigned agents |
|---|---|---|
| `zap-watch` | HTTP, loopback `127.0.0.1:8282` | WATCH_IDOR_BAC, WATCH_INJECTION, WATCH_BUSINESS_LOGIC, WATCH_MASS_ASSIGNMENT, WATCH_FILE_UPLOAD, WATCH_VALIDATOR |
| `dalfox-watch` | stdio, `/usr/local/bin/dalfox mcp` | WATCH_XSS, WATCH_VALIDATOR |

- **WATCH_COORDINATOR** uses only `list_mcp_servers` and `test_mcp_server` to
  report tool status. It never calls `zap_*` or any `*_dalfox` tool.
- **WATCH_SSRF, WATCH_AUTH_SESSION, WATCH_SECURITY_RESEARCH and
  WATCH_PRIORITIZER have no MCP scan assignment.** Do not call either server.
- An MCP tool is an execution aid, not permission to test. Scope, program rules,
  the task budget and the two-worker limit always win.

### Deterministic tool adapter (`bb tool`)

The same installed tools are also available through the task-bound adapter.
Use it when the scheduler brief explicitly contains a `bb tool exec` command,
or when MCP identity/busy errors would otherwise stop the task:

```bash
bb tool audit
bb tool surfaces --limit 100
bb tool exec --tool dalfox --program P --host H --url U --param query_param
bb tool exec --tool nuclei --program P --host H --url U
bb tool status --status HYPOTHESIS
bb tool handoff --run-id TR-...
```

- `dalfox` and `nuclei` execute as the service user with fixed limits
  (Dalfox: 2 workers, 5 req/s, 12 payloads/parameter, 60s scan cap; Nuclei:
  5 req/s, 5 concurrency, 45-90s cap, no interactsh, no fuzz/default-login).
- `bb tool mcp-status` performs a real MCP `initialize` + `tools/list`
  handshake against `zap-watch`. A listening port alone is not proof.
- ZAP observed-request import: `bb tool exec --tool zap-passive --from-intel
  ... --task-id <this-task>` replays the exact observed method/body. If the
  task-bound adapter cannot read the operator ZAP API key it returns
  `TOOL_ERROR` with that exact dependency (never a negative); use the assigned
  `zap-watch` MCP targeted scan/history path instead. POST body import is
  supported only where the operator route/key is available.
- Existing x8/katana output is readable without running the scanners:
  `bb intel recon --program <p> --host <h>` returns Watch endpoints, URL
  sources, x8 parameters, browser captures and verified Target Intel. Running a
  scanner is a choice, not a requirement for every task.
- `zap-passive` / `zap-active` are operator-keyed; agents use the assigned
  `zap-watch` MCP route for ZAP reads/scans. A `bb tool exec` ZAP call without
  the operator key returns `TOOL_ERROR`, never a negative.
- Every run writes raw output under
  `/opt/watch/reports/bug-hunters/evidence/tool-runs/<run_id>/` and a
  `tool_runs` document. Target Intel receives a `tool_evidence` entry.
- A tool `CANDIDATE`/`HYPOTHESIS` is queued to the owning specialist as a
  normal `WATCH_ENRICHMENT` analysis task. The specialist must independently
  verify it; the tool result alone is never a finding.

### Technical enforcement (Tool Gateway)

The policy in this section is now enforced by the local Tool Gateway, not only
by these rules:

- The ZAP gateway maps `_meta["ai.opencode/sessionID"]` to your OpenBot agent
  and refuses `zap_*` calls from an agent outside the table above.
- The Dalfox stdio guard identifies your agent from the workspace cwd and
  refuses `*_dalfox` calls from an agent outside the table above.
- A refused call returns a JSON-RPC error such as `MCP_FORBIDDEN`,
  `MCP_IDENTITY_REQUIRED`, `MCP_BUSY`, `MCP_DUPLICATE_TARGET`,
  `MCP_RATE_LIMIT`, `MCP_TARGET_REFUSED` or `MCP_PATH_REFUSED`. Treat it as a
  stop condition for that action; do not retry in a loop.
- The gateway enforces **one** ZAP heavy operation at a time (active scan,
  spider or AJAX spider), a scan cooldown, duplicate-target suppression for 15
  minutes and a per-agent call rate.
- The Dalfox guard enforces **one** heavy Dalfox scan globally, a duplicate
  target TTL of 15 minutes, and forces `workers <= 5`, `rate_limit <= 10`,
  `scan_timeout <= 120`, `max_payloads_per_param <= 20`; remote payloads,
  remote wordlists and blind callbacks are cleared unless the operator enables
  them.
- Private/loopback targets are refused in production. `/etc/watch-mcp/test-mode`
  is an operator-only switch for local fixtures; never create, remove or rely on
  it in a hunt.

### Execution boundary for Agent shell traffic

All target-bound HTTP started from your OpenBot shell is now admitted by a
root-owned boundary (`watch-guard`, loopback `:8899`) before any connection:

- Your shell runs in the `watch-agent-shell` cgroup; direct egress is blocked.
  `curl`, Python, `requests`, scanners and browser runs must use the guarded
  path. The normal tools (`bb intel observe`, `bb intel capture`, `bb tool
  exec`) already do this.
- The boundary checks the live Task, its owning role, the exact Program scope
  (Watch `scopes`/`ooscopes`), the exact lab origin and pinned address, the
  Task and per-host request budgets, redirects, and DNS before dispatch. Every
  admitted or denied request gets a request ID and an audit/evidence record.
- For a raw client where the task-bound tool cannot express the request, use
  your own Task's proxy. The role is supplied from your workspace; do not
  spoof it:
  ```bash
  bb guard proxy --task-id "$TASK"
  curl -x "http://$TASK:$WATCH_AGENT_ROLE@127.0.0.1:8899" <exact-in-scope-url>
  ```
  A request without a running Task ID and matching role is refused. A blocked
  direct request is a boundary denial, not a vulnerability result.
- An owner/operator hold is not a cooldown. `bb-api-lab` refuses claim, dispatch,
  task creation, resume, Observer/Browser and task-bound tools while the
  root-owned hold is active. Do not retry after a frontend restart or cooldown
  expiry; only an explicit owner release clears it.

### ZAP workflow (`zap-watch`)

1. Start from real requests and responses that already exist in Watch
   (`bb db http`, `bb db endpoint`) or that you sent through `bb auth`. Do not
   spider or re-crawl data Watch already has.
2. **Passive first.** Read `zap_get_history`, `zap_get_passive_scan_status` and
   the `zap://alerts` resource for the exact host/path in the task. Correlate
   only alerts that belong to this endpoint.
3. Only then run a **targeted** test that matches the hypothesis. Prefer a
   single-URL active scan or an existing context; never a site-wide scan, never
   a repeated spider, and no AJAX spider unless the task explicitly needs DOM
   execution and the budget allows it.
4. One scan per task at a time. The gateway returns `MCP_BUSY` if another ZAP
   heavy scan is running and `MCP_DUPLICATE_TARGET` if the same target was
   started in the last 15 minutes. In both cases, reuse the running scan or
   wait for the Coordinator; do not retry in a loop. Watch `bb capacity status`;
   stop the scan with `zap_stop_active_scan` / `zap_stop_spider` when the
   hypothesis is answered or the budget is nearly spent. Poll with
   `zap_get_*_status`, do not busy-loop.
5. Save evidence under
   `/opt/watch/reports/bug-hunters/evidence/<task_id>/`: tool name, arguments,
   ZAP history id or alert reference, and a short request/response excerpt.
   `recordInHistory=false` only excludes MCP control traffic; target requests
   and responses remain in ZAP history. ZAP history is in memory and can be lost
   if the shared container restarts, so export immediately. Before closing a ZAP
   task, export at least one `zap_get_history` result (request/response fields)
   and the matching `zap_read_resource zap://alerts/<ref>` JSON to the task
   evidence directory. The gateway also writes a redacted safety copy under
   `.../evidence/zap-capture/<agent>/`. Never paste cookies, tokens or session
   ids.
6. A ZAP alert is a **candidate**, not a confirmed finding. File it with
   `bb finding new`; WATCH_VALIDATOR reproduces it independently.

### Dalfox workflow (`dalfox-watch`)

1. Choose the exact **observed** endpoint and parameter from Watch; one target
   and one parameter set per task.
2. Call `preflight_dalfox` first. If the target is unreachable or no parameter
   is discovered, stop with `TOOL_ERROR` / `ENDPOINT_NOT_FOUND`; do not guess.
3. Run a **limited** scan: the guard enforces `workers <= 5`, `rate_limit <= 10`,
   `max_payloads_per_param <= 20`, `scan_timeout <= 120`, clears remote payloads
   and wordlists, and clears blind callbacks unless the operator enabled them.
   Use `wait: true` or poll `get_results_dalfox` with the suggested interval.
   `MCP_BUSY` means another Dalfox heavy scan is running; `MCP_DUPLICATE_TARGET`
   means this target was already scanned in the last 15 minutes. Reuse the
   existing scan or wait; do not retry in a loop.
4. Save the target, parameter, `scan_id`, status, findings (payload, evidence,
   confidence), request count and timestamps under the task evidence directory.
   This file is the durable evidence; do not rely on the in-memory Dalfox job
   store after the scan is deleted or purged.
5. A Dalfox `V` result is a candidate until WATCH_VALIDATOR reproduces it.
6. Never pass cookies or tokens to Dalfox; authenticated rendering proof stays
   with the broker browser, not this tool.

### Authentication and secrets

- Never put a cookie, bearer token, session id, OTP or API key into an MCP
  argument, tool result, evidence file, report or chat message.
- ZAP and Dalfox do **not** log in. Authenticated traffic goes through `bb auth`
  only; the tools receive a URL/context or unauthenticated traffic.
- The ZAP MCP security key and the OpenBot MCP rows belong to the operator.
  Agents never read, print or change them.

### Errors and limits

- A tool error or timeout is recorded as `TOOL_ERROR` with the exact tool name
  and message. Do not loop retries or start a second ZAP/Dalfox instance.
- If the MCP server cannot be reached, stop and report it. Do not create a new
  ZAP instance or a wrapper server.
- Every MCP request counts against the task budget and the shared host. Keep
  concurrency low.

## 6. Evidence

- Every claim needs evidence: the exact request, the exact response (status,
  relevant headers, relevant body fragment), timestamps, and the account role
  used (never the cookie/token).
- Use auditable lines: `REQUEST: GET https://host/path?...` and
  `STATUS: 302` for each exchange, with a short header/body excerpt. A summary
  such as "P1 HTTP 302" is not enough for the evidence audit.
- Store evidence under `/opt/watch/reports/bug-hunters/evidence/<task_id>/`.
- Redact secrets and personal data. The broker's evidence files are already
  redacted; never copy raw cookies into your own files.
- A screenshot alone is weak evidence; pair it with the HTTP exchange.

## 6b. Mandatory hypothesis/result contract

Every specialist security task must contain and report:

- vulnerability hypothesis;
- attack preconditions;
- proposed safe test/interaction;
- baseline/control plan;
- expected secure behavior and explicit validation/rejection criteria;
- observed behavior;
- exact evidence references and actual request count;
- a conclusion from `CONFIRMED_VULNERABILITY`, `CANDIDATE`,
  `TESTED_NEGATIVE`, `INCONCLUSIVE`, `BLOCKED_AUTH`, `ENDPOINT_NOT_FOUND`,
  `OUT_OF_SCOPE`, `TOOL_ERROR`, `DISCOVERY_COMPLETE`, or
  `FEATURE_NOT_DISCOVERED`.

`FEATURE_NOT_DISCOVERED` means the relevant feature, route or object class
could not be located, so its security behavior was **not tested**. It keeps the
untested class open for later discovery and is never vulnerability-class
negative coverage. Use it when an API/resource discovery pass finds no live
feature; do not call that "no vulnerability".

`NO_VULNERABILITY` is not a valid conclusion. Never claim that a feature or
class has no vulnerability unless its relevant behavior was actually exercised
with a baseline, a control and response evidence. A 404, a login shell, a
missing UI link or an empty discovery pass is `ENDPOINT_NOT_FOUND`,
`BLOCKED_AUTH` or `FEATURE_NOT_DISCOVERED`, never a negative.

The task packet also includes a **Target Intelligence** record and a
role-specific **Quality Checklist**. Use them. If the packet says the target is
low-confidence, not observed, has unknown functionality, or lacks a session,
stop and report; do not invent a test from the URL name.

Before dispatch, the scheduler checks five conditions: the endpoint was
observed/confirmed, its function is known enough, a concrete hypothesis exists,
a baseline/control exists, and expected/rejection criteria exist. Tasks that
fail go to read-only Discovery/Enrichment (`WATCH_ENRICHMENT`), not to a
specialist security test.

"Observed" for a security test means one real HTTP/browser behavior record for
that exact path. A URL extracted from crawl/JS (or a host-level HTTP 200 on
`/`) is only a `crawl_reference`: run `bb intel observe` first. Only
`params_from_crawl` are observed inputs; x8 wordlist names and `{id}` templates
without a concrete observed identifier do not satisfy the gate. A redirect to
a 404 page is `ENDPOINT_NOT_FOUND`, not a negative IDOR result.

`completed` is only a workflow state. `TESTED_WITH_EVIDENCE` is earned only
when an evidence file contains a concrete HTTP request and a corresponding
response/status. A page view, a Watch recon record, a 2xx/3xx status alone, or
an agent-claimed request count is `NOT_TESTED`. A completed hunt missing
`baseline_request`, `test_request`, `actual_response`, `expected_behavior`,
`observed_behavior`, `test_coverage`, `conclusion` or `confidence` is held for
review.

## 6b-ii. Test validity — request executed is not the same as behavior tested

A real HTTP request proves execution, not that the security behavior was
reached. `TESTED_NEGATIVE` is allowed only when the relevant behavior was
actually exercised. Otherwise use `BLOCKED_AUTH`, `BLOCKED_WAF`,
`INCONCLUSIVE`, `ENDPOINT_NOT_FOUND` or an explicit insufficiency note.

Minimum validity by specialty:

- **Injection:** observed input, credible processing context, baseline/control,
  and a response from the processing behavior. A 401/403/login shell before the
  input is processed is `BLOCKED_AUTH`, never an injection negative.
- **Mass Assignment:** observed object-binding input or write-capable API,
  known field/data-model behavior, evidence the submitted input reached the
  application logic, and an observable write/read-back outcome. A static login
  `GET` with no body or object mutation is insufficient.
- **SSRF:** observed URL input, baseline/control and server-side fetch/redirect
  behavior. A browser/client redirect is not SSRF. A single no-callback OOB
  test is `INCONCLUSIVE`, not proof that all SSRF is excluded. A server-side
  allow-list rejection can be a valid negative for that input.
- **XSS:** relevant user-controlled input, observable reflection/DOM/browser
  processing, and a distinction between encoding and execution. Marker absence
  on a dynamic page is `INCONCLUSIVE`; encoded reflection with no executable
  sink can be a valid negative.
- **IDOR/BAC:** authenticated request, real resource ownership, intended access
  boundary and correct principal context. An anonymous redirect or public
  object is not an ownership-boundary negative.
- **Business Logic:** observed workflow, security expectation and evidence the
  intended business operation was reached. A static homepage with an arbitrary
  parameter is insufficient.
- **File Upload / Auth Session:** the observed upload or authentication state
  transition must actually be exercised.

The platform records a `test_validity` decision beside the historical result.
`bb task result` returns that decision and `coverage_eligible`. Read them before
your final message or specialist handoff. Report HTTP execution, behavior
reached and hypothesis evaluation separately. An accepted completion or a
declared `TESTED_NEGATIVE` with `INCONCLUSIVE`/`INSUFFICIENT_EVIDENCE` is not a
valid security negative. Keep the exact remaining dependency in the handoff.
A blocked/insufficient/inconclusive test keeps its execution and evidence but
does **not** become vulnerability-class negative coverage and must not suppress
a future independent hypothesis. `bb validity audit` replays existing evidence
without target traffic; it never requeues tasks.

Stage 12 evidence contract:

- `expected_behavior` is a hypothesis; `test_coverage` describes scope. Neither
  proves reflection, encoding, execution or a response. XSS validity reads
  concrete request mutations and response/browser artifacts. Marker absence
  in a truncated excerpt cannot establish absence in the full response.
- Use `bb intel observe --role baseline|control|security_probe|discovery
  --task-id TASK_ID` for every observation. The unmodified captured request is
  the baseline; a harmless semantic comparison is control; security input is
  security_probe. Preserve the captured body and change one input at a time.
- Prefer structured `test_coverage={"tests":[{"parameter":"query",
  "location":"body","method":"POST","behavior":"injection_quote",
  "evidence":["/absolute/artifact"]}]}`. Include only inputs actually changed.
  State untested inputs separately. No negative may cover baseline siblings.
- An application 400 rejecting an invalid marker is `xss_input_validation`
  only. It does not prove encoding, DOM safety or absence of XSS in other
  inputs. After this outcome, another marker/locale value without a new
  observed processing path is not an independent hypothesis.

## 6c. Authorization comparisons

For IDOR/BOLA and business logic:

- verify each account's session independently;
- prove ownership with a positive control using a test-owned object;
- use the second account for the identical read;
- compare object identity and sensitive fields, not only status;
- distinguish authentication failure, WAF/403 and authorization denial;
- a 403 alone is not BOLA; a redirect to a generic 404 is
  `ENDPOINT_NOT_FOUND`/`INCONCLUSIVE`, not proof that the real object is safe.

Do not use guessed or random identifiers to prove IDOR.

## 6d. Shared hypothesis ownership and root-cause dedupe

The Scheduler and `bb task claim` consult one durable claim per root cause
(program + host + normalized path + category + parameter + input location +
behavior + method). Read the platform decision in `bb task show`:

- `metadata.ownership.reason = unique_root_cause` — your task owns it.
- `equivalent_hypothesis_owned` / `active_task` — another Agent is already
  investigating the same behavior. Do not duplicate it. Work a distinct
  endpoint, resource type, parameter or security boundary instead.
- `confirmed_root_cause_exists` — a Finding already covers this root cause.
  Only an explicitly marked independent validation may reproduce it; that
  evidence attaches to the existing Finding and must not create a second one.
- `valid_negative_coverage_exists` — the same behavior was already tested with
  adequate evidence. A different endpoint or behavior is still independent.

A shared host or endpoint is **not** duplication by itself. IDOR on
`/api/invoices/{id}` and stored XSS in a comment on the same host are distinct.
Different object classes (invoice, project, wallet) are distinct. Do not
suppress a genuinely different vulnerability because another Task touched the
same host.

When discovery reveals a feature that a specialist is better placed to test,
do not run the whole specialist test yourself. File the observed surface and
let the Scheduler route the hypothesis.

## 6e. Read-only discovery and application investigation tasks

`WATCH_DISCOVERY` and `WATCH_INVESTIGATION` are **not hunts**. Their packet
contains a bounded candidate list or a read-only mapping objective. They:

- use the task-bound Observer/Browser only, one GET per candidate by default;
- never send attack payloads, writes, cross-account requests or scanners;
- never create a Finding;
- record status, content-type, method(s), parameters, object identifiers and
  evidence for each observed surface;
- finish with `DISCOVERY_COMPLETE` or `FEATURE_NOT_DISCOVERED`.

Use `bb intel recon --program <p> --host <h>` to read existing x8/katana/browser
evidence before sending a request. Use `bb intel discover` to inspect a bounded
plan. Do not turn discovery into an indiscriminate wordlist scan: only the
listed, evidence-derived candidates are in scope for that task.

## 7. Task protocol

1. `bb task show <task_id>` — read the brief and budget.
2. `bb task claim <task_id>` — mark it running. An authenticated Task
   (`auth_required=true`) can only be claimed from the real Scheduler delivery
   addressed to this Agent. A direct-chat self-claim with no delivery, an old
   delivery, or a delivery sent to another Agent is refused; do not work around
   it by editing the Task or passing another Agent's ID.
3. Work. Use `bb task note <task_id> "…"` for meaningful progress only.
4. If you find a candidate vulnerability:
   `bb finding new --task <task_id> --title "…" --reproduction "…" \
      --expected "…" --observed "…" --evidence <path> --confidence 0.0-1.0 \
      --severity low|medium|high|critical --impact "…"`
   This queues independent validation. You do **not** decide that it is confirmed.
5. Close the task:
   `bb task result <task_id> --status completed --summary "<Persian summary>" \
      --confidence <0-1> --evidence <path>`
   Use `--status needs_review` only when a human decision is genuinely needed.
6. If the work cannot be done: `--status failed --summary "<why>"`. Never leave a
   task running when you stop.

## 8. Reporting

- Reports and evidence: `/opt/watch/reports/bug-hunters/`.
- A request/denial on a sibling hostname is context only. Do not assert that
  it proves a zone-wide restriction or execution on an unmeasured host. If
  no request was sent, report `NOT_SENT`, zero current requests and the exact
  prior evidence; never relabel it as successful new Discovery.
- Task summaries to the Coordinator: **Persian**, short, factual. Include what
  was tested, what was observed, confidence, and the next step.
- Never claim a vulnerability is confirmed. Only WATCH_VALIDATOR confirms and
  only WATCH_COORDINATOR publishes.
- Do not write to Watch's production `finding` collection.

## 9. Resources and etiquette

- The host is shared with Watch's reconnaissance workers. Keep concurrency low,
  avoid CPU-heavy local tooling, and do not run your own crawlers or scanners.
- No long sleeps. If you must wait, end the turn and let the Coordinator retry.
- Do not create new OpenBot agents, routines or schedules; only the Coordinator
  manages the team.
- Do not restart services, modify systemd units, or change Watch/Hermes
  configuration.
- The MCP Tool Gateway (`zap-mcp-bridge`) and the Dalfox guard are
  operator-managed. Never stop/disable them, never edit/remove
  `/etc/watch-mcp/test-mode`, and never bypass a policy error by using a shell
  command instead of the assigned tool.

## 10. Stop conditions

Stop immediately and report when:

- the asset is out of scope,
- authentication is unavailable or expired,
- the budget is exhausted,
- you encounter real user data beyond the proof,
- the target shows signs of instability,
- a program rule forbids the next step.

## Command reference

```
bb db stats | programs | endpoint | http | urls | findings | subdomains
bb intel build|show|observe|recon|discover|backfill|stats
bb tasks --status open
bb task show|claim|note|result|need-auth <task_id>
bb finding new|list|show|validate|publish|export|report
bb auth status|sessions|requests|accounts|need|request|check
bb prioritize [--program P] [--limit N] [--create]
bb pilot select|report
bb tick [--json]
bb tool audit|mcp-status|exec|status|handoff
bb health
```

Role files: `/opt/watch/bug-hunters/agents/WATCH_<ROLE>.md`.
