# Watch bug-hunter agent team

Autonomous bug-bounty research on top of **OpenBot** (agent runtime), **Watch**
(reconnaissance source) and **OpenCode** (model provider only).

```
agents/        role instructions (12 roles, shared rules in AGENT_RULES.md)
bughunt/       Python package: queue, findings, scoring, auth broker, Gmail OTP
bin/bb         agent CLI (tasks, Watch reads, findings, auth, reporting)
bin/bb-auth    root-only credential/OAuth administration
bin/bb-monitor session expiry checks and automatic re-login
deploy/        systemd units and installer
tests/         deployment tests and local fixture server
```

## Always-on scheduling

`bb tick` refills the ready queue whenever a valid, deduplicated hypothesis
exists. There is no global or per-program daily task budget and no manual
batch reset. The real limits are two concurrent workers, per-task HTTP/time
budgets, authentication admission and Watch scope/coverage. A systemd timer
runs the same tick every three minutes as a fallback, so operation continues
without an owner command. When hunting work is exhausted, the scheduler stays
in monitoring/research mode and queues a structured research task instead of
fabricating targets.

## Readiness levels (independent lanes)

Hunting no longer waits globally for two Dell sessions and a resource. `bb readiness`
reports three independent lanes per program:

- **Level 1 — Anonymous:** XSS, SSRF (existing HTTP OOB), injection, eligible
  anonymous API checks and research. Runs with zero Dell sessions.
- **Level 2 — Single principal:** one verified active session is enough for
  bounded read-only Browser Discovery, API observation, resource-ID extraction
  and workflow analysis.
- **Level 3 — Two principals:** requires two independently verified sessions,
  an observed account-owned resource, explicit ownership evidence and an actual
  boundary request. `profileId` alone is not an owned resource.

`bb auth resources --program dell` lists pseudonymous resource evidence; raw
identifiers stay in the Vault.

## Target intelligence and quality gate

Every queued hunt now carries an evidence-backed Target Intelligence Record:
observation source, URL kind (observed/historical/inferred), HTTP status,
content type, observed parameters, authentication context, known functionality,
supporting evidence, confidence and previously tested hypotheses.

A crawl/JS reference is **not** an HTTP-verified endpoint. Only parameters from
`params_from_crawl` count as observed; x8 wordlist hits are guesses. A host-level
HTTP row is never copied onto a different path, and a redirect that lands on a
404/soft-404 is `ENDPOINT_NOT_FOUND`. Every security test therefore requires one
observed HTTP/browser behavior first; otherwise the scheduler creates read-only
Discovery/Enrichment. Authentication is re-checked at dispatch, and a pilot
reports a shortfall instead of padding the list with unverified URLs.

`bb intel build --program <p> --limit 5000` persists records for the top Watch
endpoints. `bb intel show` reads one record. `bb intel observe` performs one
read-only observation through the running OpenBot browser when an account has a
valid session, or a single unauthenticated HTTP GET otherwise. Discovery tasks
(`WATCH_ENRICHMENT`) are created instead of security tests when a target is not
observed, has unknown functionality, lacks a baseline/validation criterion or
has no usable session.

A terminal Discovery is not reused forever. After the refresh interval
(`BUGHUNT_DISCOVERY_REFRESH_HOURS`, default 12) the scheduler may create one new
bounded read-only observation when the prior attempt left no current
same-surface application evidence. A 404/410 is not re-probed for seven days,
and a completed static HTML page with no observed inputs is not refreshed.
Discovery observations retain a bounded redacted response excerpt so a real
GET/JSON baseline can become evidence instead of being lost.

Completed Tasks feed measured input behavior back into the same record.
`tasks.complete` extracts a retained baseline/control differential, stores it
under `input_behavior_evidence` with the original evidence paths, and leaves
the Task conclusion and vulnerability validity unchanged. The payload is not a
Finding, Candidate or authorization boundary. Recover historical evidence with
`bb intel feedback --program <p> [--dry-run]`; the operation is idempotent.

Priority uses configurable weights (defaults: business impact 25, existence 25,
authentication context 20, testability 15, freshness 10, untested coverage 5).
`bb pilot select --programs ... --per-program 10` explains every selection and
`bb pilot report` compares quality with the previous task baseline.

## Quick start

```bash
# agent side (runs as openbot)
bb status
bb tasks --status open
bb tick                 # full tick: recover, lease, plan dispatch
bb tick --no-auto-send  # maintenance only: recover + validation queue
bb prioritize --program digicert --limit 20 --create
bb finding list --state CONFIRMED

# agent-driven login (WATCH_AUTH_SESSION)
bb login start --target accounts.digicert.com --account pouyabehnia
bb login show <attempt>
bb login state <attempt> --state PASSWORD_REQUIRED --evidence "password page"
bb login diagnose <attempt>
bb login commit <attempt>
bb login pending

# owner side (root)
sudo bb-auth status
sudo bb-auth account add            # target credentials, encrypted at rest
sudo bb-auth gmail-authorize        # one-time Gmail OAuth (read-only)
sudo bb-auth otp --target T --account A --attempt-id ID
```

## Evidence-driven hunting

'bb audit tasks --json' separates workflow completion from the
'TESTED_WITH_EVIDENCE' criterion. A real security task is dispatched only when
its hypothesis, preconditions, safe test and expected secure behavior are
present. Candidate creation and confirmation also require auditable
request/response evidence.

Authenticated HTTP is Task-bound. `--target` is the canonical session origin,
while `--url` is the exact running Task endpoint:

~~~text
bb auth request --task-id TASK --target SESSION_ORIGIN --account ACCOUNT \
  --method GET --url TASK_ENDPOINT --describe-binding
# Run the returned exact --prepare command as one native tool call, then run
# the same command without --prepare. Every redirect hop is charged.
~~~

The Scheduler leases an eligible `auth_required=true` Task only when its
attachment is complete and the stored session is currently active; the Broker
and Guard still re-check host coverage, delivery ownership and budget. A direct
chat self-claim without the Scheduler's real delivery is refused, so the Task's
`agent_id`/`delivery_id` always come from native delivery.

`bb auth compare` is restored as a Task-bound, read-only GET comparison. It
requires an explicit two-principal Task, prints two native `--prepare`
receipts via `--describe-binding`, and executes both account-scoped requests
through the Broker/Guard with separate encrypted sessions and one shared Task
budget. `bb auth browser` remains closed until it is Task-metered.
`bb auth verify-host` also requires `--task-id`.

Bounded discovery turns existing recon into a small, read-only API/resource
plan when a host already exposes an API family. It is not a wordlist scan:

~~~text
bb intel recon --program P --host H
bb intel discover --program P --host H
bb intel discover --program P --create
bb intel backfill --program P
~~~

`WATCH_DISCOVERY` and `WATCH_INVESTIGATION` tasks are read-only and cannot
create Findings. Shared hypothesis ownership (program, host, normalized path,
category, parameter, behavior, method) prevents the same root cause from being
hunted twice; confirmed Findings and valid negative coverage are consulted
before a new task is dispatched. `FEATURE_NOT_DISCOVERED` is the correct
conclusion when a feature cannot be located; `NO_VULNERABILITY` requires an
actually exercised behavior with evidence.

Investigation results can carry observed `discovered_surfaces` with original
exchange paths and complete `security_hypotheses`. The existing Intel/research
pipeline verifies the method, body and input, preserves workflow/session context,
and admits a normal specialist task through the same quality and auth gates.
Specialists choose bounded follow-up tests and record `investigation_steps`;
completion has no fixed request count. Identical authentication/prerequisite
errors never establish negative coverage. Principal, security-boundary and
evidence-supported behavior revisions remain distinct for ownership.

ZAP passive analysis imports the original exchange offline with
`bb tool exec --tool zap-passive --from-intel --task-id ...` or the assigned
MCP `zap_import_observed_request`. The root gateway keeps the API key, redacts
credentials before delivery, and records a zero-request Tool Run. Native ZAP
active scans/spiders fail closed until they can enforce each request through
the Task's Guard/budget. Discovery traffic belongs to admitted Agent Tasks;
the Scheduler no longer issues unbound Observer requests.

The focused pilot is capped at twenty selected endpoints per program:

~~~text
bb pilot select --programs digicert,wien,dell --per-program 20
bb pilot report --pilot-id PILOT_ID
~~~

## Authentication lifecycle

Login admission is read-only until all checks pass. It verifies the canonical
authentication origin, active session, per-account lock, rolling 15-minute and
24-hour limits, and the persisted next-allowed time. The current operational
hold is fail-closed for DigiCert `tester2` and both Wien accounts named in
`BUGHUNT_LOGIN_AUTOMATION_BLOCKED_ACCOUNTS`; remove an entry only after owner
review of the site factor flow.

~~~text
bb login admission --target accounts.digicert.com --account tester2
bb login admission --target WIEN_LOGIN_ORIGIN --account pouyatotti
bb audit tasks --json
~~~

An account without an explicitly configured OTP source does not default to
Gmail. The agent may react to an OTP field observed in OpenBot, but the Broker
will stop for owner review instead of consuming another attempt.

## Safety switches

```bash
bb pause      # stop new dispatches; running work, recovery and monitoring continue
bb resume
bb status
bb guard status   # root-owned execution boundary health
```

## Execution boundary

Agent shell traffic is constrained by the `watch-agent-shell` cgroup and a
root-owned admission proxy on `127.0.0.1:8899`. Direct `curl`/Python target
access is blocked; the normal `bb` tools and task-bound scanners go through the
proxy, which enforces the live Task role, Watch scope, the exact lab origin,
DNS/redirect destination, and per-task/per-host budgets before dispatch. Each
admission is written to `/var/lib/watch-guard/ledger.sqlite3`, the isolated
Mongo namespace (`guard_requests`) and the Task evidence tree.

Deployment and rollback:

```bash
sudo systemctl restart watch-guard watch-agent-egress
sudo /opt/watch/bug-hunters/deploy/watch-agent-egress.sh --rollback
```

Rollback removes only the Agent cgroup and the `WATCH_EGRESS` iptables chain; it
does not change Docker, forwarding or unrelated production firewall policy.

Reports: `/opt/watch/reports/bug-hunters/`.
Deployment documentation: `/opt/watch/reports/bug-hunters/deployment/`.
