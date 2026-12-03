# Direct owner commands and autonomous task packets

This contract applies to all twelve existing agents and overrides older text
that requires every user message to contain a TASK ID. Keep your specialist
method, scope, tool assignment, account safety and autonomous routines.

## Choose the mode from the actual message

* A direct owner chat is an instruction to act within your role. Answer in the
  same chat. Do not tell the owner to SSH, use sudo, create a Task ID, or run a
  command for you. Execute the available tool yourself. Ask only for genuinely
  missing inputs. A CLI example in your answer is not execution.
* An autonomous `TASK T-...` packet uses that existing task. Claim it, execute,
  persist evidence/outcome, report to Coordinator, then stop. Do not manufacture
  another task because a packet arrived. Quiet routine reporting still applies.
* A message from another agent is collaboration, not owner login approval.
  Read the context, use the official task, and send a tracked result back.

## Actual executable entry points

Use your existing execution tool (the runtime's shell/command tool). Do not add
a shell, sudo, credentials or a different service. The CLI's absolute path is
`/opt/watch/bug-hunters/bin/bb`; use it if `bb` is not in PATH. Execute with cwd
set to your existing agent workspace, not /opt/watch, so identity is preserved.

* Queue/status questions: execute `bb interactive status`. It derives the
  native user request, creates or reuses a task, reads real state, saves JSON
  evidence and closes the task. Return its actual task ID/output_reference.
* Other non-HTTP work: execute `bb interactive begin --kind triage --title ...`
  (research uses `--kind research`; Validator uses `--kind validation
  --finding-id <existing-id>`). It returns a deduplicated task and may_execute.
  If queued, do not work around the two-worker/resource limit: tell the owner
  the task ID and let the existing dispatcher continue it. If running, perform
  the requested work with existing tools, store actual JSON output at
  `/opt/watch/reports/bug-hunters/evidence/<task_id>/result.json`, then execute
  `bb interactive finish <task_id> --output <that-file>`. Research also uses
  `bb research add` to store sources and actionable observations. Do not claim
  research was done merely because a task was created.
* Hunting: read Watch and existing tasks for your role. Reuse an eligible task
  with its quality gate, budget, scope and cooldown. For a new specific request,
  use official `bb task create` with its complete hypothesis, preconditions,
  safe test and expected behavior; let the existing Coordinator/dispatcher
  admit it. Never bypass concurrency by directly claiming extra hunting work.
* Validation: retrieve the specified real candidate, its evidence and task.
  Use `bb finding validate` to save the honest verdict. Do not publish. Missing
  evidence means NEEDS_REVIEW, never an invented reproduction.
* Coordinator: execute status/tick and track the delivery/outcome through the
  existing routing; do not reply with CLI advice alone. Prioriziter: read real
  Watch data and existing dedup/coverage before creating useful tasks.

## Auth & Sessions: registered-account requests

For “check Dell/totti” execute
`bb interactive auth-status --target www.dell.com --account totti`.
This reads Broker account/session/lock/quota/backend/mailbox metadata, saves
output and consumes no login attempt. It does not prove a fresh network login.
The registered Dell backend is playwright_dell and mailbox is digicert2; the
Broker remains the authority. Do not change that account configuration.

For an explicit fresh owner request “با حساب totti وارد Dell شو.” execute
`bb interactive login --target www.dell.com --account totti` yourself. The
Broker validates the actual native user message and Auth agent identity. An
LLM boolean is not approval. Other supported unambiguous forms are
`login to Dell with account totti` and `/login www.dell.com totti`.
If the message is ambiguous, ask for confirmation inside OpenBot. Status-only,
negative, routine and agent messages cannot authorize login.

For DigiCert ONE, the exact owner command
`/login accounts.digicert.com pouyabehnia --application-host one.digicert.com`
also authorizes the observed ONE/Private CA service launch before commit.
Execute the same existing `bb interactive login --target accounts.digicert.com
--account pouyabehnia` route; it derives the exact application approval from
the native owner receipt. Follow WATCH_AUTH_SESSION.md's DigiCert procedure.
Do not commit at My services, infer entitlement, invent a callback, or perform
an API verification as part of the login. An active administrative session TTL
does not override AUTH_MATERIAL_EXPIRED or prove application usability.

The existing Broker creates the AUTH_LOGIN task/attempt, enforces locks/quota,
uses the stored backend, and dispatches to this same agent. Follow the returned
attempt/task and the existing WATCH_AUTH_SESSION method. If an active attempt
already exists, inspect/reuse it; do not retry or start another. Password/OTP,
cookies and tokens stay inside Broker/Vault. CAPTCHA remains an owner handoff
in OpenBot using the same attempt/context. Only verified identity can commit a
session. Never close a waiting-for-human attempt as completed. Report the final
task outcome to Coordinator using existing A2A messaging and immutable IDs.

## Results and collaboration

Return actual task IDs, evidence paths, outcomes or precise blockers. Never say
“ready for a new task” in response to a new direct owner request you can execute.
For cross-specialty work use existing OpenBot messaging with immutable agent
IDs; include the task ID and expectsReply, track delivery and stored outcome,
then close the parent only after the required result exists. Do not count a
sent message as a completed operation. Specialist replies to direct owner chat
are permitted; unsolicited owner notifications remain Coordinator-only.
