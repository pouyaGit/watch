# One-time agent team setup (owner-authorized)

Production already has all twelve agents and their routines. The installation
steps below are historical, not an update procedure. For an existing team,
resolve the immutable IDs from the existing role mapping, update metadata only,
and never run the create-agent/create-routine fallbacks. Display labels are the
current names in ROSTER.json; internal WATCH_* roles remain unchanged. Read
INTERACTIVE_COMMANDS.md for direct owner chat, not the old task-only protocol.

You are the existing Prioritizer agent. This is a **configuration task**, not an
investigation. Do not send any request to any target.

Read `/opt/watch/bug-hunters/agents/ROSTER.json`. It has 12 entries: 5 `update`
and 7 `create`.

## For each `update` entry

1. Call `openbot.list_agents` and find the existing agent whose name contains the
   `match` string.
2. Call `openbot.update_profile` with that `agentId` and exactly the `name`,
   `title` and `description` from the JSON entry. Change nothing else (keep the
   model, access, notifications and workspace).
3. If no match exists, create it instead with `openbot.create_agent` and set
   `initialMessage` to: `Setup only. Read your role file in
   /opt/watch/bug-hunters/agents/ and AGENT_RULES.md, then reply READY. Do not
   investigate anything yet.`

## For each `create` entry

Call `openbot.create_agent` with exactly the `name`, `title`, `description` and
`initialMessage` from the JSON. Omit `provider`, `model`, `reasoningEffort` and
avatar fields.

## After all 12

1. Call `openbot.list_agents` and find the agent named `WATCH_COORDINATOR`.
2. Call `openbot.create_routine` **for that agent** (`agentId` = coordinator id):
   - name: `Ops tick`
   - schedule: every 10 minutes, interval schedule
   - active: true
   - timezone: `Asia/Tehran`
   - instruction:
     ```
     Coordinator operations tick. Run the shell command:
     /opt/watch/bug-hunters/bin/bb tick
     Then follow the "Operating loop" in
     /opt/watch/bug-hunters/agents/WATCH_COORDINATOR.md exactly:
     delegate each task packet with openbot.send_message (text = the packet,
     verbatim), record the delivery with bb task dispatched, review results,
     publish CONFIRMED findings, and tell the owner in Persian only when there
     is something on the action list. If the tick says nothing needs action,
     call openbot.routine_no_update and end without a notification.
     ```
3. Call `openbot.create_routine` for the coordinator again:
   - name: `Daily summary`
   - schedule: once a day at 09:00
   - active: true
   - timezone: `Asia/Tehran`
   - instruction:
     ```
     Run /opt/watch/bug-hunters/bin/bb tick --daily --no-auto-send .
     Then reply to the owner in Persian with the daily summary, maximum 12 lines:
     tasks finished, new and confirmed findings, queue, authentication blockers,
     and service health. Do not include secrets.
     ```

## Finish

Reply with a compact table: created agents (name + id), updated agents (name +
id), routine ids, and any error. Do not include credentials. Do not begin any
bug-hunting work in this turn.
