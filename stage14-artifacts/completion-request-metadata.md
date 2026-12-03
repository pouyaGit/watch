# Retained checker request metadata

Task `T-20261105-ccb361`; offline recovery only; **0 target requests**.

The current retained client excerpt establishes `POST https://www.digicert.com/api/check-host.php`, form encoding, and field order `r`, `host`, `order_id` (source copy lines 66–69). It builds `r` with `Math.floor(Math.random()*1000)` (line 47): a generated integer in `[0,999]`, with no fixed default. It reads and trims the host input, lowercases it, strips an initial HTTP(S) scheme and trailing slashes, rejects an empty/invalid domain, and gates length/dot checks (lines 19–48). `example.com` occurs in the retained source-page URL (line 1); the excerpt does not preserve the input prefill code or a concrete API body.

**`order_id` remains missing.** The current excerpt appends its encoded value (line 69), but omits its definition, origin and default. The older `/tmp/checkhost.js` reads DOM `#order_id` (retained legacy copy line 31), which does not establish the current page's value or default. Historical GET crawl URLs with empty `order_id` and synthetic fixture values were excluded as baseline evidence.

All three fields are sent by the client on the shown request path. The excerpt proves the host's client validation only; **server requiredness for every field is unknown**. No API response, exact API WAF/auth behavior or server-side network processing was observed. No full current page/JS was found in the searched local snapshots, source caches or scoped read-only database metadata.

`completion-request-metadata.json` records source hashes, exact excerpts/line references, searches, field statuses, and an incomplete `metadata.checker_baseline` packet. Its body template/hash are omitted and `missing_inputs=["order_id"]`; the exact baseline remains deferred. The active host cooldown ends `2026-11-06T08:13:07Z`.
