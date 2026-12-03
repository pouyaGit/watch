# HTTP client compatibility and blocking policy

Read this policy for every hunting task. Production code is `/opt/watch/bug-hunters`.

Use `bb intel observe --program P --host HOST --url URL --max-requests N` for
read-only observations. Central configuration in `bughunt.config` selects
`curl/8.5.0` (the installed curl version), a fixed browser-compatible UA, or
the native Requests UA via `--ua-profile curl|browser|native`. Evidence records
the effective UA AND real transport: a curl UA on Requests is still Requests,
not curl's TLS/HTTP stack. Existing x8 `curl/8.5.0` configuration is preserved.

When program rules allow client compatibility diagnosis, `--compare-ua` makes
at most one comparison of the fixed curl and browser headers on the same
transport. Redirects and both profiles share the total request ceiling (max 5).
Use it only on a safe baseline, never to retry explicit access denial,
CAPTCHA, a challenge or HTTP 429. Do not rotate UA/IP, spoof TLS fingerprints,
solve/bypass CAPTCHA or loop retries. A timeout alone is TOOL_ERROR with the
actual error and measured duration, not proof of WAF or secure behavior.

Use native client settings for tools: actual curl keeps its native UA;
Requests can use `bughunt.http_policy.user_agent`; ffuf uses `-H 'User-Agent:…'`,
Nuclei uses its configured header, Dalfox uses the supported user-agent option
when exposed by its guarded tool, and ZAP uses its existing request/context.
Record the effective tool version, arguments, UA, transport and target request
count. If a tool cannot expose its UA, record `unknown`, not an invented value.
Respect each role's MCP assignment and existing rate/concurrency limits.

Playwright/Electron must use the existing Browser Context UA and matching
browser/runtime. A header override alone does not change navigator.userAgent,
client hints, cookies or TLS. Do not alter authentication sessions, profiles,
Vault or Browser Context configuration to perform compatibility comparisons.

Classify 403 using evidence. `cf-mitigated: challenge`, Cloudflare challenge
paths, Akamai edgesuite/reference-denial pages, Imperva incident pages and
AWS `x-amzn-waf-action: captcha|challenge` support BLOCKED_WAF. A CDN server
header or a cookie name alone only identifies infrastructure, not a block.
AWS challenge can be 202 and CAPTCHA 405; challenge HTML can return 200.
An application JSON permission error/WWW-Authenticate supports AUTH_DENIED.
403 without sufficient signals is ACCESS_DENIED_UNCLASSIFIED: stop and state
uncertainty. 429 is RATE_LIMITED: stop and preserve Retry-After. Never claim a
negative vulnerability test if the application surface was not reached.

For a stop result, `--details` contains `conclusion`, `stop_reason`,
`observed_behavior`, `test_coverage`, `confidence`, actual `requests`, and
`--evidence` points to the real observation/error. Omit unsent test fields.
Successful HTTP tests/discovery require all eight Result Contract fields and
an evidence file. Discovery uses DISCOVERY_COMPLETE; research/queue operations
use the non-HTTP output schema with `output_reference`. The CLI returns the
actual stored status; needs_review is not a successful completion.

After a WAF stop, the scheduler suppresses that host for 24 hours; HTTP 429
gets at least a one-hour cooldown. Do not recreate the same test without a
documented change in conditions. Continue with a different in-scope target.

Consume the Research Agent's current report at
`/opt/watch/reports/bug-hunters/waf-research-20261103.md`, cite its applicable
rule in results, and report a concrete observation rather than writing another
generic WAF-bypass hypothesis. Keep at most two hunting workers in flight.
