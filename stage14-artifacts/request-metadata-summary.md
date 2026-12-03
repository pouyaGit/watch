Offline request-metadata implementation
=======================================

Modified files owned by metadata_support:

- bughunt/intel.py
- bughunt/scoring.py
- bughunt/capacity.py
- bughunt/coverage.py
- tests/test_network_input_metadata.py (new)
- tests/fixtures/network_request.txt (new)
- tests/fixtures/network_response.txt (new)
- tests/fixtures/network_tls_response.html (new)
- tests/fixtures/network_tls_help.html (new)
- stage14-artifacts/request-metadata-summary.md (new)
- stage14-artifacts/request-metadata-tests.log (new)

Original copies were not retained before editing these four Python modules;
no purported before/after diff is provided from unrelated backup versions.

Changes:

- Parse concrete JSON-object or URL-encoded form request bodies, preserving
  the complete captured template and request content type separately from the
  response content type. Preserve method, body/query location, URL/hostname
  input type, request/response artifact references and observation source.
- Add attach_request_metadata and observed_network_inputs. New body/hostname
  eligibility requires observed HTTP/browser provenance, both exchange halves,
  and a response correlated to the submitted network value with an actual DNS
  address, fetch status, TLS certificate detail or measured connection result.
  Names, empty schemas, research notes, reflection/help text, generic health,
  validation-only rejections, WAF200 and client shells do not suffice.
- HTML/text TLS results additionally require certificate context, submitted
  hostname correlation in the certificate subject/common name, a nonempty
  issuer, and two parseable validity dates in increasing order. Forms, scripts,
  code samples, help/docs/example regions and documentation-only text are
  excluded. Empty cells cannot borrow the next field label as their value.
- Keep absolute URL-query compatibility. Add observed body SSRF candidates to
  the existing body pool; this does not extend Injection eligibility. DNS/TLS
  behavior alone explicitly does not supply an injection interpreter context.
- Keep exact method/body observations through pool projections and merges,
  including requests sharing a path. Carry selected scope into task metadata,
  parameter/behavior execution dedup, capacity coverage checks and durable
  coverage keys. Same-named query/body inputs keep independent measured scopes.
- Preserve bounded response material automatically for POST observations with
  a body, using the existing transport's limits. No routing, WAF/auth admission
  or host-cooldown semantics were changed. Clarify host backoff is conservative
  policy rather than evidence that every path is blocked.
- Briefs preserve the observed form/JSON shape. They require rechecking OOB
  health and a compatible controlled hostname with task correlation; stripping
  a token path from an IP callback or assuming DNS from HTTP OOB is insufficient.

Synthetic fixture:

POST https://fixture.test/api/check-host.php
Content-Type: application/x-www-form-urlencoded
r=123&host=example.com&order_id=fixture

Separate request and response fixtures are explicitly labelled synthetic. Only
host qualifies as a network input. These values were never sent to a target or
used to create a production task.

Validation:

Command: .venv/bin/python -m unittest tests.test_network_input_metadata
tests.test_intel tests.test_intel_candidate_metadata tests.test_browser_body_intake
tests.test_parameter_coverage tests.test_evidence_integrity tests.test_target_quality
tests.test_tick_candidate_parity

Result: 80 tests passed, including 15 new request-metadata regressions. Database,
HTTP transport and persistence are mocked in the new tests; only temporary or
repository fixture files are written/read. No network traffic, DB mutations,
service actions, live hunting or scope/cooldown exceptions were performed.

Limits: Processing signals are conservative eligibility evidence, not proof of
SSRF, an exploitable interpreter or vulnerability validity. Existing historical
body records without preserved request provenance/response processing material
remain ineligible until they have appropriate observed artifacts. No migration
or production task backfill was performed. Browser Capture integration is owned
and separately tested by browser_config; task dedupe/contract changes are owned
by the parent agent.
