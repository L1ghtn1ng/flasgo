## Supported Versions

| Version | Supported |
| --- | --- |
| `main` | ✅ |
| Latest `0.12.x` release | ✅ |
| Older `0.x` releases | ❌ |

Security fixes are made against `main` first and may be backported to the latest release line when practical. If you are running an older release, upgrade to the newest available version before requesting support.

## Reporting a Vulnerability

Please do **not** report security issues in public GitHub issues, pull requests, discussions, or chat threads.

Instead, use one of these private channels:

1. Prefer GitHub's private vulnerability reporting for this repository.
2. If private reporting is unavailable, contact the maintainer through the Twitter address link on the repository owner's GitHub profile and include `flasgo security report` as the header in a DM.

Please include as much of the following as possible:

- A clear description of the issue and the affected Flasgo component.
- The exact Flasgo version, Python version, and deployment setup.
- Whether the issue affects development-only behaviour, production behaviour, or both.
- Reproduction steps, proof-of-concept code, requests, or configuration snippets.
- Impact assessment, including what an attacker can gain or bypass.
- Any suggested remediation or mitigation if you already have one.

## Response Expectations

- Initial acknowledgement target: within 3 business days.
- Triage target: within 7 business days after acknowledgement.
- After triage, we will share whether the report is accepted, needs more information, or is out of scope.
- Fix timing depends on severity, exploitability, release risk, and maintainer availability.

Please avoid public disclosure until a fix or mitigation is available and maintainers have had a reasonable chance to prepare a release.

## Scope and Priorities

Flasgo is an async-first Python web framework with secure defaults. Reports are especially valuable when they affect the framework's built-in protections, including:

- Host allowlist enforcement.
- Cross-origin response sharing and preflight validation.
- CSRF protection, including token and origin validation.
- Signed session cookies.
- No-store cache headers for sensitive responses.
- Request size or timeout enforcement and malformed request handling.
- Route matching, parsing, or validation cost that grows faster than linearly with request size (pre-authentication
  denial of service).
- Security event logging and failure throttling.
- SSRF validation helpers for outbound URLs.
- API docs exposure, especially cases where docs become reachable when `ENABLE_DOCS=False`.
- WebSocket origin, host, authentication, message-size, rate, or close-state enforcement.
- Metrics authentication, request-ID trust, and structured log injection.
- Typed body, query, header, cookie, and form validation; JWT claim or algorithm enforcement; and OpenTelemetry data
  leakage or cardinality.

Reports involving bypasses of these defaults, privilege escalation, request smuggling, header injection, path traversal, template escape, session integrity, or SSRF are high priority.

## OWASP Top 10:2025

Flasgo's defaults are designed around the OWASP Top 10:2025 categories: route authorization and deny-before-accept
WebSockets (A01/A07), validated settings and disabled-by-default docs/metrics (A02), pinned dependencies and lockfile
auditing (A03), strong secret and signed-session requirements (A04/A08), bounded parsing plus response/header/log
validation (A05), same-origin WebSocket and SSRF protections (A06), structured security events and request
correlation (A09), and fail-closed lifecycle/auth handling without invalid second responses (A10). Applications still
need their own authorization policy, secret management, dependency updates, monitoring, and deployment controls.

## Safe Harbor for Researchers

We appreciate coordinated, good-faith security research that helps improve Flasgo.

Please:

- Test only against systems you own or are explicitly authorised to assess.
- Minimize data access, retention, and service impact.
- Stop testing and report promptly if you encounter sensitive real-world data.
- Avoid social engineering, physical attacks, spam, denial-of-service, or supply-chain compromise attempts.

## Hardening Guidance for Users

Flasgo ships with security features enabled by default, but deployment still matters. For production deployments:

- Run the latest supported Flasgo release on Python `3.14+`.
- Set a strong `SECRET_KEY` and keep it private.
- Restrict `ALLOWED_HOSTS` to your real application hosts.
- Keep CSRF protections enabled for browser-facing apps.
- Keep signed cookies and secure cookie flags enabled behind HTTPS.
- Leave docs disabled unless you explicitly need them. When they are reachable outside a trusted development
  environment, set `DOCS_AUTH_BACKEND` to a registered authentication backend and keep `DOCS_PATH` and
  `OPENAPI_PATH` distinct.
- Keep WebSocket origin enforcement enabled. Allow only exact trusted origins and do not allow missing origins for
  browser sessions that use cookie authentication.
- Keep HTTP CORS disabled unless browser code on another origin must read route responses. Prefer exact origins,
  methods, and request headers; use the wildcard origin only for deliberately public non-credentialed APIs. CORS is
  not authorization or CSRF protection, and `CORSConfig.allow_origins` does not trust those origins for CSRF.
  Credentialed cookie requests still obey session `SameSite`/`Secure`, Flasgo's `SameSite=Lax` CSRF cookie, and
  browser third-party-cookie restrictions; do not disable CSRF merely to enable cross-site writes. Flasgo does not
  emit Private Network Access allow headers; enforce public-to-private network boundaries at the edge.
- Keep WebSocket message and concurrency limits enabled, and apply tighter edge limits for public deployments.
- Keep metrics disabled unless needed; when enabled, use a dedicated 32-character-or-longer bearer-safe ASCII secret
  and restrict the endpoint at the network edge too.
- Keep `MAX_REQUEST_BODY_BYTES`, `MAX_REQUEST_HEAD_BYTES`, `REQUEST_READ_TIMEOUT_SECONDS`, `MAX_MULTIPART_PARTS`,
  `MAX_FORM_FIELDS`, and the validation depth, work, and issue budgets enabled. Mirror appropriate limits at the
  production server and network edge. Treat `UploadedFile.filename` as client metadata even though Flasgo removes
  path components, control characters, surrounding whitespace, and dot prefixes or suffixes.
- Keep finite stream send, idle, duration, and cleanup timeouts. Cleanup deadlines bound request teardown when an
  application producer suppresses cancellation; application code remains responsible for stopping its detached work.
  Cleanup uses a bounded pending queue when all 128 active slots are occupied. A full queue raises explicitly rather
  than silently dropping finalization. Keep owning event loops alive while accepted cleanup drains, and monitor
  cleanup-capacity failures; cancellation-resistant application code must eventually release its resources.
- Trust incoming request IDs only when a trusted proxy replaces client-supplied values.
- For `flasgo[jwt]`, use a dedicated random secret of at least 32 bytes (not PEM, SSH, DER, or JWK text, which
  `jwt_backend()` and `encode_jwt()` reject with `ValueError`), rotate it through a controlled deployment,
  validate a service-specific issuer and audience, keep tokens short-lived, and transmit them only in the
  `Authorization` header. The built-in helper intentionally supports HS256 only; use an audited application-owned
  backend when asymmetric signing or key discovery is required.
- Treat custom `openapi_scheme` values as trusted configuration. Flasgo accepts only local concrete Security Scheme
  Objects, requires HTTPS for OAuth/OpenID endpoints, and does not follow external Security Scheme references. The
  metadata documents a backend but does not implement or verify the advertised OAuth flow.
- Keep OpenTelemetry disabled unless traces are needed. Send OTLP only to a trusted TLS collector, treat exporter
  headers as secrets, exclude sensitive endpoints by exact path or route template, and avoid adding request bodies,
  credentials, or user identifiers as span attributes. Template exclusions apply even when a request receives
  `405 Method Not Allowed`. HTTP URL attributes contain the real request path as required by stable semantic
  conventions, so exclude routes whose path segments carry secrets or sensitive identifiers.
  Flasgo retains query keys (bounded to 64 bytes each) but replaces every non-empty query value with `REDACTED`
  before instrumentation. WebSocket URL attributes remain route-template-only. Rejected or ambiguous Host headers are removed before the
  request reaches instrumentation.
- Treat migration files as trusted executable code: review generated revisions before applying them and restrict who
  can modify the migration directory.
- Validate outbound user-controlled URLs with Flasgo's SSRF helpers before fetching them. Prefer pinned targets from
  `resolve_outbound_url()` (or `aresolve_outbound_url()` in async handlers) when your HTTP client supports
  connecting by IP with the original `Host` header. Keep a finite `SSRF_RESOLUTION_TIMEOUT_SECONDS`; it bounds only
  `aresolve_outbound_url()`, while the synchronous `resolve_outbound_url()` waits for the system resolver's own
  timeout, and async timeouts always fail closed, including when `SSRF_ALLOW_UNRESOLVABLE_HOSTS=True`. That compatibility opt-in returns an
  unpinned original URL for ordinary resolution failures, so use it only behind a separate trusted network control.
  Never fetch `SSRFResolvedURL.original_url`; re-resolving DNS
  reopens the rebinding window between validation and connection. Disable automatic redirect following, or
  re-validate every redirect `Location`; one validated hop says nothing about the next. The private-network opt-in
  permits RFC 1918, IPv6 unique-local (`fc00::/7`), and deprecated IPv6 site-local (`fec0::/10`) addresses only; it
  never permits loopback or link-local destinations, nor multicast, reserved, or unspecified ones.
- Vet request-controlled login or post-authentication redirect targets with `is_safe_redirect_target()`. It rejects
  malformed URLs, absolute and scheme-relative URLs, and browser-normalized backslash authority forms. Continue to
  treat the accepted value as an HTTP redirect target, not as a filesystem path.
- Underscore-prefixed fields on response dataclasses are serialization-private at every nested dataclass level.
  Ordinary mapping keys are not filtered, so exclude secrets explicitly when returning dictionaries.
- Put a reverse proxy or edge service in front of the app for TLS termination and network controls. If it runs on another
  host, set Uvicorn's `--forwarded-allow-ips` to its address, and to nothing else.
- `before_request` hooks do not run for WebSockets. Protect WebSocket routes with `authorize()`.

Thank you for helping keep Flasgo secure.

## Development-branch security boundaries

The website documents [blueprint permission inheritance](https://flasgo.dev/guides/blueprints-and-url-generation/),
[policy checks](https://flasgo.dev/guides/policy-and-deployment-checks/),
[dependency lifetimes](https://flasgo.dev/guides/request-data-and-dependencies/),
[response contracts](https://flasgo.dev/guides/response-contracts/),
[streaming limits](https://flasgo.dev/guides/streaming-responses/), and
[shared storage](https://flasgo.dev/guides/shared-storage/).
Treat custom middleware/authentication and snapshots' application-owned permissions as review boundaries.
Snapshots report configuration and cannot prove application authorization correctness.

Use function-scoped dependencies for transactions that must finish before a success response. Generator cleanup must
re-raise application errors and cooperate with cancellation. Streaming errors after headers terminate the stream;
they cannot replace its status. Keep producers bounded, configure proxy limits, and avoid modifying cookies/sessions
inside producers. Existing stream/WebSocket identities are not continuously revalidated after session revocation.

For shared storage, use TLS and authentication remotely, separate namespaces, a noeviction policy, and appropriate
availability/persistence controls. Monitor `shared-storage-unavailable`, `response-prepare-failed`,
`dependency-cleanup-failed`, and response-send failure events. Backend outages fail closed; state lost by the storage
server cannot be recovered by the framework. Session CAS conflicts return 409 and require application-aware handling
rather than automatic replay of side effects. Rotate server-side identifiers after authentication/privilege changes.
Do not expose or log session IDs. Preserve CSRF protection when moving session state to an external store.
