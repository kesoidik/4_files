# Berserk Market — security hardening review

Branch: `security-hardening`  
Scope: the current server and browser sources, request parsing, database access patterns, and application-level resource limits.

## SQL injection

- The inspected request-driven database reads and writes use `db.prepare(...)` with bound parameters.
- The admin-deposits query builds SQL clauses only from fixed source-code fragments; user-supplied values are passed through `?` placeholders. State and network filters are allow-listed before use.
- The only dynamic DDL fragments inspected are additive migrations whose column names and definitions come from source-code constant arrays, not request data.
- No direct SQL-injection path was identified in the inspected code. This is a scoped code review, not a guarantee against future unsafe queries.

## HTML, URL, and object injection

- JSON parsing rejects `__proto__`, `prototype`, and `constructor` keys recursively, and bounds object depth and node count.
- Contact URLs pass an explicit allow-list (`https`, `http`, `mailto`, `tel`), reject control characters and credential-bearing web URLs, and are revalidated when read from the database. This also protects against unsafe legacy values already stored in settings.
- Product updates persist only intended product fields rather than spreading arbitrary request properties into the stored product object.
- Product image values remain constrained to approved raster data URLs or HTTP(S) URLs without embedded credentials. Frontend rendering still needs contextual output encoding; server-side input checks do not replace HTML escaping.
- Content Security Policy remains in report-only mode. Inline event handlers and other legacy inline behavior need a dedicated frontend migration before a strict enforcing policy can safely be enabled.

## Request and resource-exhaustion controls

Application-level limits on this branch include:

- Per-client HTTP rate limit: 1,200 requests per minute.
- Per-client API rate limit: 300 requests per minute, in addition to stricter route-specific limits.
- Concurrent request cap: 200 total and 32 per client IP.
- HTTP connection cap: 500 connections.
- API JSON body cap: 3 MiB, with smaller limits on most mutation routes.
- Bounded JSON complexity, declared content-length validation, rejected compressed request bodies, bounded in-memory rate-limit state, and Node HTTP header/request/socket timeouts.

IP attribution trusts forwarded client-IP headers only when the direct peer is listed in `TRUSTED_PROXY_IPS`. Behind a reverse proxy, configure that list carefully; do not trust arbitrary forwarded headers.

## DDoS boundary

These application controls can reduce abusive request rates and concurrent work reaching the Node process. They do **not** prevent volumetric network-layer DDoS, large distributed botnets, or attacks that saturate the network before requests reach Node. Production deployment still needs an upstream CDN/WAF or reverse proxy with DDoS protection, connection and request limits, body-size limits, and origin access restricted to that proxy. In-memory rate limiting is per process and is not shared across multiple application instances.

## Verification notes

- The repository includes regression tests for safe JSON parsing, URL validation, bounded rate limiting, per-client concurrency limits, frontend/server integrity, and payment verification helpers.
- Run `npm.cmd test` and `npm.cmd audit` from a clean checkout after pulling this branch.
- SMTP delivery, production proxy configuration, and real traffic/load behavior are not verified by unit tests.

This review does not claim complete protection or certify the application for production. Authentication, session/device binding, owner/admin authorization, payment verification, order transitions, and balances are outside the scope of this patch.
