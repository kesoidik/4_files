# Berserk Market — security hardening review

Branch: `security-hardening`  
Review scope: the current `main` snapshot of `server.js`, `app.js`, `index.html`, and `package.json`.

## Important repository completeness blocker

The current repository root contains only:

- `server.js`
- `app.js`
- `index.html`
- `package.json`

However, `server.js` imports two local modules:

- `./ton-raw-deposit-verifier`
- `./deposit-accounting`

Those source files are not present in the repository snapshot. The test files referenced by `npm test` are also absent from the root listing. Therefore a clean checkout of this repository cannot currently be treated as a reproducible, testable application. Do not deploy a security patch against this incomplete snapshot until the missing project files are added and the exact deployed revision is confirmed.

## Findings from the inspected source

### 1. SQL injection

- The inspected database operations predominantly use `db.prepare(...)` with bound parameters.
- The dynamic filters in the admin-deposits query build SQL fragments from fixed column/operator strings and allow-listed status/network values; user-supplied values are passed as bound parameters.
- The inspected dynamic SQL does not show direct interpolation of request values into SQL syntax.
- This is a positive finding for the inspected code, not a guarantee that every query or future change is injection-proof. Continue requiring prepared statements and allow-lists for identifiers, sort directions, and SQL fragments.

### 2. HTML/DOM injection and unsafe URL schemes

- `app.js` has an `escapeHtml` helper and uses it in many HTML templates.
- HTML escaping does not validate URL schemes. In particular, contact links are inserted into an `href` after HTML escaping; escaping alone does not reject values such as `javascript:`.
- Several generated controls use inline `onclick` attributes. At least one order-rendering path interpolates an order ID into a JavaScript string inside an HTML attribute. Replace these with delegated event listeners and `data-*` attributes, and validate URL protocols before creating links.
- The current Content Security Policy is sent as `Content-Security-Policy-Report-Only`; it reports violations but does not enforce the policy.

### 3. Request and resource exhaustion

- JSON request bodies have a 4 MiB default limit; some handlers use smaller limits.
- Node HTTP timeouts are configured (`headersTimeout=15s`, `requestTimeout=60s`, `keepAliveTimeout=5s`) and `maxHeadersCount=100`.
- The existing rate limiter is bounded in memory and is used by selected routes, but the inspected request handler does not apply a global API rate limit to every API request.
- An in-process rate limiter is not a DDoS defense against volumetric traffic or distributed botnets. Production deployment needs an upstream reverse proxy/CDN/WAF with connection limits, request-rate controls, body-size limits, and origin protection.

### 4. Recommended implementation order

1. Add the missing payment/accounting modules and test files to the repository; verify that a clean checkout installs and starts.
2. Add regression tests for SQL parameterization, route authorization, body limits, URL protocol validation, and DOM rendering of hostile values.
3. Replace inline event-handler templates with delegated listeners and validate every externally configurable URL against explicit allowed protocols.
4. Add conservative global API throttling and concurrency/resource limits, while preserving payment polling and normal user flows.
5. Move production traffic behind a configured CDN/WAF/reverse proxy. Do not claim application code alone prevents DDoS.
6. Only after tests pass, consider enforcing CSP. The existing inline event handlers and inline styles mean enforcement must be staged with a compatible nonce/hash or a frontend refactor.

## Safety boundary

This review intentionally does not claim complete protection from every injection class or DDoS. No changes have been made to authentication, session/device binding, owner/admin authorization, payment verification, order transitions, or balances in this review commit.
