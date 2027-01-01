# Phase 1–4 milestone register

| ID | Implemented deliverable | Scope / limitation |
|---|---|---|
| M01 | Monorepo layout, usage docs, CI definition | native PHP gateway, minimal dependencies |
| M02 | Versioned request/result schema, local API | single-owner token; hosted RBAC later |
| M03 | Header/CSP/CORS analysis | supplied headers; configuration observations only |
| M04 | Cache, infrastructure and TLS metadata | no remote identification or certificate fetching |
| M05 | Offline cookie attribute editor and storage counts | edit imported JSON metadata, no live browser cookie APIs |
| M06 | Local JWT inspection and signature verification | HMAC/RSA/PSS/ECDSA; no signing or token mutation |
| M07 | HAR importer | minimized metadata; no bodies or replay |
| M08 | API grouping | sanitized method/path templates, counts/statuses, no discovery |
| M09 | GraphQL operation and schema type metadata | supplied evidence, no introspection requests or execution |
| M10 | Swagger 2/OpenAPI 3 JSON and constrained YAML | basic structure, no remote references |
| M11 | URL inventory | supplied list only, no crawler or bulk fetch |
| M12 | Robots/sitemap imports | directive counts; XML and bounded gzip, no remote loading |
| M13 | Owner route manifest | supplied entries only, no admin finder or private file enumeration |
| M14 | Report previews and full/module download | PDF, HTML, JSON, MD, CSV, TXT; synchronous |
| M15 | Input consent, authorization, exact origin scopes, minimized output | host ownership not independently established |
| M16 | Encrypted SQLite records and portable encrypted project backups | restore uses original key, no password recovery |

All modules are artifact-based. Local Python and JavaScript tests cover synthetic cases; the PHP integration suite must run in an environment with PHP CLI, PDO SQLite and Sodium. The current preview is not a stable or independently audited release.

# Phase 5–6 implementation register

| ID | Implementation | Verification boundary |
|---|---|---|
| M17 | Web workspace with all artifact modules, utilities and report/compare actions | PHP and browser E2E pending |
| M18 | Chromium and Firefox MV3 local-utility extensions, no host permissions | ZIPs built; browser/store install pending |
| M19 | Python CLI, Debian package, native Tk desktop source | CLI exercised; Debian built/extracted; Windows executable requires CI |
| M20 | Python loopback SDK, same-origin JS SDK and Linux local Docker recipe | SDK input checks; Docker and hosted API integration unverified |
| M21 | Owner-declared component categories and existing TLS metadata | Synthetic tests; no automatic identification |
| M22 | Dependency manifest counts | No live version scanning or vulnerability matching |
| M23 | Imported HTML structural counts and existing storage metadata | No live DOM execution |
| M24 | Recorded WebSocket, SOAP and SSE metadata summaries | Synthetic fixtures |
| M25 | Developer-declared OAuth/OIDC controls | No live authentication flow analysis |
| M26 | SHA-256, Base64, JSON and timestamp local utilities | Known-answer / round-trip tests |
| M27 | Existing encrypted backup/restore workflows | PHP integration pending |
| M28 | Same-module snapshot comparison via local CLI, desktop and project API | Core tests; PHP integration pending |
| M29 | Imported CVE/CWE ID syntax checking and official source references | No online advisory matching or verified CVE lookup |
| M30 | Regression suite and Linux/Windows package CI definitions | Preview only; native and signing gates remain pending |

No stable release is implied by the version number. Release blocker list: PHP lint and integration, actual browser extension install, actual Windows build and execution, Docker startup, independent security review, dependency/license audit and trusted artifact signing. No production/multi-user deployment is claimed.
