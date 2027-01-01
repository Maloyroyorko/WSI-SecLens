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
