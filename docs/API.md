# Local REST API v1

Base: `http://127.0.0.1:8765/api/v1`. JSON requests require Content-Type application/json. Except health, all routes require Authorization: Bearer <local token>. Browser requests with a foreign Origin fail. The development server binds to loopback.

| Method/path | Purpose |
|---|---|
| GET /health | Minimal service status |
| GET /modules | Analysis modules and report formats |
| POST /analyze | Analyze a supplied artifact; optional project_id stores minimized snapshot |
| GET /projects | Authorized local project's summaries |
| POST /projects | Create project with name, scope (exact origins), authorized=true |
| GET /projects/{id} | Read minimized project |
| DELETE /projects/{id} | Delete encrypted project record |
| GET /projects/{id}/report?format=pdf&module=all | Authenticated report download |
| GET /projects/{id}/backup | Authenticated encrypted backup envelope |
| POST /projects/restore | Restore a backup envelope as a new project |

Analysis request contract in contracts/analysis-request.schema.json. Supply an object named data with module-specific fields; examples are in the UI. The response wraps analysis and optional project summary. No target URLs are fetched. Scope filters absolute URLs in imported HAR/URL/sitemap records; other document modules are manually supplied evidence. Scope is not proof of ownership.

Report format values: pdf, html, json, md, csv, txt. The report lists included and absent modules; its output is advisory configuration evidence, not vulnerability confirmation. Report processing is synchronous and bounded.

Storage: at most 50 projects, 30 snapshots/project, 300,000 bytes plaintext/project. Request and worker input: 512 KiB. Limits intentionally trade large-corpus coverage for bounded local processing.

Phase 5–6 adds POST /projects/{id}/compare with JSON {"before":0,"after":1}; indexes refer to stored snapshots from the same module. Comparison returns counts of differences, not raw values. Other modules: technology, dependencies, dom, websocket, soap, sse, oauth, references.

Python SDK: `core/seclens_sdk.py`; JS SDK: `/sdk.js` served only by the local gateway. Both are designed for loopback API access rather than remote target fetching.
