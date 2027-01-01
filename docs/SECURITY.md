# Security model

Single-owner loopback-only preview. Not production hosting or a multi-user authorization system. No outbound network requests, crawler, route guessing, credential harvesting, request replay, or remote exploitation. Artifacts are supplied explicitly with consent. Relative routes are documentation templates, not authoritative endpoint discovery.

- Bearer token supplied by operator; browser retains it only in memory. Exact loopback Host/remote address and same-origin checks. Strict CSP, no inline scripts, no CORS wildcard, no public file downloads.
- PHP dispatches fixed argument-vector commands to a bounded Python subprocess; no shell interpolation of evidence. Parsers limit body size, nesting, rows, decompression, remote references and external entity handling. YAML anchors, aliases and tags are disabled.
- Project records and backups use authenticated Sodium secretbox encryption with fresh random nonces and an operator-supplied key. Store the key separately. No recovery without the original key. Restore makes a new project and requires the original key. Backups are private files.
- API records are minimized: cookie names/values, storage values, HAR headers and bodies are discarded. URL path templates can still include user-provided static labels; review before sharing. The UI strips unnecessary values before local API submission.
- Only browser-local JWT verification is provided, with explicit expected algorithms, imported verification keys and a minimum HMAC key length. No raw JWT or private key is sent to the service or recorded.
- Reports use an authorized project, escape HTML/PDF text, protect CSV formula-like values, list module coverage and omit unsaved material. Project names are operator-provided and should not contain secrets.
- Local threats (compromised host/browser, stolen API token/key, malicious extensions) are outside this initial trust model. Encrypted DB contents do not hide record counts or file size. Deletion does not guarantee secure physical erasure.
- First-party tests are synthetic and bounded; independent audit, hosted deployment architecture and platform certification are future release gates.
