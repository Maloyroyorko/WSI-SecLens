# WSI SecLens

**Web & API Security Suite** — Maloy Roy Orko | [Web Security Insights](https://websecurityinsights.my.id/)

SecLens is an API-first, local-first evidence inspection and reporting workspace. The development preview focuses on analyzing owner-provided artifacts, not generating target traffic. It uses PHP for a loopback-only REST gateway, Python for bounded analysis and rendering, and JavaScript for the browser interface and local JWT verification.

## Downloads (v0.6.0 development preview)

| Platform | Package |
|---|---|
| Windows desktop and CLI | [Verified Windows EXEs (Actions artifacts)](https://github.com/Maloyroyorko/WSI-SecLens/actions/runs/53162049849#artifacts) |
| Kali / Debian | [wsi-seclens_0.6.0_all.deb](downloads/wsi-seclens_0.6.0_all.deb?raw=true) |
| Chromium (Chrome, Edge, Brave) | [WSI-SecLens-chromium-0.6.0.zip](downloads/WSI-SecLens-chromium-0.6.0.zip?raw=true) |
| Firefox | [WSI-SecLens-firefox-0.6.0.zip](downloads/WSI-SecLens-firefox-0.6.0.zip?raw=true) |
| Package integrity | [SHA256SUMS.txt](downloads/SHA256SUMS.txt) |

The Windows files in Actions artifacts are unsigned preview executables. Chromium and Firefox installation checks passed; Edge and Brave were not independently exercised. Actions artifacts are time-limited.

## Build and installation

Build Chromium/Firefox ZIP packages and the Debian/Kali CLI package from source:

```bash
python scripts/build_extensions.py
sh scripts/build_deb.sh
```

Extract the relevant extension ZIP to load it as a developer extension. These packages request no website permissions; the extension provides local utilities and an explicit link to open the local workspace. It does not inspect live tabs or directly connect to the API.

Linux: install the generated `.deb` on Debian/Kali with the required Python dependencies. Windows: use the source desktop client (`python core/seclens_desktop.py`) or the unsigned preview executable produced by the configured Windows CI job. The hosted Windows build and executable smoke tests passed; download the unsigned preview EXEs from [verified Windows artifacts](https://github.com/Maloyroyorko/WSI-SecLens/actions/runs/53162049849#artifacts). Browser store signing remains unverified.

CLI, SDK and desktop source are also installable with `python -m pip install .`. For a synthetic local artifact run:

```bash
wsi-seclens analyze headers sample.json --authorized --output snapshot.json
wsi-seclens report snapshot.json --output report.pdf
```

The Linux-only Docker recipe uses host networking so PHP's loopback checks remain enforced. Set the same token/storage-key environment variables as below and run `docker build -t seclens-local .` then `docker run --rm --network host --env SECLENS_API_TOKEN --env SECLENS_STORE_KEY -v seclens-data:/var/lib/seclens seclens-local`. This is a local recipe, not verified production hosting. See [CI workflow](https://github.com/Maloyroyorko/WSI-SecLens/actions) for build checks if runs are available.

## Quick start

Requires PHP 8.2+ CLI with PDO SQLite and Sodium, Python 3.12+, and a browser with Web Crypto support. Node.js is for tests.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
export SECLENS_API_TOKEN="$(python -c 'import secrets;print(secrets.token_hex(32))')"
export SECLENS_STORE_KEY="$(python -c 'import secrets,base64;print(base64.b64encode(secrets.token_bytes(32)).decode())')"
export SECLENS_PYTHON="$PWD/.venv/bin/python"
printf "Local API token: %s\n" "$SECLENS_API_TOKEN"
php -S 127.0.0.1:8765 -t api/public api/public/index.php
```

Open **http://127.0.0.1:8765**. Keep the API token in a password manager or show it in your own private terminal with `printf '%s\n' "$SECLENS_API_TOKEN"`. Paste it into the local connection field. **Keep the storage key securely backed up and reuse it across sessions**. A different key cannot decrypt saved projects or backups. Never commit credentials. The default data directory is `var/` outside the web root; set `SECLENS_DATA_DIR` to another private directory if needed. Do not expose PHP's development server or use this build as a multi-user hosted service.

### Workflow

1. Connect to the API; create an authorized project with exact origins (optional for unsaved analysis).
2. Select a module, load a synthetic example or import a local artifact, and confirm permission.
3. Analyze and optionally persist the minimized snapshot. No credentials or request bodies are retained by HAR analysis. Cookie and storage modules retain attributes/counts only.
4. In Projects & Reports, choose the project and format, then click **Download full report** or **Download module**. PDF, HTML, JSON, Markdown, CSV and TXT are supported.
5. Download encrypted project backups and restore to a new project using the same storage key.

JWT decode and signature verification execute in the browser without the API and without persistence. Choose the expected algorithm independently. Supported HMAC, RSA PKCS#1, RSA-PSS and ECDSA families require the original verification secret or a public key. No token manipulation, signing, replay or live browser-cookie modification is provided.

## Architecture

```mermaid
flowchart TD
  UI[JavaScript workspace] -->|Authenticated localhost API| PHP[PHP gateway]
  UI --> JWT[Local Web Crypto verifier]
  PHP -->|Bounded JSON stdin| PY[Python artifact engine]
  PHP -->|Authenticated encrypted records| DB[(SQLite)]
  PY --> REPORT[PDF / HTML / structured reports]
  REPORT --> PHP
```

## Features

| Area | Capabilities |
|---|---|
| Web configuration | HTTP security headers, CSP, CORS, cache, infrastructure indicators and supplied TLS metadata |
| Browser evidence | Imported cookie attributes, storage counts and HTML structure |
| API documentation | Minimized HAR and API metadata, recorded GraphQL, imported OpenAPI/Swagger and owner-provided route manifests |
| Resource documents | Imported URL inventories, robots.txt and sitemaps |
| Additional protocols | WebSocket, SOAP, SSE and developer-declared OAuth/OIDC metadata |
| Local utilities | JWT decoding and signature verification, Base64, SHA-256, JSON formatting and timestamps |
| Assessment workspace | Encrypted projects and backups, snapshot comparison, full and module report downloads |
| Platforms | PHP web interface, Chromium and Firefox utility extensions, Linux CLI, Windows desktop/CLI, Python and JavaScript SDKs |

See the [API reference](docs/API.md), [security model](docs/SECURITY.md), [reference sources](docs/REFERENCES.md) and [verification evidence](docs/VERIFICATION.md). Observations are not confirmed vulnerabilities; feature coverage is limited to explicitly supplied evidence.

### Verification

```bash
python -m unittest discover -s tests -p 'test_core.py' -v
npm test && npm run check
php -l api/public/index.php
python -m unittest discover -s tests -p 'test_api.py' -v
```

The PHP integration tests launch a local service using temporary credentials and storage. If PHP is absent, they explicitly skip; they must pass before the implementation is considered verified end-to-end. No remote website is involved in the test suite. Optional mocked-API UI smoke test: install Playwright and Chromium separately, then run python tests/ui_smoke.py.

## Platform verification gates

See [platform verification](docs/VERIFICATION.md). The GitHub Actions workflow can be manually dispatched and includes required native Windows and browser-add-on smoke tests, plus the PHP integration suite. Hosted PHP integration, Windows executable smoke tests, and Chromium/Firefox installation tests have passed. See the verification document for exact job references and remaining release limitations.
