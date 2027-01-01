# Platform verification gates

Run the workflow **SecLens verification** from the repository's Actions tab; use the manual Run workflow control if no push-triggered run appears. Do not mark a gate passed merely because its script exists.

| Gate | Executable test | Required result |
|---|---|---|
| PHP | PHP lint; SECLENS_REQUIRE_PHP=1 python -m unittest discover -s tests -p 'test_api.py' -v | All five localhost integration tests pass without skipping |
| Windows | Windows runner builds two actual EXEs; python tests/windows_exe_smoke.py | Packaged CLI analyzes synthetic fixture, creates PDF; desktop initializes and analyzes fixture |
| Browser | python tests/browser_install.py chromium / firefox | Actual package loaded in disposable Chromium profile and hash utility verified; Firefox temporary installation verified and removed |

Current verification in the Linux development workspace: 45 Python core/advanced tests and 5 JavaScript tests passed. Five PHP integration tests skipped because the interpreter is absent. No Windows runner or working browser binary was available locally. Hosted runs and native package verification are still unconfirmed; do not label these gates complete until execution evidence exists.

Browser tests use only synthetic inputs. The packages retain empty requested permissions and no live site inspection.
