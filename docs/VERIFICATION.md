# Platform verification gates

Run the workflow **SecLens verification** from the repository's Actions tab; use the manual Run workflow control if no push-triggered run appears. Do not mark a gate passed merely because its script exists.

| Gate | Executable test | Required result |
|---|---|---|
| PHP | PHP lint; SECLENS_REQUIRE_PHP=1 python -m unittest discover -s tests -p 'test_api.py' -v | All five localhost integration tests pass without skipping |
| Windows | Windows runner builds two actual EXEs; python tests/windows_exe_smoke.py | Packaged CLI analyzes synthetic fixture, creates PDF; desktop initializes and analyzes fixture |
| Browser | python tests/browser_install.py chromium / firefox | Actual package loaded in disposable Chromium profile and hash utility verified; Firefox temporary installation verified and removed |

## Hosted verification evidence (2027-01-01)

- PHP: [run 3 verification job](https://github.com/Maloyroyorko/WSI-SecLens/actions/runs/53161926444/job/164624215824). PHP lint passed; all five API integration tests passed without skips. This covers auth/origin checks, authorized analysis scope, report downloads, encrypted persistence and restore, invalid routes, and snapshot comparison.
- Windows: [run 3 native Windows job](https://github.com/Maloyroyorko/WSI-SecLens/actions/runs/53161926444/job/164624215484). Both EXEs built; the packaged CLI analyzed a synthetic fixture and generated a PDF; the packaged desktop initialized and analyzed a fixture. Artifact `seclens-windows-preview` is available in [run 3 artifacts](https://github.com/Maloyroyorko/WSI-SecLens/actions/runs/53161926444#artifacts), ID 18410651637.
- Firefox: [run 3 Firefox job](https://github.com/Maloyroyorko/WSI-SecLens/actions/runs/53161926444/job/164624215871). Temporary installation, expected add-on ID and uninstall verified.
- Chromium: run 3 failed during browser setup because the pinned Playwright version did not support the default Ubuntu 26.04 runner. After pinning Ubuntu 24.04 (commit 6bf57654d11da0408b6d6bb47bfbe31c15a85186), [run 4 Chromium job](https://github.com/Maloyroyorko/WSI-SecLens/actions/runs/53162049849/job/164624599506) successfully loaded the built extension, verified the hash utility and cleared the input.

These are hosted runner tests, not physical Windows-device tests, full installer verification, separate Edge/Brave tests or store certification. The Windows binaries are unsigned preview files. Independent audit and release approval remain separate stable-release requirements.

Browser tests use only synthetic inputs. The packages retain empty requested permissions and no live site inspection.
