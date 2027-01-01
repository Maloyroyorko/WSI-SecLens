"""Optional local Chromium UI smoke test with mocked API (not PHP integration)."""
import json,threading,functools,os,tempfile
from pathlib import Path
from http.server import ThreadingHTTPServer,SimpleHTTPRequestHandler
from playwright.sync_api import sync_playwright

ROOT=Path(__file__).resolve().parents[1]
pid="0"*32
project={"id":pid,"name":"Synthetic review","scope":["https://example.test"],"snapshot_count":1}
analysis={"schema_version":1,"module":"har","source":"user-supplied artifact","generated_at":"2027-01-01T00:00:00Z","result":{"observations":[],"endpoints":[]}}
class Quiet(SimpleHTTPRequestHandler):
    def log_message(self,*args):pass
server=ThreadingHTTPServer(("127.0.0.1",0),functools.partial(Quiet,directory=str(ROOT/"api/public")))
threading.Thread(target=server.serve_forever,daemon=True).start()
try:
    with sync_playwright() as p:
        browser=p.chromium.launch(executable_path=os.environ.get("SECLENS_CHROMIUM") or None,headless=True)
        page=browser.new_page(viewport={"width":1280,"height":900},accept_downloads=True)
        errors=[];page.on("pageerror",lambda e:errors.append(str(e)))
        def api(route):
            req=route.request
            url=req.url
            assert req.headers["authorization"]=="Bearer synthetic-local-test-token"
            if "/modules" in url:body={"modules":[]}
            elif "/analyze" in url:
                assert "SYNTHETICSECRET" not in req.post_data
                body={"analysis":analysis,"project":project}
            elif "/report?" in url:
                return route.fulfill(status=200,content_type="application/pdf",body=b"%PDF-1.4\n% mock UI-only")
            else:body={"projects":[project],"project":project}
            route.fulfill(status=200,content_type="application/json",body=json.dumps(body))
        page.route("**/api/v1/**",api)
        page.goto(f"http://127.0.0.1:{server.server_port}/")
        page.locator("#token").fill("synthetic-local-test-token")
        page.locator("#connect").click()
        page.wait_for_function("document.querySelector('#project').options.length === 2")
        page.locator("#module").select_option("har")
        page.locator("#project").select_option(pid)
        page.locator("#artifact").fill(json.dumps({"log":{"entries":[{"request":{"method":"GET","url":"https://example.test/a?secret=SYNTHETICSECRET","headers":[{"name":"Authorization","value":"SYNTHETICSECRET"}]},"response":{"status":200}}]}}))
        page.locator("#authorized").check();page.locator("#analyze").click()
        page.wait_for_function("document.querySelector('#result').textContent.includes('user-supplied artifact')")
        page.screenshot(path=str(Path(tempfile.gettempdir())/"seclens-ui.png"))
        page.get_by_role("button",name="Projects & reports").click()
        page.locator("#report-project").select_option(pid)
        with page.expect_download() as d:page.locator("#full-report").click()
        assert d.value.suggested_filename=="seclens-report.pdf"
        page.get_by_role("button",name="Dark mode").click()
        page.screenshot(path=str(Path(tempfile.gettempdir())/"seclens-ui-dark.png"))
        assert not errors,errors
        browser.close()
    print("Chromium UI smoke: mock API, HAR input minimization, analysis result, report download and theme passed.")
finally:server.shutdown()
