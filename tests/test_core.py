import base64, gzip, io, json, subprocess, sys, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"core"))
from engine import analyze,Invalid,MODULES,MAX,route
from reports import report

def run(module,data,scope=None):
    r={"schema_version":1,"authorized":True,"module":module,"data":data}
    if scope is not None:r["scope"]=scope
    return analyze(r)["result"]

class CoreTests(unittest.TestCase):
    def test_headers(self):
        r=run("headers",{"headers":[{"name":"Content-Type","value":"text/html"},{"name":"Content-Type","value":"x"},{"name":"Authorization","value":"SECRET"}]})
        self.assertEqual(r["duplicate_count"],1);self.assertNotIn("SECRET",json.dumps(r))
    def test_headers_case(self):
        r=run("headers",{"headers":{"X-Content-Type-Options":"nosniff"}})
        self.assertEqual(next(x for x in r["observations"] if x["rule"]=="header.x-content-type-options")["status"],"observed")
    def test_header_bad(self):
        with self.assertRaises(Invalid):run("headers",{"headers":{"Bad\nHeader":"x"}})
    def test_csp(self):
        r=run("csp",{"headers":{"Content-Security-Policy":"script-src 'unsafe-inline' 'nonce-SECRET'; frame-ancestors 'none'"}})
        self.assertTrue(r["policies"][0]["directives"]["script-src"]["unsafe_inline"]);self.assertNotIn("SECRET",str(r))
    def test_cors(self):
        r=run("cors",{"headers":{"Access-Control-Allow-Origin":"*","Access-Control-Allow-Credentials":"true"}})
        self.assertTrue(r["credentials_enabled"]);self.assertEqual(r["origin_policy"],"wildcard")
    def test_cache(self):
        self.assertIn("no-store",run("cache",{"headers":{"cache-control":"private,no-store"}})["directives"])
    def test_infra(self):
        self.assertTrue(run("infrastructure",{"headers":{"via":"private-value"}})["indicators"]["proxy_metadata"])
        self.assertNotIn("private-value",str(run("infrastructure",{"headers":{"via":"private-value"}})))
    def test_tls(self):
        self.assertEqual(run("tls",{"protocol":"TLS 1.2","not_after":"2000-01-01T00:00:00Z"})["expiry_status"],"expired")
    def test_cookies(self):
        r=run("cookies",{"cookies":[{"name":"secret-name","value":"SECRET","httpOnly":True,"sameSite":"Lax"}]})
        self.assertNotIn("SECRET",str(r));self.assertNotIn("secret-name",str(r));self.assertEqual(r["cookies"][0]["sameSite"],"lax")
    def test_storage(self):
        r=run("storage",{"localStorage":{"secret":"SECRET"}});self.assertEqual(r["counts"]["localStorage"],1);self.assertNotIn("SECRET",str(r))
    def har(self,url):
        return {"log":{"entries":[{"request":{"method":"GET","url":url,"headers":[{"name":"Authorization","value":"SECRET"}],"postData":{"text":"SECRET"}},"response":{"status":200,"content":{"text":"SECRET"}}}]}}
    def test_har(self):
        r=run("har",self.har("https://example.test/items/123?token=SECRET"),["https://example.test"])
        self.assertEqual(r["endpoints"][0]["route_template"],"/items/{segment}")
        self.assertNotIn("SECRET",str(r));self.assertNotIn("example.test",str(r))
    def test_scope(self):
        self.assertEqual(run("api",self.har("https://unapproved.test/a"),["https://example.test"])["excluded_by_scope"],1)
    def test_route_redaction(self):
        self.assertEqual(route("/reset/SECRET?token=SECRET"),"/reset/{redacted}")
    def test_graphql(self):
        r=run("graphql",{"operations":[{"type":"query","variables":{"secret":"SECRET"}}],"schema":{"types":[{"kind":"OBJECT"}]}})
        self.assertEqual(r["operations"][0]["variable_count"],1);self.assertNotIn("SECRET",str(r))
    def test_openapi(self):
        r=run("openapi",{"openapi":"3.1.0","paths":{"/things/{id}":{"get":{"responses":{"200":{}}}}},"$ref":"https://invalid.test/remote"})
        self.assertEqual(r["external_reference_count"],1);self.assertNotIn("invalid.test",str(r))
    def test_yaml(self):
        r=run("openapi",{"document":"openapi: 3.0.0\npaths: {}\n"});self.assertEqual(r["specification"],"3.0.0")
    def test_yaml_alias_rejected(self):
        with self.assertRaises(Invalid):run("openapi",{"document":"openapi: 3.0.0\npaths: &x {}\nother: *x\n"})
    def test_openapi_bad(self):
        with self.assertRaises(Invalid):run("openapi",{"openapi":"4.0.0"})
    def test_urls(self):
        r=run("urls",{"urls":["https://example.test/items/123?a=SECRET","https://example.test/items/124","https://other.test/"]},["https://example.test"])
        self.assertEqual(r["route_templates"],["/items/{segment}"]);self.assertEqual(r["excluded_by_scope"],1)
    def test_robots(self):
        r=run("robots",{"document":"User-agent: *\nDisallow: /secret\nSitemap: https://example.test/sitemap.xml"})
        self.assertEqual(r["directive_counts"]["disallow"],1);self.assertNotIn("/secret",str(r))
    def test_sitemap(self):
        xml="<urlset><url><loc>https://example.test/a</loc></url></urlset>"
        self.assertEqual(run("sitemap",{"document":xml})["route_templates"],["/a"])
        self.assertEqual(run("sitemap",{"gzip_base64":base64.b64encode(gzip.compress(xml.encode())).decode()})["route_templates"],["/a"])
    def test_sitemap_xxe(self):
        with self.assertRaises(Invalid):run("sitemap",{"document":"<!DOCTYPE x [<!ENTITY e 'fake'>]><urlset/>"})
    def test_gzip_limit(self):
        payload=base64.b64encode(gzip.compress(b"a"*(MAX+1))).decode()
        with self.assertRaises(Invalid):run("sitemap",{"gzip_base64":payload})
    def test_admin_manifest(self):
        with self.assertRaises(Invalid):run("admin-routes",{"source":"unknown","routes":[]})
        r=run("admin-routes",{"source":"owner-manifest","routes":[{"path":"/management/settings","category":"admin"}]})
        self.assertEqual(r["routes"][0]["category"],"admin")
    def test_consent(self):
        with self.assertRaises(Invalid):analyze({"schema_version":1,"module":"headers","authorized":False,"data":{}})
    def test_unknown(self):
        with self.assertRaises(Invalid):run("unknown",{})
    def test_depth(self):
        v={};p=v
        for _ in range(40):p["a"]={};p=p["a"]
        with self.assertRaises(Invalid):run("headers",v)
    def test_report(self):
        sample=analyze({"schema_version":1,"module":"headers","authorized":True,"data":{"headers":{"Authorization":"SECRET"}}})
        for fmt in ("json","html","pdf","md","csv","txt"):
            result=report({"format":fmt,"project":{"name":"<script>Test</script>"},"snapshots":[sample],"module":"all"})
            data=base64.b64decode(result["bytes_base64"])
            self.assertNotIn(b"SECRET",data)
            if fmt=="pdf":self.assertTrue(data.startswith(b"%PDF"))
            if fmt=="html":self.assertNotIn(b"<script>",data);self.assertIn(b"&lt;script&gt;",data)
            if fmt=="json":self.assertEqual(json.loads(data)["modules_included"],["headers"])
    def test_report_module(self):
        r=report({"format":"json","module":"csp","project":{"name":"sample"},"snapshots":[]})
        self.assertEqual(json.loads(base64.b64decode(r["bytes_base64"]))["snapshots"],[])
    def test_csv_injection(self):
        r=report({"format":"csv","project":{"name":"=FORMULA()"},"snapshots":[]})
        self.assertIn(b"'=FORMULA()",base64.b64decode(r["bytes_base64"]))
    def test_cli(self):
        p=subprocess.run([sys.executable,str(Path(__file__).resolve().parents[1]/"core"/"engine.py")],input=b"{}",capture_output=True)
        self.assertNotEqual(p.returncode,0);self.assertFalse(json.loads(p.stdout)["ok"])
if __name__=="__main__":unittest.main()
