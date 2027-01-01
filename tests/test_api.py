"""Integration suite against a local PHP instance, never an external target."""
import base64,json,os,shutil,socket,subprocess,sys,tempfile,time,unittest
from pathlib import Path
from urllib.request import Request,urlopen
from urllib.error import HTTPError
ROOT=Path(__file__).resolve().parents[1]
PHP=shutil.which("php")
if os.environ.get("SECLENS_REQUIRE_PHP")=="1" and not PHP:
    raise RuntimeError("PHP required for integration gate")

@unittest.skipUnless(PHP,"PHP CLI is not installed")
class ApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory()
        cls.token=os.urandom(32).hex()
        with socket.socket() as sock:sock.bind(("127.0.0.1",0));cls.port=sock.getsockname()[1]
        cls.base=f"http://127.0.0.1:{cls.port}"
        env=dict(os.environ,SECLENS_API_TOKEN=cls.token,SECLENS_STORE_KEY=base64.b64encode(os.urandom(32)).decode(),SECLENS_DATA_DIR=cls.temp.name,SECLENS_PYTHON=sys.executable)
        cls.proc=subprocess.Popen([PHP,"-S",f"127.0.0.1:{cls.port}","-t",str(ROOT/"api/public"),str(ROOT/"api/public/index.php")],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,env=env)
        for _ in range(60):
            try:
                with urlopen(cls.base+"/api/v1/health",timeout=1) as r:
                    if r.status==200:return
            except OSError:time.sleep(.1)
        cls.proc.terminate();raise RuntimeError("PHP service failed to start")
    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate();cls.proc.wait(timeout=5);cls.temp.cleanup()
    def call(self,path,method="GET",body=None,token=True,headers=None):
        h={"Authorization":"Bearer "+self.token} if token else {}
        h.update(headers or {})
        data=None
        if body is not None:data=json.dumps(body).encode();h["Content-Type"]="application/json"
        req=Request(self.base+path,data=data,headers=h,method=method)
        try:
            with urlopen(req,timeout=25) as r:return r.status,r.read(),r.headers
        except HTTPError as e:return e.code,e.read(),e.headers
    def create(self):
        code,data,_=self.call("/api/v1/projects","POST",{"name":"SyntheticAuditName","scope":["https://example.test"],"authorized":True})
        self.assertEqual(code,201,data);return json.loads(data)["project"]["id"]
    def test_auth_and_origin(self):
        self.assertEqual(self.call("/api/v1/projects",token=False)[0],401)
        self.assertEqual(self.call("/api/v1/projects",headers={"Origin":"https://other.test"})[0],403)
        self.assertEqual(self.call("/api/v1/projects","POST",{"name":"no-consent","scope":[]})[0],400)
    def test_analysis_and_scope(self):
        pid=self.create()
        data={"log":{"entries":[{"request":{"method":"GET","url":"https://example.test/a?secret=SYNTHETICSECRET"},"response":{"status":200}},{"request":{"method":"GET","url":"https://other.test/a"},"response":{"status":200}}]}}
        code,raw,_=self.call("/api/v1/analyze","POST",{"schema_version":1,"authorized":True,"module":"har","data":data,"project_id":pid})
        self.assertEqual(code,200,raw);r=json.loads(raw);self.assertEqual(r["analysis"]["result"]["excluded_by_scope"],1);self.assertNotIn(b"SYNTHETICSECRET",raw)
        self.assertEqual(self.call("/api/v1/projects/"+pid)[0],200)
    def test_encryption_report_backup_restore(self):
        pid=self.create()
        code,raw,_=self.call("/api/v1/analyze","POST",{"schema_version":1,"authorized":True,"module":"headers","data":{"headers":{"Authorization":"SYNTHETICSECRET","cache-control":"no-store"}},"project_id":pid})
        self.assertEqual(code,200,raw)
        for fmt in ("pdf","json","html","md","csv","txt"):
            code,raw,h=self.call(f"/api/v1/projects/{pid}/report?format={fmt}")
            self.assertEqual(code,200,raw[:300]);self.assertIn("attachment",h["Content-Disposition"]);self.assertNotIn(b"SYNTHETICSECRET",raw)
            if fmt=="pdf":self.assertTrue(raw.startswith(b"%PDF"))
        self.assertEqual(self.call(f"/api/v1/projects/{pid}/report?format=json",token=False)[0],401)
        code,raw,_=self.call(f"/api/v1/projects/{pid}/backup");self.assertEqual(code,200)
        backup=json.loads(raw)["backup"];self.assertNotIn("SyntheticAuditName",backup)
        bad=("A" if backup[0]!="A" else "B")+backup[1:]
        self.assertEqual(self.call("/api/v1/projects/restore","POST",{"backup":bad,"authorized":True})[0],400)
        code,raw,_=self.call("/api/v1/projects/restore","POST",{"backup":backup,"authorized":True})
        self.assertEqual(code,201,raw);self.assertNotEqual(json.loads(raw)["project"]["id"],pid)
        db=(Path(self.temp.name)/"projects.sqlite").read_bytes();self.assertNotIn(b"SyntheticAuditName",db);self.assertNotIn(b"SYNTHETICSECRET",db)
    def test_snapshot_comparison(self):
        pid=self.create()
        for policy in ("no-store","private"):
            code,raw,_=self.call("/api/v1/analyze","POST",{"schema_version":1,"authorized":True,"module":"cache","data":{"headers":{"cache-control":policy}},"project_id":pid})
            self.assertEqual(code,200,raw)
        code,raw,_=self.call(f"/api/v1/projects/{pid}/compare","POST",{"before":0,"after":1})
        self.assertEqual(code,200,raw);self.assertFalse(json.loads(raw)["comparison"]["identical"])
    def test_invalid_routes(self):
        self.assertEqual(self.call("/api/v1/projects/notvalid")[0],404)
        self.assertEqual(self.call("/api/v1/analyze","POST",{"schema_version":1,"authorized":True,"module":"not-real","data":{}})[0],400)
if __name__=="__main__":unittest.main()
