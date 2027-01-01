import base64,json,subprocess,sys,tempfile,unittest,zipfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"core"))
from engine import analyze,Invalid
from advanced import compare
from utilities import transform
from seclens_sdk import Client
def run(m,d):return analyze({"schema_version":1,"authorized":True,"module":m,"data":d})
class Phase56(unittest.TestCase):
    def test_technology(self):self.assertEqual(run("technology",{"components":[{"kind":"runtime","version":"PRIVATE"}]})["result"]["category_counts"],{"runtime":1})
    def test_dependencies(self):self.assertEqual(run("dependencies",{"dependencies":{"sample":"PRIVATE"}})["result"]["dependency_counts"]["dependencies"],1)
    def test_dom(self):
        x=run("dom",{"document":"<form action='/private'><input value='SECRET'><script src='private.js'></script></form>"})
        self.assertEqual(x["result"]["counts"]["form"],1);self.assertNotIn("SECRET",str(x));self.assertNotIn("private.js",str(x))
    def test_websocket(self):self.assertNotIn("PRIVATE",str(run("websocket",{"messages":[{"direction":"sent","data":"PRIVATE"}]})))
    def test_soap(self):self.assertEqual(run("soap",{"document":"<Envelope xmlns='http://www.w3.org/2003/05/soap-envelope'/>"})["result"]["document_kind"],"SOAP 1.2")
    def test_soap_dtd(self):
        with self.assertRaises((Invalid,ValueError)):run("soap",{"document":"<!DOCTYPE x><x/>"})
    def test_sse(self):self.assertNotIn("PRIVATE",str(run("sse",{"document":"data: PRIVATE"})))
    def test_oauth(self):self.assertNotIn("PRIVATE",str(run("oauth",{"pkce_configured":True,"token":"PRIVATE"})))
    def test_refs(self):self.assertEqual(run("references",{"ids":["CWE-79","PRIVATE","CWE-79"]})["result"]["identifiers"],["CWE-79"])
    def test_compare(self):
        a=run("technology",{"components":[]});b=run("technology",{"components":[{"kind":"runtime"}]})
        self.assertFalse(compare(a,b)["identical"]);self.assertTrue(compare(a,a)["identical"])
        with self.assertRaises(Invalid):compare(a,run("references",{}))
    def test_utilities(self):
        self.assertEqual(transform("base64-decode",transform("base64-encode","test")),"test")
        self.assertEqual(len(transform("sha256","test")),64)
    def test_sdk_input(self):
        c=Client("x"*32)
        with self.assertRaises(ValueError):c.analyze("headers",{"headers":{}})
        with self.assertRaises(ValueError):c.report("../../private")
    def test_cli_end_to_end(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t);(p/"sample.json").write_text('{"headers":{"Cache-Control":"no-store"}}')
            exe=[sys.executable,str(ROOT/"core/seclens_cli.py")]
            subprocess.run(exe+["analyze","headers",str(p/"sample.json"),"--authorized","--output",str(p/"snapshot.json")],check=True)
            subprocess.run(exe+["report",str(p/"snapshot.json"),"--output",str(p/"report.pdf")],check=True)
            self.assertTrue((p/"report.pdf").read_bytes().startswith(b"%PDF"))
    def test_extension_build(self):
        subprocess.run([sys.executable,str(ROOT/"scripts/build_extensions.py")],check=True,capture_output=True)
        for b in ("chromium","firefox"):
            with zipfile.ZipFile(ROOT/f"dist/WSI-SecLens-{b}-0.6.0.zip") as z:
                m=json.loads(z.read("manifest.json"));self.assertEqual(m["permissions"],[]);self.assertNotIn("host_permissions",m);self.assertIn("jwt.js",z.namelist())
if __name__=="__main__":unittest.main()
