from pathlib import Path
import json,zipfile,hashlib
ROOT=Path(__file__).resolve().parents[1]
def main():
    out=ROOT/"dist";out.mkdir(exist_ok=True)
    for target in ("chromium","firefox"):
        files={p.name:p.read_bytes() for p in (ROOT/"extension").iterdir() if p.is_file()}
        files["jwt.js"]=(ROOT/"api/public/jwt.js").read_bytes()
        manifest=json.loads(files["manifest.json"])
        if target=="firefox":manifest["browser_specific_settings"]={"gecko":{"id":"seclens@websecurityinsights.my.id","strict_min_version":"121.0"}}
        files["manifest.json"]=json.dumps(manifest,indent=2).encode()
        artifact=out/f"WSI-SecLens-{target}-0.6.0.zip"
        with zipfile.ZipFile(artifact,"w",zipfile.ZIP_DEFLATED) as z:
            for name,data in sorted(files.items()):
                item=zipfile.ZipInfo(name,(2027,1,1,0,0,0));item.compress_type=zipfile.ZIP_DEFLATED;z.writestr(item,data)
        print(artifact.name,hashlib.sha256(artifact.read_bytes()).hexdigest())
if __name__=="__main__":main()
