"""Execute the actual packaged Windows CLI and desktop application."""
import json,os,subprocess,tempfile,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
if os.name!="nt":raise SystemExit("Requires native Windows.")
cli=ROOT/"dist/WSI-SecLens-CLI.exe";desktop=ROOT/"dist/WSI-SecLens-Desktop.exe"
for exe in (cli,desktop):
    assert exe.is_file() and exe.stat().st_size>10000
    with exe.open("rb") as f:assert f.read(2)==b"MZ"
with tempfile.TemporaryDirectory() as tmp:
    p=Path(tmp);(p/"fixture.json").write_text('{"headers":{"Cache-Control":"no-store"}}')
    subprocess.run([str(cli),"analyze","headers",str(p/"fixture.json"),"--authorized","--output",str(p/"result.json")],check=True,timeout=90)
    assert json.loads((p/"result.json").read_text())["module"]=="headers"
    subprocess.run([str(cli),"report",str(p/"result.json"),"--output",str(p/"report.pdf")],check=True,timeout=90)
    assert (p/"report.pdf").read_bytes().startswith(b"%PDF")
    marker=p/"desktop-smoke.json"
    subprocess.run([str(desktop),"--smoke-test",str(marker)],check=True,timeout=90)
    assert json.loads(marker.read_text())=={"window_initialized":True,"artifact_analysis":True}
print("Windows packaged CLI analysis/PDF and desktop initialization passed.")
