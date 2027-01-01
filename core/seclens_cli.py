import argparse,base64,json,os,sys
from pathlib import Path
from engine import analyze,MODULES,MAX
from advanced import compare
from reports import report,FORMATS
from utilities import transform
from seclens_sdk import Client

def read(path):
    with open(path,"rb") as f:
        raw=f.read(MAX+1)
    if len(raw)>MAX:raise ValueError("Input exceeds 512 KiB")
    return json.loads(raw)
def save(path,data):
    with open(path,"xb") as f:f.write(data)
def as_json(x):return json.dumps(x,indent=2,ensure_ascii=False).encode()
def main(argv=None):
    parser=argparse.ArgumentParser(prog="wsi-seclens",description="Local owner-supplied evidence analysis")
    sub=parser.add_subparsers(dest="cmd",required=True)
    a=sub.add_parser("analyze");a.add_argument("module",choices=MODULES);a.add_argument("artifact");a.add_argument("--authorized",action="store_true",required=True);a.add_argument("--output");a.add_argument("--project");a.add_argument("--port",type=int,default=8765)
    r=sub.add_parser("report");r.add_argument("snapshots",nargs="+");r.add_argument("--format",choices=sorted(FORMATS),default="pdf");r.add_argument("--name",default="Local review");r.add_argument("--output",required=True)
    c=sub.add_parser("compare");c.add_argument("before");c.add_argument("after")
    u=sub.add_parser("utility");u.add_argument("operation",choices=["sha256","base64-encode","base64-decode","json-format","timestamp"]);u.add_argument("file")
    p=sub.add_parser("projects");p.add_argument("--port",type=int,default=8765)
    d=sub.add_parser("download");d.add_argument("project");d.add_argument("--format",choices=sorted(FORMATS),default="pdf");d.add_argument("--module",choices=["all",*MODULES],default="all");d.add_argument("--port",type=int,default=8765);d.add_argument("--output",required=True)
    args=parser.parse_args(argv)
    try:
        if args.cmd=="analyze":
            artifact=read(args.artifact)
            if args.project: result=Client(os.environ.get("SECLENS_API_TOKEN",""),args.port).analyze(args.module,artifact,args.project,authorized=args.authorized)["analysis"]
            else:result=analyze({"schema_version":1,"authorized":args.authorized,"module":args.module,"data":artifact})
            if args.output:save(args.output,as_json(result))
            else:print(as_json(result).decode())
        elif args.cmd=="report":
            if len(args.snapshots)>30:raise ValueError("Too many snapshots")
            snapshots=[read(p) for p in args.snapshots]
            if len(as_json(snapshots))>MAX:raise ValueError("Combined snapshots too large")
            result=report({"format":args.format,"project":{"name":args.name},"snapshots":snapshots,"module":"all"})
            save(args.output,base64.b64decode(result["bytes_base64"]))
        elif args.cmd=="compare":print(as_json(compare(read(args.before),read(args.after))).decode())
        elif args.cmd=="utility":
            with open(args.file,"rb") as f: text=f.read(262145).decode()
            print(transform(args.operation,text))
        elif args.cmd=="projects":print(as_json(Client(os.environ.get("SECLENS_API_TOKEN",""),args.port).projects()).decode())
        else:save(args.output,Client(os.environ.get("SECLENS_API_TOKEN",""),args.port).report(args.project,args.format,args.module))
        return 0
    except Exception:
        print("Operation failed. Check the artifact, authorization, limits, API connection or output path.",file=sys.stderr);return 1
if __name__=="__main__":sys.exit(main())
