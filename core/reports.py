"""Bounded report rendering from minimized SecLens snapshots."""
import base64,csv,html,io,json
from datetime import datetime,timezone
from xml.sax.saxutils import escape
from engine import checked,obj,arr,need,string,MODULES
FORMATS={"pdf","html","json","md","csv","txt"}

def flatten(x,prefix=""):
    if isinstance(x,dict):
        for k,v in x.items():yield from flatten(v, f"{prefix}.{k}" if prefix else k)
    elif isinstance(x,list):
        for i,v in enumerate(x):yield from flatten(v,f"{prefix}[{i+1}]")
        if not x:yield prefix,"(none)"
    else:yield prefix,str(x) if x is not None else "(none)"

def cell(s):
    s=str(s)
    return "'"+s if s.lstrip().startswith(("=","+","-","@","\t","\r","\n")) else s

def report(req):
    checked(req); fmt=req.get("format","pdf");need(fmt in FORMATS,"Unsupported format")
    project=obj(req.get("project"));records=arr(req.get("snapshots",[]));need(len(records)<=30,"Too many snapshots")
    selected=req.get("module","all");need(selected=="all" or selected in MODULES,"Invalid module")
    relevant=[obj(r) for r in records if selected=="all" or obj(r).get("module")==selected]
    for r in relevant:need(r.get("schema_version")==1 and r.get("module") in MODULES,"Invalid snapshot")
    covered=sorted({r["module"] for r in relevant})
    content={"title":"WSI SecLens - Evidence assessment","project":string(project.get("name","Unnamed"),100),
             "generated_at":datetime.now(timezone.utc).isoformat(),"modules_included":covered,
             "modules_not_included":[m for m in MODULES if m not in covered],
             "scope":"Owner-provided artifacts; no active target testing.",
             "limitations":"Observations are not confirmed vulnerabilities. Missing modules have no assessment data. JWT verification is browser-local and not included.",
             "snapshots":relevant}
    lines=[("Project",content["project"]),("Generated",content["generated_at"]),("Scope",content["scope"]),("Limitations",content["limitations"]),("Modules included",", ".join(covered) or "(none)"),("Modules not included",", ".join(content["modules_not_included"]) or "(none)")]
    for i,r in enumerate(relevant):
        lines += [(f"Snapshot {i+1}: {r['module']}","Imported evidence"),*list(flatten(r.get("result",{})))]
    need(len(lines)<=10000,"Report too large")
    if fmt=="json": data=json.dumps(content,indent=2,ensure_ascii=False).encode()
    elif fmt=="csv":
        buff=io.StringIO(newline=""); writer=csv.writer(buff);writer.writerow(["Field","Value"]);writer.writerows((cell(a),cell(b)) for a,b in lines);data=buff.getvalue().encode("utf-8-sig")
    elif fmt=="html":
        rows="".join(f"<tr><th>{html.escape(a)}</th><td>{html.escape(b)}</td></tr>" for a,b in lines)
        data=('<!doctype html><html lang="en"><meta charset="utf-8"><title>WSI SecLens report</title><style>body{font:16px system-ui;margin:2rem;color:#151515}table{border-collapse:collapse;width:100%}th,td{border-bottom:1px solid #ddd;padding:8px;text-align:left;overflow-wrap:anywhere}th{width:30%}</style><h1>WSI SecLens assessment</h1><p>Maloy Roy Orko | Web Security Insights</p><table>'+rows+'</table></html>').encode()
    elif fmt=="pdf":
        from reportlab.lib.pagesizes import A4
        from reportlab.platypus import SimpleDocTemplate,Paragraph,Spacer
        from reportlab.lib.styles import getSampleStyleSheet
        buff=io.BytesIO();styles=getSampleStyleSheet()
        flow=[Paragraph("WSI SecLens - Evidence assessment",styles["Title"]),Paragraph("Maloy Roy Orko | Web Security Insights",styles["Normal"]),Spacer(1,12)]
        def safe(v):return escape(v).replace("\n"," ")
        for key,val in lines:
            flow.append(Paragraph("<b>"+safe(key)+"</b>: "+safe(val),styles["BodyText"]))
        SimpleDocTemplate(buff,pagesize=A4,title="WSI SecLens report").build(flow)
        data=buff.getvalue()
    else:
        def md(s):return str(s).replace("&","&amp;").replace("<","&lt;").replace(">","&gt;").replace("\n"," ").replace("|","\\|").replace("`","'").replace("[","\\[").replace("]","\\]")
        data=("# WSI SecLens assessment\nMaloy Roy Orko | Web Security Insights\n\n"+"\n".join(f"- {md(a)}: {md(b)}" for a,b in lines)).encode()
    need(len(data)<=2*1024*1024,"Rendered report too large")
    return {"format":fmt,"bytes_base64":base64.b64encode(data).decode("ascii"),"snapshot_count":len(relevant)}
