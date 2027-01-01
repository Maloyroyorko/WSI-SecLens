"""Offline owner-supplied metadata summaries, no network operations."""
import re
from collections import Counter
from html.parser import HTMLParser
from xml.etree import ElementTree as ET
from urllib.parse import urlsplit

NEW_MODULES=("technology","dependencies","dom","websocket","soap","sse","oauth","references")
def handlers():
    # Deferred import avoids circular initialization when engine is invoked as a script.
    from engine import obj,arr,string,need,observe,MAX,checked
    def summary(code,text,**data):
        return {**data,"observations":[observe(code,"informational",text)]}
    def technology(d,scope):
        counts=Counter()
        for item in arr(obj(d).get("components",[])):
            item=obj(item); kind=item.get("kind")
            counts[kind if kind in ("framework","runtime","cms","library","server","other") else "other"]+=1
        return summary("technology.source","Owner-declared component categories; no remote identification or vulnerability matching.",category_counts=dict(counts))
    def dependencies(d,scope):
        d=obj(d);groups={}
        for k in ("dependencies","devDependencies","peerDependencies","optionalDependencies"):
            v=obj(d.get(k,{})); groups[k]=len(v)
        return summary("dependency.metadata","Imported manifest counts; no install, version reconnaissance or advisory matching.",dependency_counts=groups)
    class Structure(HTMLParser):
        def __init__(self):
            super().__init__(convert_charrefs=False);self.counts=Counter()
        def handle_starttag(self,tag,attrs):
            if tag not in ("form","script","iframe","input","link","img"):return
            self.counts[tag]+=1; a=dict(attrs)
            if tag=="script":
                self.counts["external_script" if "src" in a else "inline_script"]+=1
                if "src" in a and "integrity" in a:self.counts["script_integrity_present"]+=1
            if tag=="iframe" and "sandbox" in a:self.counts["frame_sandbox_present"]+=1
            if tag=="form":
                self.counts["form_action_present" if a.get("action") else "form_action_absent"]+=1
    def dom(d,scope):
        p=Structure();p.feed(string(obj(d).get("document",""),MAX));p.close()
        return summary("dom.structure","Structural counts from imported HTML; no rendering, script execution, form submission, or extraction of values.",counts=dict(p.counts))
    def websocket(d,scope):
        counts=Counter()
        for r in arr(obj(d).get("messages",[])):
            r=obj(r); k=r.get("direction"); counts[k if k in ("sent","received") else "unknown"]+=1
        return summary("websocket.metadata","Recorded direction counts only; payloads and endpoints discarded.",direction_counts=dict(counts))
    def soap(d,scope):
        text=string(obj(d).get("document",""),MAX)
        need(not re.search(r"<!\s*(DOCTYPE|ENTITY)",text,re.I),"DTD/entities disabled")
        try: root=ET.fromstring(text)
        except ET.ParseError: raise ValueError("Malformed XML") from None
        ns=root.tag.split("}")[0].lstrip("{") if "}" in root.tag else ""
        kind={"http://schemas.xmlsoap.org/soap/envelope/":"SOAP 1.1","http://www.w3.org/2003/05/soap-envelope":"SOAP 1.2"}.get(ns,"other XML")
        count=sum(1 for _ in root.iter())
        return summary("soap.metadata","Imported XML only; no remote WSDL resolution or message replay.",document_kind=kind,element_count=count)
    def sse(d,scope):
        counts=Counter()
        for line in string(obj(d).get("document",""),MAX).splitlines()[:20000]:
            if line.startswith(":"):counts["comment"]+=1
            elif ":" in line:
                field=line.split(":",1)[0]
                counts[field if field in ("event","data","id","retry") else "other"]+=1
        return summary("sse.metadata","SSE field counts; event data and IDs discarded.",field_counts=dict(counts))
    def oauth(d,scope):
        d=obj(d); flags={k:d.get(k) is True for k in ("pkce_configured","state_used","nonce_used","exact_redirect_matching","issuer_validation")}
        return summary("oauth.declaration","Developer-declared identity controls; these flags do not establish effectiveness. No tokens, endpoints or active flows.",declared_controls=flags)
    def references(d,scope):
        ids=[]
        for v in arr(obj(d).get("ids",[])):
            if isinstance(v,str) and re.fullmatch(r"(?:CVE-[0-9]{4}-[0-9]{4,12}|CWE-[0-9]{1,6})",v):ids.append(v)
        return summary("references.import","Identifiers are syntax-checked only; consult official records. No matching of target versions.",identifiers=sorted(set(ids))[:250])
    return dict(zip(NEW_MODULES,(technology,dependencies,dom,websocket,soap,sse,oauth,references)))

def compare(a,b):
    from engine import obj,need,checked,MODULES
    a=obj(checked(a));b=obj(checked(b)); m=a.get("module")
    need(a.get("schema_version")==b.get("schema_version")==1 and m==b.get("module") and m in MODULES,"Compare snapshots from the same module")
    x=obj(a.get("result"));y=obj(b.get("result"))
    # Count differences without echoing previous/new values or user-controlled field names.
    keys=set(x)|set(y)
    return {"schema_version":1,"module":m,"added_fields":len(set(y)-set(x)),"removed_fields":len(set(x)-set(y)),"changed_fields":sum(k in x and k in y and x[k]!=y[k] for k in keys),"identical":x==y,"interpretation":"Differences in provided evidence, not proof of security regression."}
