"""WSI SecLens offline evidence analysis. No network access is used."""
import base64, csv, gzip, io, json, re, sys, time, zlib
from collections import Counter
from datetime import datetime, timezone
from urllib.parse import urlsplit
from xml.etree import ElementTree as ET

MAX = 512 * 1024
CAP = 250
from advanced import NEW_MODULES
MODULES = ("headers","csp","cors","cache","infrastructure","tls","cookies","storage","har","api","graphql","openapi","urls","robots","sitemap","admin-routes") + NEW_MODULES

class Invalid(ValueError):
    pass

def need(condition, message="Invalid artifact"):
    if not condition: raise Invalid(message)

def obj(x):
    need(isinstance(x,dict),"Expected an object"); return x
def arr(x):
    need(isinstance(x,list),"Expected an array")
    need(len(x)<=1000,"Too many records"); return x
def string(x,limit=4096):
    need(isinstance(x,str) and len(x)<=limit,"Invalid or oversized text")
    return x
def checked(x,depth=0):
    need(depth<=32,"Document too deeply nested")
    if isinstance(x,dict):
        need(len(x)<=1000,"Too many object keys")
        for k,v in x.items(): string(k,256); checked(v,depth+1)
    elif isinstance(x,list):
        for v in arr(x): checked(v,depth+1)
    elif isinstance(x,str): string(x,MAX)
    elif isinstance(x,float): need(abs(x)<1e16,"Invalid number")
    else: need(x is None or isinstance(x,(int,bool)),"Invalid data type")
    return x

def clean(s,limit=96):
    if not isinstance(s,str): return ""
    return re.sub(r"[^\w .:/{}*;,(\)\[\]+\-]", "_", s[:limit], flags=re.ASCII)

def label(s):
    return clean(s,64) or "(unnamed)"

def route(value):
    """Return a conservative path template, never query, credentials, or a full URL."""
    need(isinstance(value,str),"Invalid route")
    try: path=urlsplit(value).path
    except ValueError: raise Invalid("Invalid route") from None
    if not path.startswith("/"): path="/"+path
    parts=[]; redact_next=False
    for part in path.split("/")[:32]:
        if not part: continue
        if redact_next:
            parts.append("{redacted}");redact_next=False;continue
        redact_next=part.lower() in {"token","password","secret","session","reset","invite","apikey","api-key","code","credential"}
        if re.fullmatch(r"\{[A-Za-z_][A-Za-z0-9_]{0,30}\}",part):
            parts.append("{parameter}")
        elif (len(part)>32 or re.search(r"[0-9]{3,}",part) or re.fullmatch(r"[A-Fa-f0-9]{12,}",part) or not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_.\-]{0,31}",part)):
            parts.append("{segment}")
        else:
            parts.append(part.lower())
    return "/" + "/".join(parts)

def origin(value):
    try:
        p=urlsplit(value)
        if p.scheme not in ("http","https") or not p.hostname or p.username or p.password: return None
        host=p.hostname.lower()
        return f"{p.scheme}://{host}" + (f":{p.port}" if p.port and p.port != {"https":443,"http":80}[p.scheme] else "")
    except (ValueError,TypeError): return None

def in_scope(value,scope):
    # Relative owner-supplied routes are permitted; absolute URLs need the recorded scope.
    o=origin(value)
    if ("://" in value or value.startswith("//")) and o is None: return False
    return not o or scope is None or o in scope

def observe(code,status,summary,recommendation=None):
    r={"rule":code,"status":status,"summary":summary}
    if recommendation:r["recommendation"]=recommendation
    return r

def header_map(data):
    raw=obj(data).get("headers")
    out={}
    if isinstance(raw,dict): pairs=raw.items()
    else: pairs=[(obj(x).get("name"),obj(x).get("value")) for x in arr(raw)]
    for k,v in pairs:
        if not isinstance(k,str) or not re.fullmatch(r"[a-zA-Z0-9!#$%&'*+.^_`|~-]{1,100}",k): raise Invalid("Invalid header name")
        vs=v if isinstance(v,list) else [v]
        out.setdefault(k.lower(),[]).extend(string(t,8192) for t in vs)
    return out

def header(data,scope):
    h=header_map(data); findings=[]
    for name, advice in {
        "strict-transport-security":"For HTTPS deployments, configure HSTS after confirming HTTPS readiness.",
        "content-security-policy":"Define a policy appropriate to the application.",
        "x-content-type-options":"Set nosniff where appropriate.",
        "referrer-policy":"Choose a policy that limits unintended referral information.",
        "permissions-policy":"Restrict browser capabilities to those required."
    }.items():
        findings.append(observe("header."+name,"observed" if name in h else "review",f"{name}: {'present' if name in h else 'not present in supplied headers'}",advice if name not in h else None))
    findings.append(observe("header.framing","observed" if "x-frame-options" in h or any("frame-ancestors" in v.lower() for v in h.get("content-security-policy",[])) else "review","Framing policy presence reviewed","Configure framing policy for the application."))
    return {"header_count":len(h),"duplicate_count":sum(len(v)>1 for v in h.values()),"observations":findings}
def csp(data,scope):
    h=header_map(data); policies=[]
    for mode in ("content-security-policy","content-security-policy-report-only"):
        for value in h.get(mode,[])[:20]:
            dirs={}; duplicates=0
            for piece in value.split(";"):
                words=piece.strip().split()
                if not words or not re.fullmatch(r"[a-zA-Z0-9-]{1,80}",words[0]): continue
                name=words[0].lower()
                if name in dirs:duplicates+=1;continue
                dirs[name]={"source_count":len(words)-1,"wildcard":"*" in words[1:],"unsafe_inline":"'unsafe-inline'" in words[1:],"unsafe_eval":"'unsafe-eval'" in words[1:],"nonce_or_hash":any(t.startswith(("'nonce-","'sha256-","'sha384-","'sha512-")) for t in words[1:])}
            policies.append({"mode":"report-only" if mode.endswith("report-only") else "enforcing","directives":dirs,"duplicates":duplicates})
    findings=[observe("csp.presence","observed" if policies else "review","Supplied CSP policies reviewed" if policies else "No policy supplied")]
    if any(any(d["wildcard"] or d["unsafe_eval"] or d["unsafe_inline"] for d in p["directives"].values()) for p in policies):
        findings.append(observe("csp.sources","review","Broad or unsafe source expression observed; review effective policy semantics.","Use minimally permissive source lists."))
    return {"policies":policies,"observations":findings}
def cors(data,scope):
    h=header_map(data); origins=h.get("access-control-allow-origin",[]); credential=any(v.strip().lower()=="true" for v in h.get("access-control-allow-credentials",[]))
    wildcard=any(v.strip()=="*" for v in origins)
    return {"origin_policy":"wildcard" if wildcard else ("explicit" if origins else "not supplied"),"credentials_enabled":credential,"methods_count":sum(len(v.split(",")) for v in h.get("access-control-allow-methods",[])),"observations":[observe("cors.policy","review" if wildcard or len(origins)>1 else "observed","CORS response configuration reviewed; a single snapshot cannot establish origin validation.","Validate intended origins and credentials policies.")]}
def cache(data,scope):
    h=header_map(data); directives=set()
    for v in h.get("cache-control",[]): directives.update(a.split("=")[0].strip().lower() for a in v.split(","))
    known=sorted(directives.intersection({"private","public","no-store","no-cache","max-age","s-maxage","must-revalidate","immutable","stale-while-revalidate"}))
    return {"directives":known,"validator_present":any(k in h for k in ("etag","last-modified")),"vary_present":"vary" in h,"observations":[observe("cache.controls","review" if not directives or "public" in directives else "observed","Cache policy reviewed from supplied metadata; content sensitivity is not established.","Review cache policy against data classification.")]}
def infrastructure(data,scope):
    h=header_map(data)
    cats={"server_metadata":("server","x-powered-by"),"proxy_metadata":("via","forwarded"),"edge_cache_metadata":("age","x-cache","cache-status"),"request_correlation_metadata":("x-request-id","traceparent")}
    return {"indicators":{n:any(k in h for k in keys) for n,keys in cats.items()},"confidence":"indicative","observations":[observe("infra.limit","informational","Headers do not establish firewall, WAF or load-balancer topology.")]}
def tls(data,scope):
    d=obj(data); validity={}
    for k in ("not_before","not_after"):
        if k not in d:continue
        try: dt=datetime.fromisoformat(string(d[k],40).replace("Z","+00:00"));need(dt.tzinfo is not None,"Timestamp needs timezone")
        except ValueError: raise Invalid("Use ISO-8601 timestamp with timezone") from None
        validity[k]=dt.astimezone(timezone.utc).isoformat()
    protocol=d.get("protocol"); protocol=protocol if protocol in ("TLS 1.0","TLS 1.1","TLS 1.2","TLS 1.3") else "unknown"
    status="unknown"
    if "not_after" in validity:status="expired" if datetime.fromisoformat(validity["not_after"]) < datetime.now(timezone.utc) else "within expiry date"
    return {"protocol":protocol,"validity":validity,"expiry_status":status,"observations":[observe("tls.evidence","review" if status=="expired" or protocol in ("TLS 1.0","TLS 1.1") else "informational","Supplied certificate metadata only; trust chain not independently verified.")]}
def cookies(data,scope):
    records=[]
    for i,raw in enumerate(arr(obj(data).get("cookies",[]))[:CAP]):
        c=obj(raw); same=c.get("sameSite"); same=same.lower() if isinstance(same,str) else None
        records.append({"record":i+1,"secure":c.get("secure") is True,"httpOnly":c.get("httpOnly") is True,"sameSite":same if same in ("strict","lax","none") else "unspecified","persistent":c.get("persistent") is True})
    return {"cookies":records,"count":len(records),"observations":[observe("cookie.attributes","review" if any(not c["secure"] or c["sameSite"]=="unspecified" for c in records) else "observed","Review cookie attributes against intended usage; cookie names and values were discarded.")]}
def storage(data,scope):
    d=obj(data); counts={}
    for kind in ("localStorage","sessionStorage","indexedDB","cacheStorage","serviceWorkers"):
        raw=d.get(kind,[]); counts[kind]=len(raw) if isinstance(raw,(dict,list)) else 0
    return {"counts":counts,"observations":[observe("storage.metadata","informational","Only entry counts retained. Review data minimization and lifetime locally.")]}
METHODS={"GET","POST","PUT","PATCH","DELETE","HEAD","OPTIONS","TRACE","CONNECT"}
def endpoints(data,scope):
    entries=arr(obj(obj(data).get("log",{})).get("entries",[])); groups={}; excluded=0
    for e in entries:
        request=obj(obj(e).get("request",{})); response=obj(e.get("response",{})); url=string(request.get("url",""),4096)
        if not in_scope(url,scope):excluded+=1;continue
        method=string(request.get("method",""),12).upper()
        if method not in METHODS:continue
        path=route(url); key=(method,path)
        if key not in groups and len(groups)>=CAP:continue
        g=groups.setdefault(key,{"method":method,"route_template":path,"count":0,"statuses":[]})
        g["count"]+=1; status=response.get("status")
        if type(status) is int and 100<=status<=599 and status not in g["statuses"] and len(g["statuses"])<30:g["statuses"].append(status)
    return {"endpoints":list(groups.values()),"entry_count":len(entries),"excluded_by_scope":excluded,"observations":[observe("har.minimized","informational","Only method, normalized path, count and status codes retained. No request bodies, headers, credentials, hostnames or replay commands.")]}
def graphql(data,scope):
    d=obj(data); ops=[]
    for v in arr(d.get("operations",[]))[:CAP]:
        r=obj(v); kind=r.get("type")
        if kind not in ("query","mutation","subscription"):continue
        vars_=r.get("variables",{});ops.append({"type":kind,"variable_count":len(vars_) if isinstance(vars_,dict) else 0,"error_count":len(r.get("errors",[])) if isinstance(r.get("errors"),list) else 0})
    schema=d.get("schema",{}); schema=obj(schema)
    if "__schema" in schema:schema=obj(schema["__schema"])
    kinds=Counter()
    for t in arr(schema.get("types",[])):
        if isinstance(t,dict) and t.get("kind") in ("OBJECT","SCALAR","ENUM","INTERFACE","INPUT_OBJECT","UNION","LIST","NON_NULL"):kinds[t["kind"]]+=1
    return {"operations":ops,"schema_type_counts":dict(kinds),"observations":[observe("graphql.document","informational","Recorded operation and supplied schema metadata only; no queries, introspection requests or variable values.")]}
def load_doc(data):
    if isinstance(data,dict) and "document" in data:
        text=string(data["document"],MAX)
        try: return checked(json.loads(text))
        except json.JSONDecodeError:
            try:
                import yaml
                tokens=list(yaml.scan(text))
                need(len(tokens)<=30000,"YAML too complex")
                need(not any(isinstance(x,(yaml.tokens.AliasToken,yaml.tokens.AnchorToken,yaml.tokens.TagToken)) for x in tokens),"YAML aliases, anchors and tags disabled")
                return checked(yaml.safe_load(text))
            except Invalid:raise
            except Exception:raise Invalid("Invalid or unsupported specification") from None
    return data
def openapi(data,scope):
    d=obj(load_doc(data)); v=d.get("openapi",d.get("swagger"))
    need(isinstance(v,str) and (v=="2.0" or re.fullmatch(r"3\.[01]\.\d+",v)), "Expected Swagger 2.0 or OpenAPI 3.0/3.1")
    paths=obj(d.get("paths",{})); out=[]; remote_refs=0
    def refs(x):
        if isinstance(x,dict):
            return int(isinstance(x.get("$ref"),str) and not x["$ref"].startswith("#/"))+sum(refs(v) for v in x.values())
        if isinstance(x,list):return sum(refs(v) for v in x)
        return 0
    remote_refs=refs(d)
    for p,item in paths.items():
        if not p.startswith("/") or p.startswith("//"):continue
        for m,operation in obj(item).items():
            if m.upper() not in METHODS or not isinstance(operation,dict): continue
            if len(out)>=CAP:break
            responses=operation.get("responses",{}); codes=sorted(str(k) for k in responses if re.fullmatch(r"[1-5](?:[0-9]{2}|XX)|default",str(k))) if isinstance(responses,dict) else []
            parameters=operation.get("parameters",[])
            out.append({"route_template":route(p),"method":m.upper(),"parameter_count":len(parameters) if isinstance(parameters,list) else 0,"response_codes":codes,"example_display":m.upper()+" "+route(p)+" (documentation only)"})
    return {"specification":v,"operations":out,"external_reference_count":remote_refs,"validation":"basic structure only","observations":[observe("openapi.refs","review" if remote_refs else "informational","References are not retrieved or resolved. Full schema conformance is not established.")]}
def urls(data,scope):
    out=set();excluded=0
    for x in arr(obj(data).get("urls",[])):
        x=string(x,4096)
        if not in_scope(x,scope):excluded+=1;continue
        if len(out)<CAP:out.add(route(x))
    return {"route_templates":sorted(out),"excluded_by_scope":excluded,"observations":[observe("url.import","informational","Imported link inventory; no requests, origin discovery or crawling.")]}
def robots(data,scope):
    text=string(obj(data).get("document",""),MAX); counts=Counter(); unknown=0
    for line in text.splitlines()[:10000]:
        line=line.partition("#")[0]
        if ":" not in line:continue
        k,v=line.split(":",1);k=k.strip().lower()
        if k in ("user-agent","allow","disallow","sitemap","crawl-delay"):counts[k]+=1
        else:unknown+=1
    return {"directive_counts":dict(counts),"unknown_directive_count":unknown,"observations":[observe("robots.policy","informational","Robots directives summarized; not treated as access controls or used for hidden-route discovery.")]}
def sitemap(data,scope):
    d=obj(data)
    if "gzip_base64" in d:
        try:
            raw=base64.b64decode(string(d["gzip_base64"],MAX),validate=True)
            with gzip.GzipFile(fileobj=io.BytesIO(raw)) as f: raw=f.read(MAX+1)
            need(len(raw)<=MAX,"Decompressed sitemap too large"); text=raw.decode("utf-8")
        except (OSError,EOFError,zlib.error,UnicodeError,ValueError):raise Invalid("Invalid or oversized compressed sitemap") from None
    else:text=string(d.get("document",""),MAX)
    need(not re.search(r"<!\s*(DOCTYPE|ENTITY)",text,re.I),"XML DTD/entity declarations disabled")
    try:root=ET.fromstring(text)
    except ET.ParseError:raise Invalid("Invalid sitemap XML") from None
    local=lambda tag:tag.split("}")[-1]
    kind=local(root.tag);need(kind in ("urlset","sitemapindex"),"Expected urlset or sitemapindex")
    rows=[]
    for item in list(root)[:1000]:
        loc=next((v.text or "" for v in item if local(v.tag)=="loc"),"")
        if loc and in_scope(loc,scope) and len(rows)<CAP:rows.append(route(loc))
    return {"kind":kind,"route_templates":sorted(set(rows)),"entry_count":len(root),"observations":[observe("sitemap.import","informational","Imported document only; sitemap indexes are not recursively fetched.")]}
def admin(data,scope):
    d=obj(data);need(d.get("source")=="owner-manifest","Owner-provided manifest required")
    paths=[]
    for r in arr(d.get("routes",[]))[:CAP]:
        r=obj(r);p=string(r.get("path",""),4096)
        if p.startswith("/") and not p.startswith("//"):paths.append({"route_template":route(p),"category":"admin" if r.get("category")=="admin" else "other"})
    return {"routes":paths,"source":"owner-manifest","observations":[observe("route.manifest","informational","Only explicitly supplied routes; private file and undisclosed route enumeration are not performed.")]}

HANDLERS=dict(zip(MODULES,(header,csp,cors,cache,infrastructure,tls,cookies,storage,endpoints,endpoints,graphql,openapi,urls,robots,sitemap,admin)))

def handler_for(module):
    if module in HANDLERS:return HANDLERS[module]
    from advanced import handlers
    return handlers().get(module)

def analyze(request):
    req=obj(checked(request));need(req.get("schema_version")==1,"Unsupported schema version")
    need(req.get("authorized") is True,"Confirm permission to analyze supplied evidence")
    module=req.get("module");need(isinstance(module,str) and module in MODULES,"Unknown module")
    scope=req.get("scope");need(scope is None or isinstance(scope,list) and all(isinstance(x,str) and origin(x)==x for x in scope),"Invalid scope")
    output=handler_for(module)(obj(req.get("data")),scope)
    return {"schema_version":1,"module":module,"source":"user-supplied artifact","generated_at":datetime.now(timezone.utc).isoformat(),"result":output}

def main():
    try:
        raw=sys.stdin.buffer.read(MAX+1);need(len(raw)<=MAX,"Input too large")
        req=json.loads(raw);need(isinstance(req,dict),"Expected request object")
        if req.get("action")=="report":
            from reports import report
            out=report(req)
        elif req.get("action")=="compare":
            from advanced import compare
            out=compare(req["before"],req["after"])
        else:out=analyze(req)
        print(json.dumps({"ok":True,"data":out},allow_nan=False,ensure_ascii=True,separators=(",",":")))
    except (Invalid,ValueError,TypeError,RecursionError,KeyError,OverflowError):
        print(json.dumps({"ok":False,"error":"Invalid, unsupported or oversized input."}));return 2
    except Exception:
        print(json.dumps({"ok":False,"error":"Processing failed."}));return 1
    return 0
if __name__=="__main__":sys.exit(main())
